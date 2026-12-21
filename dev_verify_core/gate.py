from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from .canonical import PolicyViolation, canonical_json_bytes, normalize_rel_path, parse_strict_json, sha256_bytes, sha256_canonical
from .models import (AttemptExecution, AttemptQuality, GateDecisionModel, GateDecisionType,
                     JobState, ObligationModel, ObservationModel, RISK_ORDER,
                     RunManifestModel, StepDisposition, VerificationPlanModel)
from .storage import (CasConflictError, CoreStorageError, EventLedger, IdempotencyConflictError,
                      SingleWriterDB, StaleLeaseEpochError, StorageConnection, StorageRow, _required_row)


class ApprovalInvalidError(CoreStorageError):
    reason_code = "STALE_EVIDENCE"


class InvalidTransitionError(CoreStorageError):
    reason_code = "INVALID_TRANSITION"


class LeaseBusyError(CoreStorageError):
    reason_code = "LEASE_BUSY"


def _json(value: Any) -> str:
    return canonical_json_bytes(value).decode("utf-8")


class GateService:
    def evaluate_gate(self, gate_type: str, plan: VerificationPlanModel, manifest: RunManifestModel,
                      obligations: list[ObligationModel], observations: list[ObservationModel],
                      policy_hash: str) -> GateDecisionModel:
        if gate_type not in {"PREFLIGHT", "RUNTIME"}:
            raise ValueError("invalid_gate_type")
        violated: list[str] = []
        missing: list[str] = []
        reasons: set[str] = set()
        if manifest.verification_plan_hash != plan.plan_hash or plan.frozen_status != "ACTIVE":
            missing.append("plan_hash_mismatch")
            reasons.add("STALE_EVIDENCE")
        if manifest.policy_hash != policy_hash or plan.policy_hash != policy_hash:
            violated.append("policy_hash_drift")
            reasons.add("POLICY_VIOLATION")
        if manifest.gate_type != gate_type:
            missing.append("gate_type_mismatch")
            reasons.add("STALE_EVIDENCE")
        if gate_type == "RUNTIME" and not manifest.candidate_tree_hash:
            missing.append("candidate_tree_hash")
            reasons.add("EXECUTION_INCOMPLETE")
        if not plan.oracle_frozen:
            missing.append("oracle")
            reasons.add("ORACLE_UNFROZEN")

        # Evaluate every observation for an obligation: a later green wrapper
        # cannot replace an earlier failing observation in the supplied evidence.
        by_obligation: dict[str, list[ObservationModel]] = {}
        for obs in observations:
            by_obligation.setdefault(obs.obligation_id, []).append(obs)
        relevant = [o for o in obligations if o.gate_type == gate_type and o.required]
        if not relevant:
            missing.append("required_obligations")
            reasons.add("NO_REQUIRED_CHECKS_EXECUTED")
        for obl in relevant:
            if not obl.applicable:
                if (RISK_ORDER[plan.risk_class] <= 1
                        and plan.not_applicable_stages.get(obl.obligation_id)):
                    continue
                missing.append(obl.obligation_id)
                reasons.add("UNAPPROVED_NA")
                continue
            matching = by_obligation.get(obl.obligation_id)
            if not matching:
                missing.append(obl.obligation_id)
                reasons.add("MISSING_REQUIRED_OBLIGATION")
                continue
            for obs in matching:
                if (obs.collector_id != obl.allowed_collector
                        or obs.run_manifest_hash != manifest.manifest_hash):
                    missing.append(obl.obligation_id)
                    reasons.add("STALE_EVIDENCE")
                    continue
                if obs.evidence_kind != obl.expected_evidence_kind:
                    missing.append(obl.obligation_id)
                    reasons.add("MISSING_REQUIRED_OBLIGATION")
                    continue
                if obs.execution_status in {"ERROR", "TIMED_OUT", "CANCELLED"}:
                    missing.append(obl.obligation_id)
                    reasons.add("EXECUTION_INCOMPLETE")
                    continue
                if obs.collected_count == 0:
                    missing.append(obl.obligation_id)
                    reasons.add("NO_REQUIRED_CHECKS_EXECUTED")
                    continue
                if obs.skipped_required_count > 0 or obs.executed_count == 0:
                    missing.append(obl.obligation_id)
                    reasons.add("REQUIRED_CHECK_SKIPPED")
                    continue
                if obs.subcheck_failures > 0 or obs.requirement_violated:
                    violated.append(obl.obligation_id)
                    reasons.add("REQUIREMENT_VIOLATION")
                if obs.unexpected_effects_count > 0:
                    violated.append(obl.obligation_id)
                    reasons.add("UNEXPECTED_EFFECT")
                if obs.regression_detected:
                    violated.append(obl.obligation_id)
                    reasons.add("REGRESSION_DETECTED")
                if obs.bounds_exceeded or obs.unsupported_semantics:
                    missing.append(obl.obligation_id)
                    reasons.add("UNSUPPORTED_SEMANTICS")
        evidence = sorted((obs.model_dump(mode="json") for obs in observations),
                          key=canonical_json_bytes)
        return GateDecisionModel(
            job_id=manifest.job_id, manifest_hash=manifest.manifest_hash, plan_id=plan.plan_id,
            gate_type=gate_type, decision="FAIL" if violated else "HOLD" if missing else "PASS",
            violated_properties=sorted(set(violated)), missing_evidence=sorted(set(missing)),
            reason_codes=sorted(reasons), evidence_set_hash=sha256_canonical(evidence), policy_hash=policy_hash)

    @staticmethod
    def record_decision(db: SingleWriterDB, decision_model: GateDecisionModel) -> None:
        d = decision_model.model_dump(mode="json")
        with db.immediate_tx() as conn:
            job = _required_row(conn, "jobs", "job_id", d["job_id"])
            manifest = _required_row(conn, "run_manifests", "manifest_hash", d["manifest_hash"])
            plan = _required_row(conn, "verification_plans", "plan_id", d["plan_id"])
            if (manifest["job_id"] != job["job_id"] or manifest["gate_type"] != d["gate_type"]
                    or plan["change_id"] != job["change_id"] or plan["change_revision"] != job["change_revision"]):
                raise ValueError("decision_identity_mismatch")
            conn.execute("INSERT INTO gate_decisions(decision_id,job_id,manifest_hash,plan_id,gate_type,decision,"
                         "violated_properties_json,missing_evidence_json,reason_codes_json,evidence_set_hash,policy_hash) "
                         "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                         (d["decision_id"], d["job_id"], d["manifest_hash"], d["plan_id"], d["gate_type"], d["decision"],
                          _json(d["violated_properties"]), _json(d["missing_evidence"]), _json(d["reason_codes"]),
                          d["evidence_set_hash"], d["policy_hash"]))
            EventLedger(db).append(job["project_id"], job["job_id"], "gate_decision", d["decision_id"],
                                   "GATE_DECIDED", "gate-service", d)


APPROVAL_BINDINGS = ("decision_id", "candidate_tree_hash", "verification_plan_hash", "oracle_hash",
                     "evidence_set_hash", "policy_hash")


def _current_hashes(conn: StorageConnection, job_id: str) -> dict[str, Any]:
    """The schema keeps current candidate hashes in the newest runtime manifest.

    Select by insertion order, not wall-clock precision, to distinguish manifests
    and decisions created during the same SQLite timestamp tick.
    """
    job = _required_row(conn, "jobs", "job_id", job_id)
    plan = conn.execute("SELECT * FROM verification_plans WHERE plan_id=?", (job["active_plan_id"],)).fetchone()
    manifest = conn.execute("SELECT * FROM run_manifests WHERE job_id=? AND gate_type='RUNTIME' "
                            "ORDER BY rowid DESC LIMIT 1", (job_id,)).fetchone()
    decision = conn.execute("SELECT * FROM gate_decisions WHERE job_id=? AND gate_type='RUNTIME' "
                            "ORDER BY rowid DESC LIMIT 1", (job_id,)).fetchone()
    if not plan or not manifest or not decision:
        return {}
    oracle = _required_row(conn, "oracle_bundles", "oracle_bundle_id", plan["oracle_bundle_id"])
    if (job["candidate_quarantined"] or plan["frozen_status"] != "ACTIVE"
            or oracle["frozen_status"] != "FROZEN" or decision["decision"] != "PASS"
            or job["job_state"] in {"CANCEL_REQUESTED", "CANCELLED", "FAILED", "REWORK"}
            or decision["manifest_hash"] != manifest["manifest_hash"]
            or decision["plan_id"] != plan["plan_id"]
            or manifest["verification_plan_hash"] != plan["plan_hash"]
            or manifest["oracle_hash"] != oracle["oracle_hash"]
            or manifest["policy_hash"] != plan["policy_hash"]
            or decision["policy_hash"] != plan["policy_hash"]
            or plan["change_id"] != job["change_id"]
            or plan["change_revision"] != job["change_revision"]
            or oracle["change_id"] != job["change_id"]
            or oracle["change_revision"] != job["change_revision"]):
        return {}
    return {"change_id": job["change_id"], "change_revision": job["change_revision"],
            "decision_id": decision["decision_id"], "candidate_tree_hash": manifest["candidate_tree_hash"],
            "verification_plan_hash": plan["plan_hash"], "oracle_hash": oracle["oracle_hash"],
            "evidence_set_hash": decision["evidence_set_hash"], "policy_hash": plan["policy_hash"]}


def _approval_matches(conn: StorageConnection, approval: StorageRow, supplied: dict) -> bool:
    actual = _current_hashes(conn, approval["job_id"])
    valid = (approval["status"] == "VALID"
             and all(supplied.get(key) == approval[key] == actual.get(key) for key in APPROVAL_BINDINGS)
             and all(approval[key] == actual.get(key) for key in ("change_id", "change_revision")))
    # If callers supply additional identity bindings, honor those too.
    valid = valid and all(supplied[key] == approval[key] for key in ("change_id", "change_revision") if key in supplied)
    if not valid and approval["status"] == "VALID":
        conn.execute("UPDATE approvals SET status='INVALIDATED',invalidation_reason='INVALIDATED_BY_HASH_DRIFT' "
                     "WHERE approval_id=?", (approval["approval_id"],))
    return valid


class ApprovalService:
    @staticmethod
    def create_approval(db: SingleWriterDB, job_id: str, change_id: str, change_revision: int,
                        decision_id: str, candidate_tree_hash: str, verification_plan_hash: str,
                        oracle_hash: str, evidence_set_hash: str, policy_hash: str,
                        approver_principal_id: str, scope: str = "BASELINE_PROMOTION") -> str:
        supplied = dict(change_id=change_id, change_revision=change_revision, decision_id=decision_id,
                        candidate_tree_hash=candidate_tree_hash, verification_plan_hash=verification_plan_hash,
                        oracle_hash=oracle_hash, evidence_set_hash=evidence_set_hash, policy_hash=policy_hash)
        with db.immediate_tx() as conn:
            decision = _required_row(conn, "gate_decisions", "decision_id", decision_id)
            if decision["decision"] != "PASS" or decision["job_id"] != job_id:
                raise ApprovalInvalidError("APPROVAL_REQUIRES_PASS")
            current = _current_hashes(conn, job_id)
            if any(current.get(key) != value for key, value in supplied.items()):
                raise ApprovalInvalidError()
            approval_id = str(uuid4())
            conn.execute("INSERT INTO approvals(approval_id,job_id,change_id,change_revision,decision_id,candidate_tree_hash,"
                         "verification_plan_hash,oracle_hash,evidence_set_hash,policy_hash,approver_principal_id,approval_scope) "
                         "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                         (approval_id, job_id, change_id, change_revision, decision_id, candidate_tree_hash,
                          verification_plan_hash, oracle_hash, evidence_set_hash, policy_hash, approver_principal_id, scope))
            return approval_id

    @staticmethod
    def verify_approval_valid(db: SingleWriterDB, approval_id: str, current_hashes: dict) -> bool:
        with db.immediate_tx() as conn:
            approval = conn.execute("SELECT * FROM approvals WHERE approval_id=?", (approval_id,)).fetchone()
            return bool(approval and _approval_matches(conn, approval, current_hashes))


class BaselineService:
    @staticmethod
    def promote_baseline(db: SingleWriterDB, project_id: str, baseline_scope: str, expected_version: int,
                         snapshot_id: str, candidate_tree_hash: str, approval_id: str, promoted_by: str) -> int:
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 0:
            raise ValueError("invalid_baseline_version")
        invalid = False
        with db.immediate_tx() as conn:
            baseline = conn.execute("SELECT * FROM baselines WHERE baseline_scope=?", (baseline_scope,)).fetchone()
            if ((baseline is None and expected_version != 0) or (baseline is not None and
                    (baseline["baseline_version"] != expected_version or baseline["project_id"] != project_id))):
                raise CasConflictError()
            approval = _required_row(conn, "approvals", "approval_id", approval_id)
            job = _required_row(conn, "jobs", "job_id", approval["job_id"])
            snapshot = _required_row(conn, "snapshots", "snapshot_id", snapshot_id)
            if (job["project_id"] != project_id or snapshot["project_id"] != project_id
                    or approval["approval_scope"] != "BASELINE_PROMOTION"
                    or candidate_tree_hash != approval["candidate_tree_hash"]):
                raise ApprovalInvalidError()
            hashes = _current_hashes(conn, approval["job_id"])
            if not _approval_matches(conn, approval, hashes):
                invalid = True
            else:
                version = expected_version + 1
                if baseline is None:
                    conn.execute("INSERT INTO baselines(baseline_scope,project_id,baseline_version,snapshot_id,"
                                 "candidate_tree_hash,approval_id,promoted_by) VALUES (?,?,?,?,?,?,?)",
                                 (baseline_scope, project_id, version, snapshot_id, candidate_tree_hash, approval_id, promoted_by))
                elif conn.execute("UPDATE baselines SET baseline_version=?,snapshot_id=?,candidate_tree_hash=?,approval_id=?,"
                                  "promoted_by=?,promoted_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE baseline_scope=? "
                                  "AND project_id=? AND baseline_version=?",
                                  (version, snapshot_id, candidate_tree_hash, approval_id, promoted_by,
                                   baseline_scope, project_id, expected_version)).rowcount != 1:
                    raise CasConflictError()
                conn.execute("UPDATE approvals SET status='CONSUMED' WHERE approval_id=?", (approval_id,))
                EventLedger(db).append(project_id, job["job_id"], "baseline", baseline_scope, "BASELINE_PROMOTED", promoted_by,
                                       {"baseline_version": version, "approval_id": approval_id,
                                        "snapshot_id": snapshot_id, "candidate_tree_hash": candidate_tree_hash})
        if invalid:
            # Raise after committing the invalidation; raising inside would roll it back.
            raise ApprovalInvalidError()
        return expected_version + 1


ALLOWED_JOB_TRANSITIONS: dict[JobState, set[JobState]] = {
    JobState.SNAPSHOTTED: {JobState.ANALYZING, JobState.CANCEL_REQUESTED},
    JobState.ANALYZING: {JobState.DESIGNING, JobState.CANCEL_REQUESTED},
    JobState.DESIGNING: {JobState.PREFLIGHT, JobState.CANCEL_REQUESTED},
    JobState.PREFLIGHT: {JobState.IMPLEMENTING, JobState.REWORK, JobState.WAITING, JobState.CANCEL_REQUESTED, JobState.FAILED},
    JobState.IMPLEMENTING: {JobState.DIFF_RECLASSIFYING, JobState.CANCEL_REQUESTED},
    JobState.DIFF_RECLASSIFYING: {JobState.VERIFYING, JobState.WAITING, JobState.REWORK, JobState.CANCEL_REQUESTED},
    JobState.VERIFYING: {JobState.APPROVAL_PENDING, JobState.REWORK, JobState.WAITING, JobState.CANCEL_REQUESTED, JobState.FAILED},
    JobState.APPROVAL_PENDING: {JobState.APPROVED, JobState.REWORK},
    JobState.APPROVED: {JobState.BASELINED, JobState.REWORK},
    JobState.WAITING: {JobState.DESIGNING, JobState.CANCEL_REQUESTED},
    JobState.REWORK: {JobState.ANALYZING},
    JobState.CANCEL_REQUESTED: {JobState.CANCELLED},
    JobState.BASELINED: set(), JobState.CANCELLED: set(), JobState.FAILED: set(),
}


class JobStateMachine:
    def __init__(self, db: SingleWriterDB):
        self.db = db

    @staticmethod
    def validate_transition(current: JobState | str, target: JobState | str) -> JobState:
        try:
            source, destination = JobState(current), JobState(target)
        except ValueError as exc:
            raise InvalidTransitionError() from exc
        if destination not in ALLOWED_JOB_TRANSITIONS[source]:
            raise InvalidTransitionError(f"{source.value}->{destination.value}")
        return destination

    def transition(self, job_id: str, target: JobState | str, expected_version: int | None = None,
                   actor_id: str = "state-machine") -> int:
        with self.db.immediate_tx() as conn:
            job = _required_row(conn, "jobs", "job_id", job_id)
            if expected_version is not None and expected_version != job["state_version"]:
                raise CasConflictError()
            destination = self.validate_transition(job["job_state"], target)
            if conn.execute("UPDATE jobs SET job_state=?,state_version=state_version+1,"
                            "cancel_epoch=cancel_epoch+?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') "
                            "WHERE job_id=? AND state_version=?",
                            (destination.value, int(destination == JobState.CANCEL_REQUESTED), job_id, job["state_version"])).rowcount != 1:
                raise CasConflictError()
            EventLedger(self.db).append(job["project_id"], job_id, "job", job_id, "JOB_STATE_CHANGED", actor_id,
                                        {"from": job["job_state"], "to": destination.value})
            return job["state_version"] + 1


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _expired(timestamp: str | None, now: datetime | None = None) -> bool:
    if timestamp is None:
        return True
    expiry = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return expiry <= (now or _utcnow())


class LeaseManager:
    def __init__(self, db: SingleWriterDB):
        self.db = db

    def acquire_lease(self, step_id: str, owner_id: str, lease_seconds: int = 60) -> int:
        if lease_seconds <= 0:
            raise ValueError("invalid_lease_duration")
        with self.db.immediate_tx() as conn:
            step = _required_row(conn, "steps", "step_id", step_id)
            now = _utcnow()
            if not _expired(step["lease_expires_at"], now):
                if step["lease_owner"] != owner_id:
                    raise LeaseBusyError()
                # Idempotent renewal by the same current owner.
                epoch = step["lease_epoch"]
            else:
                epoch = step["lease_epoch"] + 1
                if step["last_attempt_id"]:
                    attempt = _required_row(conn, "attempts", "attempt_id", step["last_attempt_id"])
                    if attempt["execution_status"] in {"SENT", "RUNNING", "UNKNOWN_OUTCOME"}:
                        conn.execute("UPDATE attempts SET execution_status='UNKNOWN_OUTCOME',reconciliation_state='REQUIRED' "
                                     "WHERE attempt_id=?", (attempt["attempt_id"],))
                        conn.execute("UPDATE steps SET step_status='UNKNOWN_OUTCOME' WHERE step_id=?", (step_id,))
            conn.execute("UPDATE steps SET lease_owner=?,lease_epoch=?,lease_expires_at=?,state_version=state_version+1 "
                         "WHERE step_id=?", (owner_id, epoch, (now + timedelta(seconds=lease_seconds)).isoformat(), step_id))
            return epoch

    acquire = acquire_lease

    def complete_attempt(self, attempt_id: str, epoch: int, execution_status: AttemptExecution | str = "RETURNED",
                         quality_status: AttemptQuality | str = "NOT_EVALUATED",
                         reconciliation_receipt: str | None = None, output_refs: list[str] | None = None) -> None:
        execution, quality = AttemptExecution(execution_status), AttemptQuality(quality_status)
        if execution not in {AttemptExecution.RETURNED, AttemptExecution.FAILED, AttemptExecution.CANCELLED}:
            raise InvalidTransitionError()
        with self.db.immediate_tx() as conn:
            attempt = _required_row(conn, "attempts", "attempt_id", attempt_id)
            step = _required_row(conn, "steps", "step_id", attempt["step_id"])
            if epoch != step["lease_epoch"] or _expired(step["lease_expires_at"]):
                raise StaleLeaseEpochError()
            if step["last_attempt_id"] != attempt_id or attempt["job_id"] != step["job_id"]:
                raise StaleLeaseEpochError()
            if attempt["execution_status"] in {"RETURNED", "FAILED", "CANCELLED"}:
                if attempt["execution_status"] == execution.value and attempt["quality_status"] == quality.value:
                    return
                raise InvalidTransitionError()
            if attempt["execution_status"] == "UNKNOWN_OUTCOME":
                if not reconciliation_receipt:
                    raise InvalidTransitionError("RECONCILIATION_RECEIPT_REQUIRED")
            elif attempt["lease_epoch"] != epoch:
                raise StaleLeaseEpochError()
            elif attempt["execution_status"] not in {"SENT", "RUNNING"}:
                raise InvalidTransitionError()
            conn.execute("UPDATE attempts SET execution_status=?,quality_status=?,reconciliation_state=?,"
                         "reconciliation_receipt=?,finished_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE attempt_id=?",
                         (execution.value, quality.value, "RESOLVED" if reconciliation_receipt else "NONE",
                          reconciliation_receipt, attempt_id))
            # RETURNED alone never implies product quality PASSED.
            status = ("SUCCEEDED" if execution == AttemptExecution.RETURNED and quality in
                      {AttemptQuality.PASSED, AttemptQuality.CANDIDATE_VALIDATED} else
                      "CANCELLED" if execution == AttemptExecution.CANCELLED else "FAILED")
            conn.execute("UPDATE steps SET step_status=?,output_refs_json=?,state_version=state_version+1 WHERE step_id=?",
                         (status, _json(output_refs or []), step["step_id"]))

    report_completion = complete_attempt


class OutboxInboxService:
    def __init__(self, db: SingleWriterDB):
        self.db = db

    def enqueue_outbox(self, job_id: str, topic: str, idempotency_key: str, payload: dict) -> str:
        encoded = _json(payload)
        with self.db.immediate_tx() as conn:
            existing = conn.execute("SELECT * FROM outbox_messages WHERE idempotency_key=?", (idempotency_key,)).fetchone()
            if existing:
                if (existing["job_id"], existing["topic"], existing["payload_json"]) != (job_id, topic, encoded):
                    raise IdempotencyConflictError()
                return existing["outbox_id"]
            outbox_id = str(uuid4())
            conn.execute("INSERT INTO outbox_messages(outbox_id,job_id,topic,idempotency_key,payload_json) VALUES (?,?,?,?,?)",
                         (outbox_id, job_id, topic, idempotency_key, encoded))
            return outbox_id

    def consume_inbox(self, consumer_id: str, idempotency_key: str) -> bool:
        with self.db.immediate_tx() as conn:
            return conn.execute("INSERT OR IGNORE INTO inbox_events(consumer_id,idempotency_key) VALUES (?,?)",
                                (consumer_id, idempotency_key)).rowcount == 1


def reconcile_step_before_run(db: SingleWriterDB, run_id_or_job_id: str, step_id: str,
                              manifest_hash: str) -> StepDisposition:
    with db.immediate_tx() as conn:
        step = conn.execute("SELECT * FROM steps WHERE step_id=? AND job_id=?", (step_id, run_id_or_job_id)).fetchone()
        if step is None:
            # A globally unique step belonging to another job must not be reused.
            if conn.execute("SELECT 1 FROM steps WHERE step_id=?", (step_id,)).fetchone():
                return StepDisposition(action="ABORT_HOLD", reason="STEP_JOB_MISMATCH")
            return StepDisposition(action="EXECUTE_NEW")
        if step["manifest_hash"] != manifest_hash:
            return StepDisposition(action="ABORT_HOLD", reason="STALE_STEP_MANIFEST")
        if step["step_status"] == "SUCCEEDED":
            refs = parse_strict_json(step["output_refs_json"])
            if not isinstance(refs, list) or not refs:
                return StepDisposition(action="ABORT_HOLD", reason="MISSING_STEP_ARTIFACTS")
            for reference in refs:
                occurrence = conn.execute("SELECT b.*,o.manifest_hash FROM artifact_occurrences o JOIN artifact_blobs b "
                                          "ON b.content_hash=o.blob_hash WHERE o.occurrence_id=? AND o.job_id=? "
                                          "AND o.status='ACTIVE'", (reference, step["job_id"])).fetchone()
                if occurrence is None or occurrence["manifest_hash"] != manifest_hash:
                    return StepDisposition(action="ABORT_HOLD", reason="MISSING_STEP_ARTIFACTS")
                # Resolve CAS locations through registered metadata, never the ref string.
                path = db.db_path.parent / occurrence["storage_rel_path"]
                try:
                    normalize_rel_path(occurrence["storage_rel_path"], db.db_path.parent)
                    intact = path.is_file() and sha256_bytes(path.read_bytes()) == occurrence["content_hash"]
                except (OSError, ValueError, PolicyViolation):
                    intact = False
                if not intact:
                    return StepDisposition(action="ABORT_HOLD", reason="CORRUPT_STEP_ARTIFACTS")
            return StepDisposition(action="REUSE_RECORDED_OUTPUT", output_refs=refs)
        if step["last_attempt_id"]:
            attempt = _required_row(conn, "attempts", "attempt_id", step["last_attempt_id"])
            if attempt["execution_status"] in {"SENT", "RUNNING", "UNKNOWN_OUTCOME"}:
                conn.execute("UPDATE attempts SET execution_status='UNKNOWN_OUTCOME',reconciliation_state='REQUIRED' "
                             "WHERE attempt_id=?", (attempt["attempt_id"],))
                conn.execute("UPDATE steps SET step_status='UNKNOWN_OUTCOME',state_version=state_version+1 WHERE step_id=?",
                             (step_id,))
                return StepDisposition(action="RECONCILE_FIRST", attempt_id=attempt["attempt_id"])
        if step["step_status"] in {"RUNNING", "UNKNOWN_OUTCOME"}:
            if _expired(step["lease_expires_at"]):
                return StepDisposition(action="ACQUIRE_NEW_EPOCH_AND_RETRY")
            return StepDisposition(action="ABORT_HOLD", reason="LEASE_STILL_ACTIVE")
        return StepDisposition(action="EXECUTE_NEW")


def record_decision(db: SingleWriterDB, decision_model: GateDecisionModel) -> None:
    GateService.record_decision(db, decision_model)
