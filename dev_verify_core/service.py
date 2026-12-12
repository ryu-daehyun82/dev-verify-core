"""Vertical orchestration over the unchanged sidecar schema and core contracts."""
from __future__ import annotations

import base64
import ast
import copy
import tokenize
from dataclasses import asdict, dataclass
from pathlib import Path
from uuid import uuid4

from .canonical import canonical_json_bytes, compute_tree_hash, parse_strict_json, sha256_canonical
from .gate import (APPROVAL_BINDINGS, ApprovalInvalidError, ApprovalService, BaselineService,
                   GateService, JobStateMachine, _current_hashes)
from .logic_ir import simulate_commands, validate_logic_ir
from .models import RISK_ORDER, ObligationModel, ObservationModel, ReasonCode, RunManifestModel, VerificationPlanModel
from .patch_guard import PatchGuard
from .rag import ContextPackAssembler, RagService, RetrievalScope
from .risk_and_plan import DecisionRegistry, PlanService, RiskService, handle_post_diff_reclassify
from .runner import CapabilityProbe, LocalPatchAdapter, VerificationRunner, copy_source, source_files
from .storage import (CASArtifactStore, CasConflictError, EventLedger, IdempotencyConflictError,
                      IdempotencyStore, SingleWriterDB, _required_row)
from .understanding import extract_python_graph, snapshot_repository


def _json(value):
    return canonical_json_bytes(value).decode()


def canonical_rag_result(value):
    """Ranking scores are display metadata, encoded as decimal strings on wire."""
    if isinstance(value, float):
        return format(value, ".12g")
    if isinstance(value, dict):
        return {k: canonical_rag_result(v) for k, v in value.items()}
    if isinstance(value, list):
        return [canonical_rag_result(v) for v in value]
    return value


@dataclass(frozen=True)
class Principal:
    principal_id: str
    roles: frozenset[str]

    def require(self, *roles):
        if not self.principal_id or not self.roles.intersection(roles):
            raise PermissionError("PRINCIPAL_ROLE_REQUIRED:" + ",".join(roles))


class PlatformService:
    def __init__(self, db: SingleWriterDB, cas_root: Path):
        # macOS /var and /private/var aliases must share CAS metadata paths.
        db.db_path = db.db_path.resolve()
        self.db = db
        db.init_schema()
        self.cas = CASArtifactStore(db, cas_root)
        self.cas_root = self.cas.root
        self.ledger = EventLedger(db)

    def _row(self, table, column, ident):
        with self.db.read_conn() as conn:
            return dict(_required_row(conn, table, column, ident))

    def authorize(self, project_id: str, principal: Principal):
        project = self._row("projects", "project_id", project_id)
        if project["owner_principal_id"] != principal.principal_id:
            raise PermissionError("PROJECT_ACCESS_DENIED")
        return project

    def job_for_change(self, change_id):
        with self.db.read_conn() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE change_id=? ORDER BY rowid DESC LIMIT 1", (change_id,)).fetchone()
            if row is None:
                raise KeyError(change_id)
            return dict(row)

    def _check(self, change_id, principal, expected_state_version, *roles):
        job = self.job_for_change(change_id)
        self.authorize(job["project_id"], principal)
        principal.require(*roles)
        if type(expected_state_version) is not int or expected_state_version < 1:
            raise ValueError("expected_state_version_required")
        if job["state_version"] != expected_state_version:
            raise CasConflictError("STALE_STATE_VERSION")
        return job

    def _move(self, job_id, target, actor):
        JobStateMachine(self.db).transition(job_id, target, actor_id=actor)

    def register_project(self, name: str, repo_root: Path, principal: Principal, project_id: str | None = None):
        principal.require("owner")
        root = Path(repo_root).resolve(strict=True)
        if not root.is_dir():
            raise ValueError("repo_root_must_be_directory")
        ident = project_id or str(uuid4())
        with self.db.immediate_tx() as conn:
            conn.execute("INSERT INTO projects(project_id,security_domain_id,owner_principal_id,name,canonical_repo_root,policy_ref) "
                         "VALUES (?,?,?,?,?,?)", (ident, "local:" + principal.principal_id, principal.principal_id, name,
                                                   str(root), sha256_canonical({"version": 1, "protected": ["oracle", "policy"]})))
            self.ledger.append(ident, None, "project", ident, "PROJECT_REGISTERED", principal.principal_id, {"name": name})
        return self._row("projects", "project_id", ident)

    def snapshot(self, project_id, principal, base_commit_oid="WORKTREE"):
        project = self.authorize(project_id, principal)
        principal.require("owner", "verifier")
        # Inventory and graph read a verifier-owned copy to close live-file drift.
        adapter = LocalPatchAdapter()
        try:
            root = adapter.prepare(Path(project["canonical_repo_root"]), [])
            result = snapshot_repository(self.db, project_id, root, base_commit_oid)
            frozen = self.cas_root / "snapshots" / result["snapshot_id"]
            if not frozen.exists():
                frozen.mkdir(parents=True)
                copy_source(root, frozen)
            graph = extract_python_graph(self.db, project_id, result["snapshot_id"], frozen)
            with self.db.read_conn() as conn:
                rows = conn.execute("SELECT * FROM snapshot_files WHERE snapshot_id=? AND parse_status IN ('SUPPORTED_PARSED','TEXT_ONLY')",
                                    (result["snapshot_id"],)).fetchall()
            for row in rows:
                path = frozen / row["relative_path_nfc"]
                if path.suffix == ".py":
                    with tokenize.open(path) as stream:
                        text = stream.read()
                else:
                    text = path.read_text(encoding="utf-8-sig")
                RagService().index_chunk(self.db, result["snapshot_id"] + ":" + row["relative_path_nfc"], project_id,
                    text, snapshot_id=result["snapshot_id"],
                    corpus_kind="CODE_SYMBOL" if path.suffix == ".py" else "DOC_CONTRACT",
                    epistemic_status="DECLARED", relative_path_nfc=row["relative_path_nfc"], content_hash=row["content_hash"])
            return {**result, "node_count": graph["node_count"], "edge_count": graph["edge_count"]}
        finally:
            adapter.cleanup()

    def understanding(self, project_id, principal):
        self.authorize(project_id, principal)
        with self.db.read_conn() as conn:
            return {"project_id": project_id, **{key: [dict(r) for r in conn.execute(
                f"SELECT * FROM {table} WHERE project_id=?", (project_id,))]
                for key, table in (("snapshots", "snapshots"), ("nodes", "graph_nodes"), ("edges", "graph_edges"), ("gaps", "gaps"))}}

    def register_requirement(self, project_id, requirement_id, title, observable_spec, principal, revision=1):
        self.authorize(project_id, principal)
        principal.require("owner", "reviewer")
        with self.db.immediate_tx() as conn:
            conn.execute("INSERT INTO requirements(requirement_pk,project_id,requirement_id,revision,title,observable_spec_json,authority_status,approved_by) "
                         "VALUES (?,?,?,?,?,?,'APPROVED',?)", (str(uuid4()), project_id, requirement_id, revision, title, _json(observable_spec), principal.principal_id))
        RagService().index_chunk(self.db, f"req:{project_id}:{requirement_id}:{revision}", project_id, _json(observable_spec),
            corpus_kind="DOC_CONTRACT", authority_tier=1, title_or_req_id=requirement_id)
        return {"requirement_id": requirement_id, "revision": revision, "authority_status": "APPROVED"}

    def create_change(self, project_id, snapshot_id, allowed_paths, principal, idempotency_key,
                      intended_deltas=None, known_defect_ids=None, forbidden_paths=None, requirement_refs=None,
                      budget_limit_micro_usd=1000000):
        self.authorize(project_id, principal)
        principal.require("owner", "implementer")
        if not idempotency_key:
            raise ValueError("Idempotency-Key_required")
        snapshot = self._row("snapshots", "snapshot_id", snapshot_id)
        if snapshot["project_id"] != project_id:
            raise PermissionError("SNAPSHOT_ACCESS_DENIED")
        if type(budget_limit_micro_usd) is not int or budget_limit_micro_usd < 0:
            raise ValueError("invalid_budget")
        payload = {"snapshot_id": snapshot_id, "allowed_paths": allowed_paths, "intended_deltas": intended_deltas or [],
                   "known_defect_ids": known_defect_ids or [], "forbidden_paths": forbidden_paths or [],
                   "requirement_refs": requirement_refs or [], "budget_limit_micro_usd": budget_limit_micro_usd}
        identity = sha256_canonical(payload)
        with self.db.immediate_tx() as conn:
            previous = conn.execute("SELECT * FROM idempotency_keys WHERE project_id=? AND idempotency_key=?", (project_id, idempotency_key)).fetchone()
            if previous:
                IdempotencyStore(self.db).reserve_or_get(project_id, idempotency_key, identity, "", previous["job_id"], "9999-01-01")
                job = dict(_required_row(conn, "jobs", "job_id", previous["job_id"]))
                return {**job, "oracle_bundle_id": self._oracle_for_change(job["change_id"])["oracle_bundle_id"], "reused": True}
            change, job_id, profile, oracle = (str(uuid4()) for _ in range(4))
            conn.execute("INSERT INTO development_profiles(profile_id,revision,project_id,owner_ref,scope,goals_json,priorities_json,heuristics_json,stop_rules_json,escalation_rules_json,review_status,profile_hash,effective_from) "
                         "VALUES (?,1,?,?,'PROJECT','[]','[]','[]','[]','[]','ACCEPTED',?,'2026-12-12')", (profile, project_id, principal.principal_id, sha256_canonical({})))
            conn.execute("INSERT INTO change_intents(change_id,revision,project_id,baseline_snapshot_id,change_types_json,requirement_refs_json,preserved_contracts_json,intended_deltas_json,known_defect_ids_json,allowed_paths_json,forbidden_paths_json,profile_id,profile_revision,risk_policy_version,epistemic_status,intent_hash) "
                         "VALUES (?,1,?,?,'[\"BUG_FIX\"]',?,'[]',?,?,?,?,?,1,'1','CONFIRMED',?)",
                         (change, project_id, snapshot_id, _json(payload["requirement_refs"]), _json(payload["intended_deltas"]),
                          _json(payload["known_defect_ids"]), _json(allowed_paths), _json(payload["forbidden_paths"]), profile, identity))
            conn.execute("INSERT INTO jobs(job_id,project_id,change_id,change_revision,snapshot_id,job_state,authz_snapshot_hash,budget_limit_micro_usd) VALUES (?,?,?,1,?,'SNAPSHOTTED',?,?)",
                         (job_id, project_id, change, snapshot_id, sha256_canonical(asdict(principal) | {"roles": sorted(principal.roles)}), budget_limit_micro_usd))
            conn.execute("INSERT INTO oracle_bundles(oracle_bundle_id,change_id,change_revision,bundle_revision,requirements_hash,invariants_json,forbidden_effects_json,normalization_policy_json,frozen_status,oracle_hash) "
                         "VALUES (?,?,1,1,?,'[]','[]','{}','DRAFT','')", (oracle, change, sha256_canonical(payload["requirement_refs"])))
            IdempotencyStore(self.db).reserve_or_get(project_id, idempotency_key, identity, sha256_canonical(payload), job_id, "9999-01-01")
            self.ledger.append(project_id, job_id, "change", change, "CHANGE_CREATED", principal.principal_id, payload)
        return {**self.job_for_change(change), "oracle_bundle_id": oracle, "reused": False}

    def _oracle_for_change(self, change_id):
        with self.db.read_conn() as conn:
            return dict(conn.execute("SELECT * FROM oracle_bundles WHERE change_id=? ORDER BY rowid DESC LIMIT 1", (change_id,)).fetchone())

    def assess_risk(self, change_id, principal, expected_state_version, changed_paths, diff_facts=None, llm_proposed_class=None):
        with self.db.immediate_tx() as conn:
            job = self._check(change_id, principal, expected_state_version, "owner", "verifier")
            result = RiskService().assess_from_paths_and_facts(changed_paths, diff_facts or {}, llm_proposed_class,
                                                             (diff_facts or {}).get("unresolved_edges", []))
            previous = conn.execute("SELECT risk_class FROM risk_assessments WHERE change_id=? AND assessment_phase='POST_DIFF' ORDER BY rowid DESC LIMIT 1", (change_id,)).fetchone()
            if previous and RISK_ORDER[previous[0]] > RISK_ORDER[result["risk_class"]]:
                result["risk_class"] = previous[0]
                result["escalation_reasons"].append("OBSERVED_POST_DIFF_RISK_FLOOR")
            assessment_id = str(uuid4())
            snapshot = _required_row(conn, "snapshots", "snapshot_id", job["snapshot_id"])
            policy = _required_row(conn, "projects", "project_id", job["project_id"])["policy_ref"]
            conn.execute("INSERT INTO risk_assessments(assessment_id,change_id,change_revision,snapshot_hash,assessment_phase,risk_class,dimensions_json,escalation_reasons_json,blocking_unresolved_json,policy_hash,assessor_kind,review_status,assessment_hash) "
                         "VALUES (?,?,1,?,'PREFLIGHT',?,?,?,?,?,'DETERMINISTIC','CONFIRMED',?)",
                         (assessment_id, change_id, snapshot["snapshot_hash"], result["risk_class"], _json(result["dimensions"]),
                          _json(result["escalation_reasons"]), _json(result["blocking_unresolved"]), policy, sha256_canonical(result)))
            if job["job_state"] in {"SNAPSHOTTED", "REWORK"}:
                self._move(job["job_id"], "ANALYZING", principal.principal_id)
                self._move(job["job_id"], "DESIGNING", principal.principal_id)
            elif job["job_state"] == "WAITING":
                self._move(job["job_id"], "DESIGNING", principal.principal_id)
            else:
                raise CasConflictError("RISK_REASSESSMENT_REQUIRES_DESIGN")
            return {**result, "assessment_id": assessment_id, "state_version": self.job_for_change(change_id)["state_version"]}

    def freeze_oracle(self, bundle_id, principal, expected_state_version, oracle_test_paths=None,
                      invariants=None, normalization_policy=None, blind=True):
        oracle = self._row("oracle_bundles", "oracle_bundle_id", bundle_id)
        with self.db.immediate_tx() as conn:
            job = self._check(oracle["change_id"], principal, expected_state_version, "verifier", "reviewer")
            if oracle["frozen_status"] == "FROZEN":
                raise CasConflictError("ORACLE_ALREADY_FROZEN")
            if not blind or job["job_state"] != "DESIGNING":
                raise PermissionError("BLIND_ORACLE_REQUIRES_DESIGN_PHASE")
            bundle_revision = oracle["bundle_revision"] + int(oracle["frozen_status"] == "INVALIDATED")
            refs = []
            for index, path in enumerate(oracle_test_paths or []):
                path = Path(path)
                if path.is_symlink() or not path.is_file():
                    raise ValueError("invalid_oracle_path")
                occurrence = self.cas.put_artifact(job["project_id"], job["job_id"], None, None, "oracle-source", "verifier-freeze",
                    f"{bundle_id}:{bundle_revision}:{index}", path.read_bytes())
                refs.append({"name": path.name, "blob_hash": occurrence["blob_hash"]})
            content = {"requirements_hash": oracle["requirements_hash"], "invariants": invariants or [],
                       "normalization_policy": normalization_policy or {}, "tests": refs, "blind": True}
            digest = sha256_canonical(content)
            conn.execute("UPDATE oracle_bundles SET frozen_status='FROZEN',frozen_by=?,frozen_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),oracle_hash=?,invariants_json=?,normalization_policy_json=?,bundle_revision=? WHERE oracle_bundle_id=?",
                         (principal.principal_id, digest, _json(invariants or []), _json(normalization_policy or {}), bundle_revision, bundle_id))
            self.ledger.append(job["project_id"], job["job_id"], "oracle", bundle_id, "ORACLE_FROZEN", principal.principal_id, content)
            conn.execute("UPDATE jobs SET state_version=state_version+1 WHERE job_id=?", (job["job_id"],))
        return {"oracle_bundle_id": bundle_id, "oracle_hash": digest, "frozen_status": "FROZEN", "blind": True,
                "state_version": self.job_for_change(oracle["change_id"])["state_version"]}

    def create_plan(self, change_id, principal, expected_state_version, obligations_spec=None):
        with self.db.immediate_tx() as conn:
            job = self._check(change_id, principal, expected_state_version, "owner", "verifier")
            risk = conn.execute("SELECT * FROM risk_assessments WHERE change_id=? AND assessment_phase='PREFLIGHT' ORDER BY rowid DESC LIMIT 1", (change_id,)).fetchone()
            if risk is None or job["job_state"] != "DESIGNING":
                raise CasConflictError("RISK_ASSESSMENT_REQUIRED")
            oracle = self._oracle_for_change(change_id)
            mandatory = {"R0": ["static"], "R1": ["static", "runtime_e2e"]}.get(risk["risk_class"], ["static", "ir_sim", "runtime_e2e"])
            spec = copy.deepcopy(obligations_spec) if obligations_spec is not None else {"required_stages": mandatory,
                "obligations": [{"obligation_id": str(uuid4()), "gate_type": "RUNTIME" if stage == "runtime_e2e" else "PREFLIGHT",
                    "check_type": stage, "expected_evidence_kind": {"static": "STATIC", "ir_sim": "SIMULATED", "runtime_e2e": "ACTUAL"}[stage],
                    "allowed_collector": {"static": "static-checker", "ir_sim": "logic-ir", "runtime_e2e": "pytest"}[stage]} for stage in mandatory]}
            # User proposals cannot strip mandatory checks by supplying stages only.
            supplied = spec.get("obligations", [])
            if any(not any(o.get("check_type") == stage and o.get("required", True) and o.get("applicable", True) for o in supplied) for stage in mandatory):
                raise PermissionError("PROTECTED_OBLIGATION_REMOVAL")
            contracts = {"static": ("PREFLIGHT", "STATIC", "static-checker"), "ir_sim": ("PREFLIGHT", "SIMULATED", "logic-ir"),
                         "runtime_e2e": ("RUNTIME", "ACTUAL", "pytest")}
            for obligation in supplied:
                expected = contracts.get(obligation.get("check_type"))
                if expected and tuple(obligation.get(k) for k in ("gate_type", "expected_evidence_kind", "allowed_collector")) != expected:
                    raise PermissionError("PROTECTED_COLLECTOR_CONTRACT")
            assessment = {"assessment_id": risk["assessment_id"], "risk_class": risk["risk_class"], "dimensions": parse_strict_json(risk["dimensions_json"])}
            plan = PlanService().create_and_freeze_plan(self.db, change_id, 1, assessment, oracle["oracle_bundle_id"], spec,
                                                       job["budget_limit_micro_usd"], risk["policy_hash"])
            conn.execute("UPDATE jobs SET active_plan_id=?,candidate_quarantined=0,state_version=state_version+1 WHERE job_id=?", (plan.plan_id, job["job_id"]))
        return {**plan.model_dump(mode="json"), "state_version": self.job_for_change(change_id)["state_version"]}

    def _load_plan(self, job):
        row = self._row("verification_plans", "plan_id", job["active_plan_id"])
        risk = self._row("risk_assessments", "assessment_id", row["risk_assessment_id"])
        oracle = self._row("oracle_bundles", "oracle_bundle_id", row["oracle_bundle_id"])
        data = {k: v for k, v in row.items() if k in VerificationPlanModel.model_fields}
        for key in ("required_stages", "not_applicable_stages", "excluded_scopes", "analysis_bounds"):
            data[key] = parse_strict_json(row[key + "_json"])
        plan = VerificationPlanModel(**data, risk_class=risk["risk_class"], oracle_frozen=oracle["frozen_status"] == "FROZEN")
        with self.db.read_conn() as conn:
            rows = conn.execute("SELECT * FROM obligations WHERE plan_id=?", (plan.plan_id,)).fetchall()
        obligations = [ObligationModel(**{**dict(r), "required": bool(r["required"]), "applicable": bool(r["applicable"])}) for r in rows]
        return plan, obligations, oracle

    def _manifest(self, job, gate_type, plan, oracle, model_hash=None, tree_hash=None, commands=None):
        snapshot = self._row("snapshots", "snapshot_id", job["snapshot_id"])
        manifest = RunManifestModel(job_id=job["job_id"], gate_type=gate_type, snapshot_hash=snapshot["snapshot_hash"],
            candidate_model_hash=model_hash, candidate_tree_hash=tree_hash, verification_plan_hash=plan.plan_hash,
            oracle_hash=oracle["oracle_hash"], scenario_set_hash=sha256_canonical(commands or []),
            toolchain_digest=sha256_canonical(CapabilityProbe.probe()), env_digest=snapshot["env_digest"], policy_hash=plan.policy_hash)
        with self.db.immediate_tx() as conn:
            data = manifest.model_dump()
            conn.execute("INSERT OR IGNORE INTO run_manifests(" + ",".join(data) + ") VALUES (" + ",".join("?" for _ in data) + ")", tuple(data.values()))
        return manifest

    def _evidence(self, job, manifest, obligation, result):
        with self.db.immediate_tx() as conn:
            step, attempt = str(uuid4()), str(uuid4())
            completed = result.get("execution_status", "COMPLETED") == "COMPLETED"
            failed = result.get("failed_count", 0) > 0 or result.get("decision") == "FAIL"
            succeeded = completed and not failed and result.get("collected_count", 1) > 0 and not result.get("skipped_required_count", 0)
            conn.execute("INSERT INTO steps(step_id,job_id,step_name,role,manifest_hash,step_status,lease_epoch,last_attempt_id) VALUES (?,?,?,'VERIFIER_RUN',?,?,1,?)",
                         (step, job["job_id"], obligation.obligation_id + ":" + step, manifest.manifest_hash,
                          "SUCCEEDED" if succeeded else "FAILED" if failed else "BLOCKED", attempt))
            conn.execute("INSERT INTO attempts(attempt_id,job_id,step_id,attempt_no,lease_epoch,execution_status,quality_status,dispatch_key,adapter_id) VALUES (?,?,?,1,1,?,?,?,?)",
                         (attempt, job["job_id"], step, "RETURNED" if completed else "FAILED",
                          "PASSED" if succeeded else "FAILED" if failed else "INCONCLUSIVE", attempt, obligation.allowed_collector))
            occurrence = self.cas.put_artifact(job["project_id"], job["job_id"], attempt, manifest.manifest_hash,
                "verification-report", obligation.allowed_collector, attempt, canonical_json_bytes(result))
            observation = ObservationModel(obligation_id=obligation.obligation_id, run_manifest_hash=manifest.manifest_hash,
                attempt_id=attempt, collector_id=obligation.allowed_collector, evidence_kind=obligation.expected_evidence_kind,
                execution_status=result.get("execution_status", "COMPLETED") if result.get("execution_status") != "INCOMPLETE" else "ERROR",
                collected_count=result.get("collected_count", 1), executed_count=result.get("executed_count", 1),
                skipped_required_count=result.get("skipped_required_count", 0), subcheck_failures=result.get("failed_count", 0),
                requirement_violated=result.get("decision") == "FAIL", bounds_exceeded=result.get("bounds_exceeded", False),
                unsupported_semantics=result.get("reason_code") == "UNSUPPORTED_SEMANTICS", evidence_occurrence_id=occurrence["occurrence_id"])
            data = observation.model_dump()
            data["manifest_hash"] = data.pop("run_manifest_hash")
            conn.execute("INSERT INTO observations(" + ",".join(data) + ") VALUES (" + ",".join("?" for _ in data) + ")", tuple(data.values()))
            return observation

    def evaluate_preflight(self, change_id, principal, expected_state_version, logic_ir=None, commands=None, fault_plan=None):
        with self.db.immediate_tx():
            job = self._check(change_id, principal, expected_state_version, "owner", "verifier")
            plan, obligations, oracle = self._load_plan(job)
            if job["job_state"] != "DESIGNING":
                raise CasConflictError("PREFLIGHT_REQUIRES_DESIGN")
            self._move(job["job_id"], "PREFLIGHT", principal.principal_id)
            model = validate_logic_ir(logic_ir) if logic_ir is not None else None
            manifest = self._manifest(job, "PREFLIGHT", plan, oracle, sha256_canonical(logic_ir) if model else None, commands=commands)
            observations = []
            snapshot = self._row("snapshots", "snapshot_id", job["snapshot_id"])
            for obligation in obligations:
                if obligation.gate_type != "PREFLIGHT":
                    continue
                if obligation.check_type == "static":
                    with self.db.read_conn() as conn:
                        errors = conn.execute("SELECT count(*) FROM snapshot_files WHERE snapshot_id=? AND parse_status='ERROR'", (job["snapshot_id"],)).fetchone()[0]
                    result = {"collected_count": snapshot["total_files"], "executed_count": snapshot["total_files"],
                              "failed_count": errors, "execution_status": "COMPLETED" if snapshot["inventory_status"] == "LISTED" else "ERROR"}
                elif obligation.check_type == "ir_sim" and model:
                    result = simulate_commands(model, commands or [], fault_plan=fault_plan)
                    if not commands:
                        result.update(collected_count=0, executed_count=0)
                else:
                    continue
                observations.append(self._evidence(job, manifest, obligation, result))
            decision = GateService().evaluate_gate("PREFLIGHT", plan, manifest, obligations, observations, plan.policy_hash)
            GateService.record_decision(self.db, decision)
            self._move(job["job_id"], {"PASS": "IMPLEMENTING", "FAIL": "REWORK", "HOLD": "WAITING"}[decision.decision], principal.principal_id)
            return {**decision.model_dump(mode="json"), "state_version": self.job_for_change(change_id)["state_version"]}

    def _frozen_tests(self, job, oracle):
        with self.db.read_conn() as conn:
            row = conn.execute("SELECT payload_json FROM event_ledger WHERE entity_id=? AND event_type='ORACLE_FROZEN' ORDER BY event_seq DESC LIMIT 1", (oracle["oracle_bundle_id"],)).fetchone()
        if row is None:
            raise ValueError("ORACLE_UNFROZEN")
        content = parse_strict_json(row[0])
        if sha256_canonical(content) != oracle["oracle_hash"]:
            raise ValueError("oracle_hash_mismatch")
        folder = self.cas_root / "frozen-oracles" / oracle["oracle_bundle_id"] / oracle["oracle_hash"][7:]
        folder.mkdir(parents=True, exist_ok=True)
        paths = []
        for i, ref in enumerate(content["tests"]):
            target = folder / f"test_{i}.py"
            data = self.cas.get_artifact_bytes(ref["blob_hash"], [job["project_id"]])
            if target.exists() and target.read_bytes() != data:
                raise ValueError("frozen_oracle_tampered")
            if not target.exists():
                target.write_bytes(data)
                target.chmod(0o444)
            paths.append(target)
        return paths

    def check_runtime_contract(self, project_id, snapshot_id, required_contracts, raw_events):
        """Compare approved DTO/path obligations with actual collector events."""
        snapshot = self._row("snapshots", "snapshot_id", snapshot_id)
        if snapshot["project_id"] != project_id:
            raise PermissionError("SNAPSHOT_ACCESS_DENIED")
        observed = {}
        for event in raw_events:
            if event.get("kind") == "contract" and isinstance(event.get("path"), str):
                observed.setdefault(event["path"], set()).update(event.get("fields", []))
        gaps = []
        with self.db.immediate_tx() as conn:
            for path, fields in required_contracts.items():
                missing = sorted(set(fields) - observed.get(path, set()))
                kind = "PATH_NOT_OBSERVED" if path not in observed else "FIELD_LOSS" if missing else None
                if kind:
                    gap = {"gap_id": str(uuid4()), "kind": kind, "required_ref": path, "missing_fields": missing}
                    gaps.append(gap)
                    conn.execute("INSERT INTO gaps(gap_id,project_id,snapshot_id,required_ref,observed_ref,kind,severity) "
                                 "VALUES (?,?,?,?,?,?,'BLOCKING_UNRESOLVED')",
                                 (gap["gap_id"], project_id, snapshot_id, path, _json(sorted(observed.get(path, set()))), kind))
        return {"decision": "HOLD" if gaps else "PASS", "gaps": gaps,
                "reason_codes": ["PATH_NOT_OBSERVED"] if gaps else []}

    def implement_and_verify(self, change_id, principal, expected_state_version, patches, diff_facts=None, timeout_sec=30):
        runner, adapter = VerificationRunner(), LocalPatchAdapter()
        try:
            with self.db.immediate_tx() as conn:
                job = self._check(change_id, principal, expected_state_version, "owner", "implementer", "verifier")
                if job["job_state"] != "IMPLEMENTING":
                    raise CasConflictError("PREFLIGHT_PASS_REQUIRED")
                plan, obligations, oracle = self._load_plan(job)
                intent = _required_row(conn, "change_intents", "change_id", change_id)
                base = self.cas_root / "snapshots" / job["snapshot_id"]
                candidate = adapter.prepare(base, parse_strict_json(intent["allowed_paths_json"]))
                collected = adapter.run(patches)
                guard = PatchGuard().inspect_patch(base, candidate, parse_strict_json(intent["allowed_paths_json"]),
                    parse_strict_json(intent["forbidden_paths_json"]), source_files(base), collected["files"])
                self._move(job["job_id"], "DIFF_RECLASSIFYING", principal.principal_id)
                facts = dict(diff_facts or {})
                # Annotated public model fields and function signatures are
                # observed from the diff, independent of caller risk hints.
                def signatures(root, rel):
                    if not (root / rel).exists() or not rel.endswith(".py"):
                        return {}
                    try:
                        tree = ast.parse((root / rel).read_bytes())
                    except (SyntaxError, ValueError):
                        return {}
                    result = {}
                    for node in tree.body:
                        if isinstance(node, ast.ClassDef):
                            fields = [(n.target.id, ast.dump(n.annotation)) for n in node.body
                                      if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)]
                            if fields:
                                result[node.name] = fields
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
                            result[node.name] = ast.dump(node.args)
                    return result
                if any(signatures(base, rel) != signatures(candidate, rel) for rel in guard.changed_paths if rel.endswith(".py")):
                    facts["shared_contract_changed"] = True
                reclassify = handle_post_diff_reclassify(self.db, job["job_id"], guard.changed_paths, facts, guard)
                if reclassify["candidate_quarantined"]:
                    return {"decision": "FAIL" if guard.violations else "HOLD", "gate_type": "RUNTIME",
                            "patch_guard": asdict(guard), "post_diff": reclassify,
                            "state_version": self.job_for_change(change_id)["state_version"]}
                self._move(job["job_id"], "VERIFYING", principal.principal_id)
                paths = self._frozen_tests(job, oracle)
                result = runner.run_pytest_verification(candidate, paths, timeout_sec=timeout_sec)
                contracts = {}
                for row in conn.execute("SELECT observable_spec_json FROM requirements WHERE project_id=? AND authority_status='APPROVED'", (job["project_id"],)):
                    contracts.update(parse_strict_json(row[0]).get("runtime_contracts", {}))
                contract_result = self.check_runtime_contract(job["project_id"], job["snapshot_id"], contracts, result.get("effects", []))
                if contract_result["gaps"]:
                    result.update(execution_status="ERROR", contract_gaps=contract_result["gaps"])
                manifest = self._manifest(job, "RUNTIME", plan, oracle, tree_hash=result["candidate_tree_hash"])
                # Reports and effect bytes are captured before temporary runner cleanup.
                result.pop("effect_journal_path", None)
                observations = []
                for obligation in obligations:
                    if obligation.gate_type != "RUNTIME" or obligation.check_type != "runtime_e2e":
                        continue
                    observations.append(self._evidence(job, manifest, obligation, result))
                    if result["failed_count"] and result["execution_status"] != "COMPLETED":
                        # Completed failing cases remain evidence even if another
                        # case/environment later errored or the process timed out.
                        failure = {**result, "execution_status": "COMPLETED", "collected_count": result["failed_count"],
                                   "executed_count": result["failed_count"], "skipped_required_count": 0}
                        observations.append(self._evidence(job, manifest, obligation, failure))
                decision = GateService().evaluate_gate("RUNTIME", plan, manifest, obligations, observations, plan.policy_hash)
                if result.get("policy_violation"):
                    decision.decision = "FAIL"
                    decision.reason_codes.append(ReasonCode.POLICY_VIOLATION)
                    decision.violated_properties.append("verifier_input_integrity")
                GateService.record_decision(self.db, decision)
                frozen = self.cas_root / "candidates" / job["job_id"] / result["candidate_tree_hash"][7:]
                frozen.mkdir(parents=True, exist_ok=True)
                copy_source(candidate, frozen)
                tree = {rel: base64.b64encode((candidate / rel).read_bytes()).decode() for rel in source_files(candidate)}
                artifact = self.cas.put_artifact(job["project_id"], job["job_id"], None, manifest.manifest_hash,
                    "candidate-tree", "verifier", manifest.manifest_hash, canonical_json_bytes(tree))
                self._move(job["job_id"], {"PASS": "APPROVAL_PENDING", "FAIL": "REWORK", "HOLD": "WAITING"}[decision.decision], principal.principal_id)
                return {**decision.model_dump(mode="json"), "verification": result, "patch_guard": asdict(guard),
                        "candidate_tree_hash": result["candidate_tree_hash"], "candidate_artifact": artifact["blob_hash"],
                        "state_version": self.job_for_change(change_id)["state_version"]}
        finally:
            runner.cleanup()
            adapter.cleanup()

    def approve(self, change_id, principal, expected_state_version, bindings=None):
        with self.db.immediate_tx() as conn:
            job = self._check(change_id, principal, expected_state_version, "reviewer")
            if job["job_state"] != "APPROVAL_PENDING":
                raise ApprovalInvalidError("RUNTIME_PASS_REQUIRED")
            current = _current_hashes(conn, job["job_id"])
            if not current or (bindings is not None and any(bindings.get(k) != current[k] for k in APPROVAL_BINDINGS)):
                raise ApprovalInvalidError()
            self._verify_candidate(job, current["candidate_tree_hash"])
            approval_id = ApprovalService.create_approval(self.db, job["job_id"], **current, approver_principal_id=principal.principal_id)
            self._move(job["job_id"], "APPROVED", principal.principal_id)
            return {"approval_id": approval_id, **current, "state_version": self.job_for_change(change_id)["state_version"]}

    def _verify_candidate(self, job, tree_hash):
        root = self.cas_root / "candidates" / job["job_id"] / tree_hash[7:]
        try:
            matches = compute_tree_hash(root, source_files(root), sha256_canonical([])) == tree_hash
        except (OSError, ValueError):
            matches = False
        if not matches:
            raise ApprovalInvalidError("CANDIDATE_TREE_DRIFT")
        return root

    def promote(self, change_id, principal, expected_state_version, approval_id, expected_baseline_version=0):
        # BaselineService owns approval invalidation durability; do not wrap its
        # invalidation exception in a transaction that rolls it back.
        job = self._check(change_id, principal, expected_state_version, "reviewer")
        approval = self._row("approvals", "approval_id", approval_id)
        if approval["job_id"] != job["job_id"] or job["job_state"] != "APPROVED":
            raise ApprovalInvalidError()
        try:
            root = self._verify_candidate(job, approval["candidate_tree_hash"])
        except ApprovalInvalidError:
            with self.db.immediate_tx() as conn:
                conn.execute("UPDATE approvals SET status='INVALIDATED',invalidation_reason='CANDIDATE_TREE_DRIFT' WHERE approval_id=? AND status='VALID'", (approval_id,))
            raise
        snapshot = snapshot_repository(self.db, job["project_id"], root, approval["candidate_tree_hash"])
        version = BaselineService.promote_baseline(self.db, job["project_id"], job["project_id"] + ":main",
            expected_baseline_version, snapshot["snapshot_id"], approval["candidate_tree_hash"], approval_id, principal.principal_id)
        self._move(job["job_id"], "BASELINED", principal.principal_id)
        return {"version": version, "snapshot_id": snapshot["snapshot_id"], "candidate_tree_hash": approval["candidate_tree_hash"],
                "state_version": self.job_for_change(change_id)["state_version"]}

    def record_engineering_decision(self, project_id, principal, **kwargs):
        self.authorize(project_id, principal)
        principal.require("owner", "reviewer")
        for field, table, key in (("change_id", "change_intents", "change_id"), ("snapshot_id", "snapshots", "snapshot_id")):
            if kwargs.get(field) and self._row(table, key, kwargs[field])["project_id"] != project_id:
                raise PermissionError("DECISION_SCOPE_MISMATCH")
        decision_id = DecisionRegistry().record_decision(self.db, project_id, **kwargs)
        return {"decision_id": decision_id, "revision": kwargs.get("revision", 1)}

    def record_outcome(self, decision_id, revision, change_id, principal, status, notes):
        job = self.job_for_change(change_id)
        self.authorize(job["project_id"], principal)
        principal.require("verifier", "reviewer")
        return DecisionRegistry().record_outcome(self.db, decision_id, revision, job["job_id"], status, notes)

    def list_decisions(self, project_id, principal):
        self.authorize(project_id, principal)
        with self.db.read_conn() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM engineering_decisions WHERE project_id=? ORDER BY created_event_seq", (project_id,))]

    def context_pack(self, project_id, snapshot_id, principal, role="ANALYZER", query="", **kwargs):
        self.authorize(project_id, principal)
        snapshot = self._row("snapshots", "snapshot_id", snapshot_id)
        if snapshot["project_id"] != project_id:
            raise PermissionError("SNAPSHOT_ACCESS_DENIED")
        return canonical_rag_result(asdict(ContextPackAssembler().assemble(self.db, RetrievalScope((project_id,), snapshot_id), role, query, **kwargs)))

    def get_artifact(self, blob_hash, project_id, principal):
        self.authorize(project_id, principal)
        return self.cas.get_artifact_bytes(blob_hash, [project_id])
