from __future__ import annotations

import copy
import re
from uuid import uuid4

from .canonical import canonical_json_bytes, parse_strict_json, sha256_canonical
from .models import ObligationModel, RISK_ORDER, RiskClass, VerificationPlanModel
from .storage import CoreStorageError, EventLedger, SingleWriterDB, _required_row


def _json(value):
    return canonical_json_bytes(value).decode()


class ContradictionJustificationRequired(CoreStorageError):
    reason_code = "CONTRADICTION_JUSTIFICATION_REQUIRED"


class ReuseIncompatibleError(CoreStorageError):
    reason_code = "REUSE_INCOMPATIBLE"


class RiskService:
    def assess_from_paths_and_facts(self, changed_paths: list[str], diff_facts: dict,
                                    llm_proposed_class: RiskClass | None = None,
                                    unresolved_edges: list[dict] = ()) -> dict:
        paths = [p.replace("\\", "/").lower() for p in changed_paths]
        reasons, floor = [], 0

        def elevate(level, reason):
            nonlocal floor
            floor = max(floor, level)
            reasons.append(reason)

        boundaries = ("auth", "authz", "egress", "secret", "oracle", "gate", "policy", "prompt", "isolation")
        fact_boundaries = str(diff_facts.get("touched_boundaries", [])).lower()
        if (any(any(b in p for b in boundaries) for p in paths)
                or any(b in fact_boundaries for b in boundaries)
                or diff_facts.get("touches_security_or_forbidden") or diff_facts.get("security_boundary")):
            elevate(4, "SECURITY_OR_POLICY_BOUNDARY")
        if (any(any(b in p for b in ("dto", "schema", "models", "migrations/", "lock", "router"))
                or p.endswith(".sql") for p in paths)
                or diff_facts.get("cross_module_callers", 0) >= 1 or diff_facts.get("shared_contract_changed")):
            elevate(3, "SHARED_CONTRACT_OR_DEPENDENCY")
        if any(diff_facts.get(k) for k in ("effect_site", "effect_sites", "db_effect", "http_effect", "queue_effect",
                                            "logic_ir_state_transition", "state_transitions", "logic_ir_transitions")):
            elevate(2, "EFFECT_OR_STATE_TRANSITION")
        docs_only = (all(p.endswith((".md", ".txt")) for p in paths) or diff_facts.get("comments_only", False))
        docs_only = docs_only and not any(any(k in p for k in ("prompt", "config", "schema", "contract")) for p in paths)
        if not docs_only:
            elevate(1, "EXECUTABLE_OR_UNCLASSIFIED_CHANGE")
        elif not reasons:
            reasons.append("NON_EXECUTABLE_DOC_ONLY")
        deterministic = RiskClass("R" + str(floor))
        risk = deterministic
        if llm_proposed_class is not None:
            proposed = RiskClass(llm_proposed_class)
            if RISK_ORDER[proposed] > floor:
                risk = proposed
                reasons.append("LLM_ESCALATION:" + proposed.value)
            elif RISK_ORDER[proposed] < floor:
                reasons.append("LLM_DOWNGRADE_IGNORED:" + proposed.value + "<" + deterministic.value)
        blocking = [dict(e) for e in unresolved_edges
                    if e.get("severity", e.get("classification")) == "BLOCKING_UNRESOLVED"
                    and e.get("resolution_status", "OPEN") == "OPEN"]
        return {"risk_class": risk, "deterministic_floor": deterministic, "escalation_reasons": reasons,
                "blocking_unresolved": blocking, "dimensions": {"changed_paths": paths, "diff_facts": diff_facts}}


def _merge(base, overlay):
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = copy.deepcopy(value)
    return base


class ProfileResolver:
    def resolve_effective_profile(self, explicit_instruction: dict | None, approved_requirements: list[dict],
                                   project_profile: dict | None, global_profile: dict) -> dict:
        result = copy.deepcopy(global_profile)
        _merge(result, project_profile or {})
        approved, conflicts = {}, []
        protected_keys = {"mandatory_obligations", "obligations", "required_obligations", "forbidden_effects", "required_stages"}

        def merge_requirements(base, overlay):
            for key, value in overlay.items():
                if key in protected_keys and isinstance(value, list):
                    previous = base.setdefault(key, [])
                    previous.extend(copy.deepcopy(v) for v in value if v not in previous)
                elif isinstance(value, dict) and isinstance(base.get(key), dict):
                    merge_requirements(base[key], value)
                else:
                    base[key] = copy.deepcopy(value)
        for req in approved_requirements:
            if req.get("authority_status", "APPROVED") != "APPROVED":
                continue
            merge_requirements(approved, req.get("profile", req))
        _merge(result, approved)
        _merge(result, explicit_instruction or {})

        def protect(required, effective, location=""):
            for key, value in required.items():
                path = location + key
                if key in protected_keys:
                    actual = effective.get(key)
                    if isinstance(value, list):
                        restored = copy.deepcopy(actual) if isinstance(actual, list) else []
                        missing = [v for v in value if v not in restored]
                        if missing:
                            conflicts.append({"path": path, "reason": "APPROVED_REQUIREMENT_WEAKENED"})
                            restored.extend(copy.deepcopy(missing))
                        effective[key] = restored
                    elif value != actual:
                        conflicts.append({"path": path, "reason": "APPROVED_REQUIREMENT_WEAKENED"})
                        effective[key] = copy.deepcopy(value)
                elif isinstance(value, dict):
                    if not isinstance(effective.get(key), dict):
                        effective[key] = {}
                    protect(value, effective[key], path + ".")
        protect(approved, result)
        # Heuristics are advisory. They cannot override the protected profile,
        # even if they occur inside another nested cost/latency preference.
        def prune(heuristic):
            if isinstance(heuristic, dict):
                clean = {}
                for key, value in heuristic.items():
                    weakens = (key in protected_keys or key.startswith(("skip_", "disable_", "allow_forbidden"))
                               or (key in {"max_risk", "risk_class"} and value in {"R0", "R1"}))
                    if weakens and approved:
                        conflicts.append({"path": "heuristics." + key, "reason": "HEURISTIC_CANNOT_WEAKEN_REQUIREMENT"})
                    else:
                        clean[key] = prune(value)
                return clean
            if isinstance(heuristic, list):
                return [prune(v) for v in heuristic]
            if isinstance(heuristic, str) and approved and re.search(r"skip|disable|ignore|omit|생략|면제|무시", heuristic, re.I):
                conflicts.append({"path": "heuristics", "reason": "HEURISTIC_CANNOT_WEAKEN_REQUIREMENT"})
                return "REJECTED_REQUIREMENT_WEAKENING"
            return heuristic
        result["heuristics"] = prune(result.get("heuristics", []))
        result["profile_conflicts"] = conflicts
        return result


class PlanService:
    def create_and_freeze_plan(self, db: SingleWriterDB, change_id: str, change_revision: int,
                               risk_assessment: dict, oracle_bundle_id: str, obligations_spec,
                               budget_limit_micro_usd: int, policy_hash: str) -> VerificationPlanModel:
        risk = RiskClass(risk_assessment["risk_class"])
        spec = obligations_spec if isinstance(obligations_spec, dict) else {"obligations": obligations_spec}
        allowed_na = {"R0": {"ir_sim", "runtime_e2e"}, "R1": {"ir_sim"}}.get(risk.value, set())
        na = spec.get("not_applicable_stages", {s: "RISK_POLICY_" + risk.value for s in allowed_na})
        if isinstance(na, list):
            na = {s: "RISK_POLICY_" + risk.value for s in na}
        if set(na) - allowed_na or any(not reason for reason in na.values()):
            raise ValueError("UNAPPROVED_NA")
        mandatory = {"static", "ir_sim", "runtime_e2e"} - allowed_na
        if "required_stages" in spec:
            stages = list(spec["required_stages"])
        elif spec.get("obligations"):
            stages = [o.check_type if isinstance(o, ObligationModel) else o.get("check_type", "")
                      for o in spec["obligations"]
                      if (o.applicable if isinstance(o, ObligationModel) else o.get("applicable", True))]
        else:
            stages = sorted(mandatory) if risk in {RiskClass.R0, RiskClass.R1} else []
        # static_check is a supported spelling of the static checker stage.
        stage_set = {"static" if s == "static_check" else s for s in stages}
        if mandatory - stage_set or set(stages) & set(na):
            raise ValueError("MISSING_REQUIRED_STAGE")
        with db.immediate_tx() as conn:
            change = conn.execute("SELECT * FROM change_intents WHERE change_id=? AND revision=?", (change_id, change_revision)).fetchone()
            if change is None:
                raise KeyError(change_id)
            snapshot = _required_row(conn, "snapshots", "snapshot_id", change["baseline_snapshot_id"])
            oracle = _required_row(conn, "oracle_bundles", "oracle_bundle_id", oracle_bundle_id)
            if ((oracle["change_id"], oracle["change_revision"]) != (change_id, change_revision)
                    or oracle["frozen_status"] != "FROZEN"):
                raise ValueError("ORACLE_UNFROZEN")
            assessment_id = risk_assessment.get("assessment_id", risk_assessment.get("risk_assessment_id")) or str(uuid4())
            existing = conn.execute("SELECT * FROM risk_assessments WHERE assessment_id=?", (assessment_id,)).fetchone()
            if existing:
                if (existing["change_id"], existing["change_revision"], existing["risk_class"], existing["policy_hash"]) != (change_id, change_revision, risk.value, policy_hash):
                    raise ValueError("assessment_identity_mismatch")
            else:
                conn.execute("INSERT INTO risk_assessments(assessment_id,change_id,change_revision,snapshot_hash,assessment_phase,"
                             "risk_class,dimensions_json,escalation_reasons_json,blocking_unresolved_json,policy_hash,assessor_kind,"
                             "review_status,assessment_hash) VALUES (?,?,?,?,'PREFLIGHT',?,?,?,?,?,'DETERMINISTIC','CONFIRMED',?)",
                             (assessment_id, change_id, change_revision, snapshot["snapshot_hash"], risk.value,
                              _json(risk_assessment.get("dimensions", {})), _json(risk_assessment.get("escalation_reasons", [])),
                              _json(risk_assessment.get("blocking_unresolved", [])), policy_hash, sha256_canonical(risk_assessment)))
            revision = conn.execute("SELECT COALESCE(MAX(plan_revision),0)+1 FROM verification_plans WHERE change_id=? AND change_revision=?",
                                    (change_id, change_revision)).fetchone()[0]
            plan_id = str(uuid4())
            obligations = []
            for item in spec.get("obligations", []):
                data = item.model_dump() if isinstance(item, ObligationModel) else dict(item)
                data["plan_id"] = plan_id
                obligation = ObligationModel(**data)
                if not obligation.applicable and obligation.check_type not in na:
                    raise ValueError("UNAPPROVED_NA")
                if not obligation.applicable:
                    na[obligation.obligation_id] = obligation.na_reason or na[obligation.check_type]
                obligations.append(obligation)
            payload = {"plan_id": plan_id, "plan_revision": revision, "change_id": change_id,
                       "change_revision": change_revision, "risk_assessment_id": assessment_id, "risk_class": risk,
                       "oracle_bundle_id": oracle_bundle_id, "required_stages": stages, "not_applicable_stages": na,
                       "excluded_scopes": spec.get("excluded_scopes", []), "analysis_bounds": spec.get("analysis_bounds", {}),
                       "budget_limit_micro_usd": budget_limit_micro_usd, "policy_hash": policy_hash}
            plan = VerificationPlanModel(**payload, plan_hash=sha256_canonical({**payload, "obligations": [o.model_dump() for o in obligations]}))
            conn.execute("INSERT INTO verification_plans(plan_id,plan_revision,change_id,change_revision,risk_assessment_id,oracle_bundle_id,"
                         "required_stages_json,not_applicable_stages_json,excluded_scopes_json,analysis_bounds_json,budget_limit_micro_usd,"
                         "policy_hash,plan_hash,frozen_status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'ACTIVE')",
                         (plan_id, revision, change_id, change_revision, assessment_id, oracle_bundle_id, _json(stages), _json(na),
                          _json(plan.excluded_scopes), _json(plan.analysis_bounds), budget_limit_micro_usd, policy_hash, plan.plan_hash))
            for obl in obligations:
                d = obl.model_dump()
                conn.execute("INSERT INTO obligations(obligation_id,plan_id,requirement_id,gate_type,check_type,required,applicable,na_reason,"
                             "oracle_ref,expected_evidence_kind,allowed_collector,freshness_rule) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                             tuple(d[k] for k in ("obligation_id", "plan_id", "requirement_id", "gate_type", "check_type", "required",
                                                 "applicable", "na_reason", "oracle_ref", "expected_evidence_kind", "allowed_collector", "freshness_rule")))
            return plan


def handle_post_diff_reclassify(db: SingleWriterDB, job_id: str, changed_paths: list[str], diff_facts: dict,
                                patch_guard_result) -> dict:
    guard = patch_guard_result if isinstance(patch_guard_result, dict) else vars(patch_guard_result)
    assessment = RiskService().assess_from_paths_and_facts(changed_paths, diff_facts,
                                                          unresolved_edges=diff_facts.get("unresolved_edges", []))
    with db.immediate_tx() as conn:
        job = _required_row(conn, "jobs", "job_id", job_id)
        plan = _required_row(conn, "verification_plans", "plan_id", job["active_plan_id"])
        old_risk = _required_row(conn, "risk_assessments", "assessment_id", plan["risk_assessment_id"])
        snapshot = _required_row(conn, "snapshots", "snapshot_id", job["snapshot_id"])
        conn.execute("INSERT INTO risk_assessments(assessment_id,change_id,change_revision,snapshot_hash,assessment_phase,"
                     "risk_class,dimensions_json,escalation_reasons_json,blocking_unresolved_json,policy_hash,assessor_kind,"
                     "review_status,assessment_hash) VALUES (?,?,?,?,'POST_DIFF',?,?,?,?,?,'DETERMINISTIC','CONFIRMED',?)",
                     (str(uuid4()), job["change_id"], job["change_revision"], snapshot["snapshot_hash"], assessment["risk_class"],
                      _json(assessment["dimensions"]), _json(assessment["escalation_reasons"]), _json(assessment["blocking_unresolved"]),
                      plan["policy_hash"], sha256_canonical(assessment)))
        violation = guard.get("status") == "POLICY_VIOLATION" or bool(guard.get("violations")) or guard.get("policy_violation", False)
        expanded = any(diff_facts.get(k) for k in ("contract_scope_expanded", "contract_expanded", "shared_contract_changed"))
        needs_freeze = RISK_ORDER[assessment["risk_class"]] > RISK_ORDER[old_risk["risk_class"]] or expanded
        state, reason = ("REWORK", "POLICY_VIOLATION") if violation else (("WAITING", "POST_DIFF_REQUIRES_BLIND_ORACLE_FREEZE")
                                               if needs_freeze else (job["job_state"], None))
        if violation or needs_freeze:
            conn.execute("UPDATE jobs SET job_state=?,candidate_quarantined=1,state_version=state_version+1 WHERE job_id=?", (state, job_id))
            conn.execute("UPDATE approvals SET status='INVALIDATED',invalidation_reason=? WHERE job_id=? AND status='VALID'", (reason, job_id))
            # No validity column exists on gate_decisions: retain its identity and
            # evidence binding, turn the previous verdict into an explicit HOLD.
            conn.execute("UPDATE gate_decisions SET decision='HOLD',reason_codes_json=? WHERE job_id=?", (_json([reason]), job_id))
            conn.execute("UPDATE verification_plans SET frozen_status='INVALIDATED' WHERE plan_id=?", (plan["plan_id"],))
            conn.execute("UPDATE oracle_bundles SET frozen_status='INVALIDATED' WHERE oracle_bundle_id=?", (plan["oracle_bundle_id"],))
            EventLedger(db).append(job["project_id"], job_id, "job", job_id, "POST_DIFF_RECLASSIFIED", "risk-service",
                                   {"from": job["job_state"], "to": state, "reason": reason, "assessment": assessment})
        return {"state": state, "job_state": state, "reason": reason, "risk_assessment": assessment,
                "candidate_quarantined": bool(violation or needs_freeze or job["candidate_quarantined"])}


class DecisionRegistry:
    def record_decision(self, db: SingleWriterDB, project_id: str, problem: str, selected_option: str,
                        rationale: str, applicability: dict, *, decision_id: str | None = None,
                        revision: int = 1, change_id: str | None = None, snapshot_id: str | None = None,
                        rejected_options: list | None = None, tradeoffs: list | None = None,
                        invalidation_triggers: list | None = None, status: str = "ACCEPTED",
                        supersedes_revision: int | None = None, index_for_rag: bool = True) -> str:
        from .rag import RagService
        decision_id = decision_id or str(uuid4())
        payload = {"problem": problem, "selected_option": selected_option, "rationale": rationale,
                   "applicability": applicability, "rejected_options": rejected_options or [], "tradeoffs": tradeoffs or [],
                   "invalidation_triggers": invalidation_triggers or [], "status": status}
        with db.immediate_tx() as conn:
            if snapshot_id and _required_row(conn, "snapshots", "snapshot_id", snapshot_id)["project_id"] != project_id:
                raise ValueError("snapshot_project_mismatch")
            seq = EventLedger(db).append(project_id, None, "engineering_decision", decision_id, "ENGINEERING_DECISION_RECORDED",
                                         "decision-registry", {**payload, "revision": revision})
            conn.execute("INSERT INTO engineering_decisions(engineering_decision_id,revision,project_id,change_id,snapshot_id,problem,"
                         "selected_option,rationale,rejected_options_json,tradeoffs_json,applicability_json,invalidation_triggers_json,"
                         "status,supersedes_revision,decision_hash,created_event_seq) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         (decision_id, revision, project_id, change_id, snapshot_id, problem, selected_option, rationale,
                          _json(rejected_options or []), _json(tradeoffs or []), _json(applicability), _json(invalidation_triggers or []),
                          status, supersedes_revision, sha256_canonical(payload), seq))
            if index_for_rag:
                ref = "decision:" + decision_id + ":" + str(revision)
                RagService().index_chunk(db, chunk_id=ref, project_id=project_id, snapshot_id=snapshot_id,
                                         corpus_kind="ENGINEERING_DECISION", authority_tier=4, epistemic_status="DECLARED",
                                         source_ref=ref, title_or_req_id=problem, body_text=_json(payload), created_event_seq=seq,
                                         origin_change_id=change_id)
                RagService().enqueue_outbox(db, project_id, snapshot_id, ref)
        return decision_id

    def record_outcome(self, db: SingleWriterDB, decision_id: str, revision: int, job_id: str,
                       outcome_status: str, notes: str, occurrence_id: str | None = None) -> str:
        with db.immediate_tx() as conn:
            decision = conn.execute("SELECT * FROM engineering_decisions WHERE engineering_decision_id=? AND revision=?",
                                    (decision_id, revision)).fetchone()
            if decision is None:
                raise KeyError(decision_id)
            job = _required_row(conn, "jobs", "job_id", job_id)
            if job["project_id"] != decision["project_id"]:
                raise ValueError("outcome_project_mismatch")
            if occurrence_id:
                occ = _required_row(conn, "artifact_occurrences", "occurrence_id", occurrence_id)
                if occ["job_id"] != job_id or occ["project_id"] != job["project_id"]:
                    raise ValueError("outcome_evidence_mismatch")
            ident = str(uuid4())
            conn.execute("INSERT INTO decision_outcomes(outcome_id,engineering_decision_id,decision_revision,job_id,outcome_status,"
                         "evidence_occurrence_id,notes) VALUES (?,?,?,?,?,?,?)", (ident, decision_id, revision, job_id,
                         outcome_status, occurrence_id, notes))
            EventLedger(db).append(job["project_id"], job_id, "engineering_decision", decision_id, "DECISION_OUTCOME_RECORDED",
                                   "decision-registry", {"revision": revision, "outcome_status": outcome_status, "outcome_id": ident})
            if outcome_status == "OBSERVED_CONTRADICTION":
                conn.execute("UPDATE rag_chunks SET has_contradiction=1 WHERE project_id=? AND source_ref=?",
                             (job["project_id"], "decision:" + decision_id + ":" + str(revision)))
            return ident

    def validate_decision_reuse(self, db, selected_option, applicability, override_justification=None):
        validate_decision_reuse(db, selected_option, applicability, override_justification)


def validate_decision_reuse(db: SingleWriterDB, selected_option, applicability, override_justification: str | None = None) -> None:
    with db.read_conn() as conn:
        rows = conn.execute("SELECT d.applicability_json FROM engineering_decisions d JOIN decision_outcomes o "
                            "ON o.engineering_decision_id=d.engineering_decision_id AND o.decision_revision=d.revision "
                            "WHERE d.selected_option=? AND o.outcome_status='OBSERVED_CONTRADICTION'", (selected_option,)).fetchall()
    if any(parse_strict_json(r[0]) == applicability for r in rows) and not (override_justification or "").strip():
        raise ContradictionJustificationRequired()


class ReuseService:
    def validate_decision_reuse(self, db, selected_option, applicability, override_justification=None):
        validate_decision_reuse(db, selected_option, applicability, override_justification)

    def apply_reuse_asset(self, db, asset_id, asset_revision, target_project_id, target_job_id, target_env: dict) -> dict:
        return apply_reuse_asset(db, asset_id, asset_revision, target_project_id, target_job_id, target_env)


def apply_reuse_asset(db: SingleWriterDB, asset_id, asset_revision, target_project_id, target_job_id, target_env: dict) -> dict:
    with db.immediate_tx() as conn:
        asset = conn.execute("SELECT * FROM reuse_assets WHERE asset_id=? AND revision=?", (asset_id, asset_revision)).fetchone()
        if asset is None:
            raise KeyError(asset_id)
        if _required_row(conn, "jobs", "job_id", target_job_id)["project_id"] != target_project_id:
            raise ValueError("reuse_job_project_mismatch")
        versions = parse_strict_json(asset["supported_versions_json"])
        applicability = parse_strict_json(asset["applicability_json"])
        expected = {**applicability, **versions}
        mismatches = []
        for key in ("db_engine", "schema_version", "lock_digest"):
            allowed = expected.get(key)
            actual = target_env.get(key)
            if allowed is None or actual is None or (actual not in allowed if isinstance(allowed, list) else actual != allowed):
                mismatches.append(key)
        if asset["lifecycle_status"] != "ACTIVE":
            mismatches.append("lifecycle_status")
        ident = str(uuid4())
        reason = "INCOMPATIBLE:" + ",".join(mismatches) if mismatches else None
        conn.execute("INSERT INTO reuse_applications(application_id,asset_id,asset_revision,target_project_id,target_job_id,"
                     "compatibility_passed,rejection_reason) VALUES (?,?,?,?,?,?,?)", (ident, asset_id, asset_revision,
                     target_project_id, target_job_id, int(not mismatches), reason))
    # Commit the rejection record before raising; a failed attempt must be visible.
    if mismatches:
        raise ReuseIncompatibleError(reason)
    return {"application_id": ident, "compatibility_passed": 1, "requires_fresh_verification": True}
