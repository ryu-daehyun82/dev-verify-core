from __future__ import annotations

import pytest

from dev_verify_core.storage import SingleWriterDB


@pytest.fixture
def db(tmp_path):
    db = SingleWriterDB(tmp_path / "core.db")
    db.init_schema()
    with db.immediate_tx() as conn:
        for suffix in ("", "2"):
            project, snapshot, change, profile = (name + suffix for name in ("p", "s", "c", "profile"))
            risk, oracle, plan, job, step, attempt = (name + suffix for name in ("risk", "oracle", "plan", "j", "step", "a"))
            conn.execute("INSERT INTO projects(project_id,security_domain_id,owner_principal_id,name,canonical_repo_root,policy_ref) "
                         "VALUES (?, 'domain', 'owner', ?, ?, 'policy')", (project, project, str(tmp_path / project)))
            conn.execute("INSERT INTO snapshots(snapshot_id,project_id,base_commit_oid,exclusion_policy_hash,dependency_lock_hash,"
                         "env_digest,snapshot_hash,inventory_status) VALUES (?,?,'oid','exclude','lock','env',?,'LISTED')",
                         (snapshot, project, "snapshot" + suffix))
            conn.execute("INSERT INTO development_profiles(profile_id,revision,owner_ref,scope,goals_json,priorities_json,"
                         "heuristics_json,stop_rules_json,escalation_rules_json,review_status,profile_hash,effective_from) "
                         "VALUES (?,1,'owner','PROJECT','[]','[]','[]','[]','[]','ACCEPTED','profilehash','2026-12-11')", (profile,))
            conn.execute("INSERT INTO change_intents(change_id,revision,project_id,baseline_snapshot_id,change_types_json,"
                         "requirement_refs_json,preserved_contracts_json,intended_deltas_json,allowed_paths_json,profile_id,"
                         "profile_revision,risk_policy_version,epistemic_status,intent_hash) "
                         "VALUES (?,1,?,?,'[]','[]','[]','[]','[]',?,1,'1','CONFIRMED','intent')", (change, project, snapshot, profile))
            conn.execute("INSERT INTO risk_assessments(assessment_id,change_id,change_revision,snapshot_hash,assessment_phase,"
                         "risk_class,dimensions_json,policy_hash,assessor_kind,review_status,assessment_hash) "
                         "VALUES (?,?,1,?,'PREFLIGHT','R0','{}','policy','DETERMINISTIC','CONFIRMED','riskhash')",
                         (risk, change, "snapshot" + suffix))
            conn.execute("INSERT INTO oracle_bundles(oracle_bundle_id,change_id,change_revision,bundle_revision,requirements_hash,"
                         "invariants_json,forbidden_effects_json,normalization_policy_json,frozen_status,oracle_hash) "
                         "VALUES (?,?,1,1,'req','[]','[]','{}','FROZEN','oraclehash')", (oracle, change))
            conn.execute("INSERT INTO verification_plans(plan_id,plan_revision,change_id,change_revision,risk_assessment_id,"
                         "oracle_bundle_id,required_stages_json,analysis_bounds_json,budget_limit_micro_usd,policy_hash,plan_hash,"
                         "frozen_status) VALUES (?,1,?,1,?,?,'[]','{}',100,'policy','planhash','ACTIVE')", (plan, change, risk, oracle))
            conn.execute("INSERT INTO jobs(job_id,project_id,change_id,change_revision,snapshot_id,active_plan_id,job_state,"
                         "authz_snapshot_hash,budget_limit_micro_usd) VALUES (?,?,?,1,?,?,'SNAPSHOTTED','authz',100)",
                         (job, project, change, snapshot, plan))
            conn.execute("INSERT INTO steps(step_id,job_id,step_name,role,manifest_hash,step_status,lease_epoch,last_attempt_id) "
                         "VALUES (?,?,'verify','VERIFIER_RUN',?,'QUEUED',1,?)", (step, job, "manifest" + suffix, attempt))
            conn.execute("INSERT INTO attempts(attempt_id,job_id,step_id,attempt_no,lease_epoch,execution_status,dispatch_key,adapter_id) "
                         "VALUES (?,?,?,1,1,'PLANNED',?,'local')", (attempt, job, step, "dispatch" + suffix))
            conn.execute("INSERT INTO run_manifests(manifest_hash,job_id,gate_type,snapshot_hash,candidate_tree_hash,"
                         "verification_plan_hash,oracle_hash,scenario_set_hash,toolchain_digest,env_digest,policy_hash,profile_revision) "
                         "VALUES (?,?,'RUNTIME',?,'tree','planhash','oraclehash','scenarios','tools','env','policy',1)",
                         ("manifest" + suffix, job, "snapshot" + suffix))
    try:
        yield db
    finally:
        db.checkpoint_truncate()
