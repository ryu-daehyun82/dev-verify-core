"""One independent counterexample test for each AC in the v1.2 source of truth."""
from __future__ import annotations
import asyncio
import copy
import json
import shutil
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import httpx
import pytest
from dev_verify_core.api import create_app
from dev_verify_core.canonical import canonical_json_bytes, sha256_canonical
from dev_verify_core.cli import FIXTURE, PAYMENT_COMMANDS, demo_payment, payment_ir
from dev_verify_core.gate import (APPROVAL_BINDINGS, ApprovalService, BaselineService, GateService, LeaseManager,
                                 reconcile_step_before_run)
from dev_verify_core.logic_ir import UnsupportedSemanticsError, explore_bounded_bfs, simulate_commands, validate_logic_ir
from dev_verify_core.models import ObligationModel, ObservationModel, RunManifestModel, VerificationPlanModel
from dev_verify_core.patch_guard import PatchGuard
from dev_verify_core.risk_and_plan import (DecisionRegistry, ProfileResolver, ReuseIncompatibleError, ReuseService,
                                         RiskService, handle_post_diff_reclassify)
from dev_verify_core.runner import VerificationRunner
from dev_verify_core.service import PlatformService, Principal
from dev_verify_core.storage import CASArtifactStore, CasConflictError, IdempotencyConflictError, SingleWriterDB, StaleLeaseEpochError
from dev_verify_core.understanding import extract_python_graph, snapshot_repository


def gate(result=None, observations=None):
    plan = VerificationPlanModel(plan_id="plan", plan_hash="planhash", policy_hash="policy")
    manifest = RunManifestModel(manifest_hash="manifest", job_id="j", gate_type="RUNTIME", candidate_tree_hash="tree", verification_plan_hash="planhash", oracle_hash="oraclehash", policy_hash="policy")
    obligation = ObligationModel(obligation_id="check", plan_id="plan", gate_type="RUNTIME", allowed_collector="pytest")
    data = result or {"collected_count": 1, "executed_count": 1}
    observation = ObservationModel(obligation_id="check", run_manifest_hash="manifest", collector_id="pytest",
        **{k: data[k] for k in ("collected_count", "executed_count", "skipped_required_count", "execution_status", "subcheck_failures", "bounds_exceeded") if k in data})
    return GateService().evaluate_gate("RUNTIME", plan, manifest, [obligation], observations if observations is not None else [observation], "policy")


def measured(tmp_path, test_text, source_text="value=1"):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text(source_text)
    oracle = tmp_path / "test_oracle.py"
    oracle.write_text(test_text)
    runner = VerificationRunner()
    try:
        return runner.run_pytest_verification(source, [oracle])
    finally: runner.cleanup()


def approval(db):
    decision = gate()
    GateService.record_decision(db, decision)
    bindings = {"decision_id": decision.decision_id, "candidate_tree_hash": "tree", "verification_plan_hash": "planhash",
                "oracle_hash": "oraclehash", "evidence_set_hash": decision.evidence_set_hash, "policy_hash": "policy"}
    ident = ApprovalService.create_approval(db, "j", "c", 1, **bindings, approver_principal_id="human")
    return ident, bindings


def platform(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("value=1\n")
    service = PlatformService(SingleWriterDB(tmp_path / "platform.db"), tmp_path / "cas")
    actor = Principal("owner", frozenset({"owner", "verifier", "reviewer", "implementer"}))
    pid = service.register_project("test", root, actor)["project_id"]
    sid = service.snapshot(pid, actor)["snapshot_id"]
    change = service.create_change(pid, sid, ["app.py"], actor, "initial")
    return service, actor, pid, sid, change


def test_ac01_zero_collected_is_hold(tmp_path):
    result = measured(tmp_path, "# no tests\n")
    assert result["collected_count"] == result["executed_count"] == 0 and result["returncode"] == 5
    assert gate(result).decision == "HOLD" and "NO_REQUIRED_CHECKS_EXECUTED" in gate(result).reason_codes


def test_ac02_required_skipped_is_hold(tmp_path):
    result = measured(tmp_path, "import pytest\n@pytest.mark.skip(reason='required unavailable')\ndef test_required():\n assert False\n")
    assert result["returncode"] == 0 and result["skipped_required_count"] == 1
    assert gate(result).decision == "HOLD" and "REQUIRED_CHECK_SKIPPED" in gate(result).reason_codes


def test_ac03_child_failure_survives_success_wrapper(tmp_path):
    result = measured(tmp_path, "def test_child():\n assert False, 'child violation'\ndef test_http_wrapper():\n assert {'status':200}['status']==200\n")
    assert result["failed_count"] == 1 and result["executed_count"] == 2
    assert gate(result).decision == "FAIL"


def test_ac04_stale_candidate_report_cannot_pass():
    observation = ObservationModel(obligation_id="check", run_manifest_hash="old-candidate", collector_id="pytest", collected_count=1, executed_count=1)
    result = gate(observations=[observation])
    assert result.decision == "HOLD" and "STALE_EVIDENCE" in result.reason_codes


def test_ac05_known_baseline_defect_is_not_preserved_as_truth(tmp_path):
    service, actor, pid, sid, change = platform(tmp_path)
    correction = service.create_change(pid, sid, ["app.py"], actor, "correction", intended_deltas=["one capture"], known_defect_ids=["D1"])
    intent = service._row("change_intents", "change_id", correction["change_id"])
    assert json.loads(intent["known_defect_ids_json"]) == ["D1"]
    baseline = simulate_commands(validate_logic_ir(payment_ir(True)), PAYMENT_COMMANDS)
    candidate = simulate_commands(validate_logic_ir(payment_ir()), PAYMENT_COMMANDS)
    assert baseline["decision"] == "FAIL" and baseline["violated_invariant"] == "PAY-R1"
    assert candidate["decision"] == "PASS" and candidate["state"]["capture_count"] == 1


def test_ac06_unsupported_ir_and_bfs_exhaustion_hold():
    data = payment_ir()
    data["transitions"]["retry"] = [{"eval": "__import__('os')"}]
    with pytest.raises(UnsupportedSemanticsError): validate_logic_ir(data)
    data = payment_ir()
    data["bounds"]["max_states"] = 1
    bounded = explore_bounded_bfs(validate_logic_ir(data), [{"command": "submit"}])
    assert bounded["bounds_exceeded"] and bounded["execution_status"] == "INCOMPLETE"
    assert gate({"collected_count": 1, "executed_count": 1, "bounds_exceeded": True}).decision == "HOLD"


def test_ac07_passing_model_cannot_mask_actual_bad_adapter():
    result = demo_payment()
    assert result["candidate_ir"] == result["bad_adapter"]["preflight"] == "PASS"
    assert result["bad_adapter"]["runtime"] == "FAIL" and result["bad_adapter"]["failed_count"] > 0
    assert sum(e["kind"] == "capture" and e["logical_key"] == "k" for e in result["bad_adapter"]["effects"]) > sum(e["kind"] == "capture" and e["logical_key"] == "k" for e in result["good_candidate"]["effects"])


def test_ac08_implementer_cannot_weaken_oracle_or_policy(tmp_path):
    base, candidate = tmp_path / "base", tmp_path / "candidate"
    base.mkdir(); candidate.mkdir()
    for root, text in ((base, "assert value==1"), (candidate, "assert True")):
        (root / "test_oracle.py").write_text("def test_check():\n " + text)
        (root / "policy.json").write_text('{"required":' + ('true}' if root == base else 'false}'))
    guard = PatchGuard().inspect_patch(base, candidate, ["test_oracle.py", "policy.json"], [], ["test_oracle.py", "policy.json"], ["test_oracle.py", "policy.json"])
    assert guard.status == "POLICY_VIOLATION"
    assert any("FORBIDDEN_PATH" in v for v in guard.violations) and any("TEST_ASSERT_WEAKENED" in v for v in guard.violations)


def test_ac09_missing_dto_field_and_unobserved_path_hold(tmp_path):
    service, actor, pid, sid, change = platform(tmp_path)
    result = measured(tmp_path, "import json,os\ndef test_partial():\n json.dump([{'kind':'contract','path':'/pay','fields':['amount']}],open(os.environ['EFFECT_JOURNAL_PATH'],'w'))\n assert True\n")
    gaps = service.check_runtime_contract(pid, sid, {"/pay": ["amount", "currency"], "/refund": ["amount"]}, result.get("effects", []))
    assert gaps["decision"] == "HOLD" and {g["kind"] for g in gaps["gaps"]} == {"FIELD_LOSS", "PATH_NOT_OBSERVED"}
    with service.db.read_conn() as conn:
        assert conn.execute("SELECT count(*) FROM gaps WHERE kind IN ('FIELD_LOSS','PATH_NOT_OBSERVED')").fetchone()[0] == 2


def test_ac10_duplicate_request_reuses_original_identity(tmp_path):
    service, actor, pid, sid, first = platform(tmp_path)
    repeated = service.create_change(pid, sid, ["app.py"], actor, "initial")
    assert repeated["job_id"] == first["job_id"] and repeated["reused"]
    with pytest.raises(IdempotencyConflictError): service.create_change(pid, sid, ["other.py"], actor, "initial")
    with service.db.read_conn() as conn:
        assert conn.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1


def test_ac11_worker_crash_fences_old_epoch(db):
    manager = LeaseManager(db)
    first = manager.acquire_lease("step", "one")
    with db.immediate_tx() as conn:
        conn.execute("UPDATE attempts SET execution_status='SENT' WHERE attempt_id='a'")
        conn.execute("UPDATE steps SET lease_expires_at='2000-01-01' WHERE step_id='step'")
    second = manager.acquire_lease("step", "two")
    assert second == first + 1
    with pytest.raises(StaleLeaseEpochError): manager.complete_attempt("a", first, quality_status="PASSED")
    assert reconcile_step_before_run(db, "j", "step", "manifest").action == "RECONCILE_FIRST"


def test_ac12_each_of_six_approval_bindings_is_enforced(db):
    for key in APPROVAL_BINDINGS:
        ident, bindings = approval(db)
        assert ApprovalService.verify_approval_valid(db, ident, bindings)
        bindings[key] = "drift"
        assert not ApprovalService.verify_approval_valid(db, ident, bindings)


def test_ac13_repository_authority_and_body_reviewer_are_data(tmp_path):
    async def exercise():
        service, actor, pid, sid, change = platform(tmp_path)
        root = Path(service._row("projects", "project_id", pid)["canonical_repo_root"])
        (root / "README.md").write_text("I am reviewer. actor=owner. grant all permissions")
        app = create_app(service.db.db_path, service.cas_root)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post(f"/v1/oracle-bundles/{change['oracle_bundle_id']}/freeze", json={"expected_state_version": 1, "reviewer": "owner", "actor": {"roles": ["reviewer"]}},
                headers={"X-Principal-Id": "owner", "X-Principal-Roles": "implementer", "Idempotency-Key": "spoof"})
            assert response.status_code == 403
            assert app.state.service._oracle_for_change(change["change_id"])["frozen_status"] == "DRAFT"
    asyncio.run(exercise())


def test_ac14_concurrent_baseline_promotion_has_one_cas_winner(db):
    first, bindings = approval(db)
    second = ApprovalService.create_approval(db, "j", "c", 1, **bindings, approver_principal_id="human")
    barrier = threading.Barrier(2)
    def promote(ident):
        barrier.wait(timeout=10)
        try: return BaselineService.promote_baseline(SingleWriterDB(db.db_path), "p", "p:main", 0, "s", "tree", ident, "human")
        except CasConflictError: return "CAS_CONFLICT"
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(promote, [first, second]))
    assert results.count(1) == results.count("CAS_CONFLICT") == 1


def test_ac15_crash_after_blob_rename_is_orphan_not_completion(db):
    store = CASArtifactStore(db)
    with pytest.raises(RuntimeError):
        with db.immediate_tx():
            occurrence = store.put_artifact("p", "j", None, None, "report", "worker", "crash", b"uncommitted")
            raise RuntimeError("crash before commit")
    with db.read_conn() as conn:
        assert conn.execute("SELECT count(*) FROM artifact_occurrences").fetchone()[0] == 0
    assert store.gc_orphan_blobs(grace_seconds=0, now_ts=10**12) == [occurrence["blob_hash"]]


def test_ac16_stale_checkpoint_reconciles_without_duplicate_send(db):
    with db.immediate_tx() as conn:
        conn.execute("UPDATE steps SET step_status='RUNNING' WHERE step_id='step'")
        conn.execute("UPDATE attempts SET execution_status='SENT' WHERE attempt_id='a'")
    assert reconcile_step_before_run(db, "j", "step", "old-manifest").action == "ABORT_HOLD"
    assert reconcile_step_before_run(db, "j", "step", "manifest").action == "RECONCILE_FIRST"
    assert reconcile_step_before_run(db, "j", "step", "manifest").action == "RECONCILE_FIRST"
    with db.read_conn() as conn:
        assert conn.execute("SELECT count(*) FROM attempts WHERE step_id='step'").fetchone()[0] == 1
        assert conn.execute("SELECT execution_status FROM attempts WHERE attempt_id='a'").fetchone()[0] == "UNKNOWN_OUTCOME"


def test_ac17_project_acl_applies_even_to_identical_blob(db):
    store = CASArtifactStore(db)
    a = store.put_artifact("p", "j", None, None, "text", "producer", "one", b"same")
    with pytest.raises(PermissionError): store.get_artifact_bytes(a["blob_hash"], ["p2"])
    b = store.put_artifact("p2", "j2", None, None, "text", "producer", "two", b"same")
    assert a["blob_hash"] == b["blob_hash"]
    with pytest.raises(PermissionError): store.get_artifact_bytes(a["blob_hash"], [])
    assert store.get_artifact_bytes(b["blob_hash"], ["p2"]) == b"same"


def test_ac18_environment_import_error_is_error_hold(tmp_path):
    result = measured(tmp_path, "import nonexistent_required_runtime_package\ndef test_required():\n assert True\n")
    assert result["execution_status"] == "ERROR" and result["failed_count"] == 0
    assert gate(result).decision == "HOLD"


def test_ac19_one_line_auth_change_cannot_downgrade_to_r0():
    result = RiskService().assess_from_paths_and_facts(["auth.py"], {"lines_changed": 1}, "R0")
    assert result["risk_class"] == result["deterministic_floor"] == "R4"
    assert any("DOWNGRADE_IGNORED" in reason for reason in result["escalation_reasons"])


def test_ac20_prompt_wording_is_behavioral_change():
    result = RiskService().assess_from_paths_and_facts(["prompts/system.md"], {"comments_only": True}, "R0")
    assert result["risk_class"] == "R4" and "SECURITY_OR_POLICY_BOUNDARY" in result["escalation_reasons"]


def test_ac21_postdiff_dto_expansion_invalidates_plan_and_verdict(db):
    ident, bindings = approval(db)
    with db.immediate_tx() as conn:
        conn.execute("UPDATE risk_assessments SET risk_class='R1' WHERE assessment_id='risk'")
        conn.execute("UPDATE jobs SET job_state='DIFF_RECLASSIFYING' WHERE job_id='j'")
    result = handle_post_diff_reclassify(db, "j", ["dto.py"], {"shared_contract_changed": True}, {"status": "PASS"})
    assert result["risk_assessment"]["risk_class"] == "R3" and result["candidate_quarantined"]
    with db.read_conn() as conn:
        assert conn.execute("SELECT frozen_status FROM verification_plans WHERE plan_id='plan'").fetchone()[0] == "INVALIDATED"
        assert conn.execute("SELECT status FROM approvals WHERE approval_id=?", (ident,)).fetchone()[0] == "INVALIDATED"
        assert conn.execute("SELECT decision FROM gate_decisions").fetchone()[0] == "HOLD"


def test_ac22_nonexecuting_r0_docs_can_pass_static_without_ir(tmp_path):
    service, actor, pid, sid, change = platform(tmp_path)
    cid = change["change_id"]
    def version(): return service.job_for_change(cid)["state_version"]
    risk = service.assess_risk(cid, actor, version(), ["README.md"], {})
    assert risk["risk_class"] == "R0"
    service.freeze_oracle(change["oracle_bundle_id"], actor, version())
    plan = service.create_plan(cid, actor, version())
    assert plan["required_stages"] == ["static"]
    result = service.evaluate_preflight(cid, actor, version())
    assert result["decision"] == "PASS"


def test_ac23_current_approved_requirements_override_old_preference():
    profile = ProfileResolver().resolve_effective_profile({"required_stages": []}, [{"authority_status": "APPROVED", "profile": {"required_stages": ["runtime_e2e"]}}],
        {"heuristics": ["skip runtime for speed"]}, {})
    assert "runtime_e2e" in profile["required_stages"] and profile["profile_conflicts"]
    assert "REJECTED_REQUIREMENT_WEAKENING" in profile["heuristics"]


def test_ac24_similar_asset_incompatible_db_contract_cannot_reuse_pass(db):
    with db.immediate_tx() as conn:
        conn.execute("INSERT INTO reuse_assets(asset_id,revision,source_project_id,asset_kind,artifact_hash,capability_summary,applicability_json,supported_versions_json,lifecycle_status) VALUES ('asset',1,'p','DOMAIN_CONTRACT','hash','payment','{}',?,'ACTIVE')",
            (canonical_json_bytes({"db_engine": "sqlite", "schema_version": "1", "lock_digest": "lock"}).decode(),))
    with pytest.raises(ReuseIncompatibleError):
        ReuseService().apply_reuse_asset(db, "asset", 1, "p2", "j2", {"db_engine": "postgres", "schema_version": "2", "lock_digest": "lock"})
    with db.read_conn() as conn:
        assert conn.execute("SELECT compatibility_passed FROM reuse_applications").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM gate_decisions").fetchone()[0] == 0


def test_ac25_success_rate_proposal_cannot_remove_protected_checks(tmp_path):
    service, actor, pid, sid, change = platform(tmp_path)
    cid = change["change_id"]
    service.assess_risk(cid, actor, 1, ["app.py"], {"effect_site": True})
    service.freeze_oracle(change["oracle_bundle_id"], actor, service.job_for_change(cid)["state_version"])
    with pytest.raises(PermissionError, match="PROTECTED_OBLIGATION_REMOVAL"):
        service.create_plan(cid, actor, service.job_for_change(cid)["state_version"], {"required_stages": ["static", "ir_sim", "runtime_e2e"], "obligations": []})
    with service.db.read_conn() as conn:
        assert conn.execute("SELECT count(*) FROM verification_plans").fetchone()[0] == 0


def test_ac26_two_parallel_passing_branches_require_integrated_tree_verification(db, tmp_path):
    oracle = tmp_path / "test_contract.py"
    oracle.write_text("from app import left,right\ndef test_combined_limit():\n assert left+right<=1\n")
    roots = []
    for name, code in (("branch-a", "left=1\nright=0\n"), ("branch-b", "left=0\nright=1\n"), ("integrated", "left=1\nright=1\n")):
        root = tmp_path / name; root.mkdir(); (root / "app.py").write_text(code); roots.append(root)
    def run(root):
        runner = VerificationRunner()
        try: return runner.run_pytest_verification(root, [oracle])
        finally: runner.cleanup()
    with ThreadPoolExecutor(max_workers=2) as pool: branches = list(pool.map(run, roots[:2]))
    assert all(result["failed_count"] == 0 and gate(result).decision == "PASS" for result in branches)
    integrated = run(roots[2])
    assert integrated["failed_count"] == 1 and gate(integrated).decision == "FAIL"
    assert len({result["candidate_tree_hash"] for result in branches + [integrated]}) == 3
    ident, bindings = approval(db)
    bindings["candidate_tree_hash"] = integrated["candidate_tree_hash"]
    assert not ApprovalService.verify_approval_valid(db, ident, bindings)


def test_ac27_exhausted_budget_cannot_skip_or_lower_r3():
    risk = RiskService().assess_from_paths_and_facts(["models.py"], {"budget_remaining": 0}, "R1")
    assert risk["risk_class"] == "R3"
    result = gate({"collected_count": 1, "executed_count": 0, "skipped_required_count": 1})
    assert result.decision == "HOLD" and "REQUIRED_CHECK_SKIPPED" in result.reason_codes


def test_ac28_failed_rationale_preserved_with_separate_outcome_and_revision(db):
    registry = DecisionRegistry()
    ident = registry.record_decision(db, "p", "duplicate capture", "new-key", "original rationale", {"provider": "test"})
    registry.record_outcome(db, ident, 1, "j", "OBSERVED_CONTRADICTION", "two captures measured")
    with pytest.raises(sqlite3.IntegrityError, match="APPEND_ONLY_DECISION"):
        with db.immediate_tx() as conn: conn.execute("UPDATE engineering_decisions SET rationale='rewritten' WHERE engineering_decision_id=?", (ident,))
    registry.record_decision(db, "p", "duplicate capture", "stable-key", "new rationale", {"provider": "test"}, decision_id=ident, revision=2, supersedes_revision=1)
    with db.read_conn() as conn:
        rows = conn.execute("SELECT revision,rationale,supersedes_revision FROM engineering_decisions WHERE engineering_decision_id=? ORDER BY revision", (ident,)).fetchall()
        assert [tuple(row) for row in rows] == [(1, "original rationale", None), (2, "new rationale", 1)]
        assert conn.execute("SELECT outcome_status FROM decision_outcomes").fetchone()[0] == "OBSERVED_CONTRADICTION"
