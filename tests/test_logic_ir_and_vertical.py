from __future__ import annotations
import json
import shutil
from pathlib import Path
import pytest
from dev_verify_core.cli import FIXTURE, PAYMENT_COMMANDS, demo_payment, payment_ir
from dev_verify_core.logic_ir import (UnsupportedSemanticsError, compare_traces, explore_bounded_bfs,
                                      project_runtime_trace, simulate_commands, validate_logic_ir)
from dev_verify_core.runner import CapabilityProbe, CodexCLIAdapter, LocalPatchAdapter, VerificationRunner


def test_ir_baseline_and_deterministic_candidate():
    baseline = simulate_commands(validate_logic_ir(payment_ir(True)), PAYMENT_COMMANDS)
    assert baseline["decision"] == "FAIL" and baseline["violated_invariant"] == "PAY-R1"
    candidate = validate_logic_ir(payment_ir())
    first = simulate_commands(candidate, PAYMENT_COMMANDS, fault_plan={"timeout": True})
    assert first == simulate_commands(candidate, PAYMENT_COMMANDS, fault_plan={"timeout": True})
    assert first["decision"] == "PASS" and len(first["effect_intents"]) == 1
    assert first["state"]["status"] == "SUCCEEDED"


@pytest.mark.parametrize("mutation", ["float", "eval", "exec", "lambda", "__import__", "recursion", "effect", "int", "state", "extra"])
def test_ir_rejects_unsupported_semantics(mutation):
    data = payment_ir()
    if mutation == "float": data["state_vars"]["capture_count"] = 1.2
    elif mutation in {"eval", "exec", "lambda", "__import__", "recursion"}:
        data["transitions"]["retry"] = [{"set_state": {"capture_count": {"op": mutation, "args": []}}}]
    elif mutation == "effect": data["transitions"]["retry"] = [{"emit_effect": {"kind": "undeclared", "logical_key": "k", "payload": 1}}]
    elif mutation == "int": data["state_vars"]["capture_count"] = data["bounds"]["max_int"] + 1
    elif mutation == "state": data["invariants"][0]["expr"] = {"state": "unknown"}
    else: data["unknown"] = True
    with pytest.raises(UnsupportedSemanticsError) as error: validate_logic_ir(data)
    assert error.value.reason_code == "UNSUPPORTED_SEMANTICS"


def test_bfs_respects_bound_and_returns_counterexample():
    data = payment_ir()
    data["bounds"]["max_states"] = 1
    result = explore_bounded_bfs(validate_logic_ir(data), [{"command": "submit"}], 5)
    assert result["bounds_exceeded"] and result["execution_status"] == "INCOMPLETE"
    assert result["states_explored"] == 1
    assert explore_bounded_bfs(validate_logic_ir(payment_ir(True)), [{"command": "retry"}])["decision"] == "FAIL"


def test_scheduled_events_assert_faults_and_bounds():
    data = payment_ir()
    data["commands"]["arrived"] = {}
    data["transitions"]["arrived"] = [{"set_state": {"status": "ARRIVED"}}, {"assert": {"id": "fault-check", "expr": {"fault": "ok", "default": True}}}]
    data["transitions"]["submit"] = [{"schedule_event": {"event": "arrived", "delay_ms": 10, "payload": {}}}]
    model = validate_logic_ir(data)
    result = simulate_commands(model, [{"command": "submit"}])
    assert result["state"]["status"] == "ARRIVED" and result["virtual_time_ms"] == 10
    assert simulate_commands(model, [{"command": "submit"}], fault_plan={"ok": False})["violated_invariant"] == "fault-check"
    data["bounds"]["max_virtual_time_ms"] = 5
    assert simulate_commands(validate_logic_ir(data), [{"command": "submit"}])["bounds_exceeded"]
    data["bounds"]["max_steps"] = 1
    assert simulate_commands(validate_logic_ir(data), [{"command": "submit"}])["decision"] == "HOLD"


def test_trace_projection_and_comparison():
    projection = {"tracked_effects": ["capture"], "stuttering_ignored_events": ["poll"], "normalized_fields": ["logical_key"]}
    events = [{"kind": "poll"}, {"kind": "capture", "logical_key": "random", "payload_hash": "h", "status": "ACK", "timestamp": 123}, {"kind": "untracked"}]
    projected = project_runtime_trace(events, projection)
    assert projected == [{"kind": "capture", "logical_key": "<NORM>", "payload_hash": "h", "status": "ACK"}]
    assert events[1]["logical_key"] == "random"
    assert compare_traces(projected, projected)["decision"] == "PASS"
    assert compare_traces(projected, projected + projected)["decision"] == "FAIL"


def test_local_patch_copy_cancel_cleanup_and_path_fence(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("value=1")
    adapter = LocalPatchAdapter()
    root = adapter.prepare(source, ["app.py"])
    initial = adapter.collect()["tree_hash"]
    assert adapter.run({"app.py": "value=2"})["tree_hash"] != initial
    assert (source / "app.py").read_text() == "value=1"
    with pytest.raises(PermissionError): adapter.run({"other.py": "value=3"})
    with pytest.raises(Exception): adapter.run({"../escape.py": "escape"})
    adapter.cancel()
    with pytest.raises(RuntimeError): adapter.run({"app.py": "value=4"})
    adapter.cleanup()
    assert not root.exists()


def test_capability_probe_measures_unavailable_and_cli_mock(tmp_path, monkeypatch):
    import builtins
    original = builtins.__import__
    def import_module(name, *args, **kwargs):
        if name == "langgraph": raise ImportError("missing")
        return original(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", import_module)
    probe = CapabilityProbe.probe()
    assert not probe["langgraph"]["available"]
    assert probe["pydantic"]["available"] and probe["sqlite3"]["version"]
    adapter = CodexCLIAdapter({"codex": {"available": False}})
    with pytest.raises(RuntimeError, match="unavailable"): adapter.run("never run a CLI")
    source = tmp_path / "source"
    source.mkdir()
    adapter = CodexCLIAdapter({"codex": {"available": True, "path": "/mock/codex"}})
    adapter.prepare(source, ["app.py"], {"status": "READY"})
    class Process:
        returncode = 0
        def communicate(self, bundle=None, timeout=None):
            assert json.loads(bundle)["allowed_paths"] == ["app.py"]
            return "mock result", ""
        def poll(self): return 0
    monkeypatch.setattr("dev_verify_core.runner.subprocess.Popen", lambda *a, **k: Process())
    assert adapter.run("implement")["returncode"] == 0
    adapter.cleanup()


def test_runner_runs_frozen_oracle_and_preserves_source(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    shutil.copy2(FIXTURE / "payment_support.py", source)
    shutil.copy2(FIXTURE / "candidate_good_app.py", source / "app.py")
    (source / "conftest.py").write_text("raise RuntimeError('candidate conftest must not be loaded')")
    before = {p.name: p.read_bytes() for p in source.iterdir()}
    runner = VerificationRunner()
    try:
        result = runner.run_pytest_verification(source, [FIXTURE / "oracle_tests" / "test_payment_oracle.py"])
        assert result["returncode"] == 0, result["stdout"]
        assert result["collected_count"] == result["executed_count"] == 6
        assert result["failed_count"] == result["skipped_required_count"] == 0
        assert Path(result["effect_journal_path"]).exists() and result["effects"]
    finally: runner.cleanup()
    assert before == {p.name: p.read_bytes() for p in source.iterdir()}


def test_demo_payment_full_vertical():
    result = demo_payment()
    assert result["baseline"]["decision"] == "FAIL"
    assert result["candidate_ir"] == result["bad_adapter"]["preflight"] == "PASS"
    assert result["bad_adapter"]["runtime"] == "FAIL" and result["bad_adapter"]["failed_count"] >= 1
    assert result["good_candidate"]["runtime"] == "PASS"
    assert result["good_candidate"]["baseline_version"] == 1


def test_invalid_initial_invariant_and_fault_values_do_not_pass():
    data = payment_ir()
    data["state_vars"]["capture_count"] = 2
    assert simulate_commands(validate_logic_ir(data), [])["violated_invariant"] == "PAY-R1"
    assert simulate_commands(validate_logic_ir(payment_ir()), PAYMENT_COMMANDS, fault_plan={"amount": 1.2})["decision"] == "HOLD"


def test_runner_timeout_and_oracle_tampering_are_measured(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("value=1")
    timeout = tmp_path / "test_timeout.py"
    timeout.write_text("import time\ndef test_slow():\n time.sleep(20)\n")
    tamper = tmp_path / "test_tamper.py"
    tamper.write_text("from pathlib import Path\ndef test_tamper():\n p=Path(__file__)\n p.chmod(0o644)\n p.write_text('# weakened')\n assert True\n")
    original = tamper.read_bytes()
    runner = VerificationRunner()
    try:
        result = runner.run_pytest_verification(source, [timeout], timeout_sec=1)
        assert result["execution_status"] == "TIMED_OUT" and result["returncode"] != 0
        result = runner.run_pytest_verification(source, [tamper])
        assert result["execution_status"] == "ERROR" and result["policy_violation"]
        assert not result["oracle_intact"] and tamper.read_bytes() == original
    finally: runner.cleanup()


def test_service_postdiff_derives_contract_expansion_and_blind_refreeze(tmp_path):
    from test_ac_full_28 import platform
    service, actor, pid, sid, change = platform(tmp_path)
    cid = change["change_id"]
    def version(): return service.job_for_change(cid)["state_version"]
    oracle = tmp_path / "test_contract.py"
    oracle.write_text("def test_check():\n assert True\n")
    service.assess_risk(cid, actor, version(), ["app.py"])
    first = service.freeze_oracle(change["oracle_bundle_id"], actor, version(), [oracle])
    service.create_plan(cid, actor, version())
    assert service.evaluate_preflight(cid, actor, version())["decision"] == "PASS"
    result = service.implement_and_verify(cid, actor, version(), {"app.py": "class DTO:\n value: int\n"})
    assert result["decision"] == "HOLD" and result["post_diff"]["risk_assessment"]["risk_class"] == "R3"
    assert result["post_diff"]["candidate_quarantined"]
    risk = service.assess_risk(cid, actor, version(), ["README.md"])
    assert risk["risk_class"] == "R3" and "OBSERVED_POST_DIFF_RISK_FLOOR" in risk["escalation_reasons"]
    oracle.write_text("def test_check():\n assert 1 == 1\n")
    second = service.freeze_oracle(change["oracle_bundle_id"], actor, version(), [oracle])
    assert first["oracle_hash"] != second["oracle_hash"]
    assert service._oracle_for_change(cid)["bundle_revision"] == 2
    plan = service.create_plan(cid, actor, version())
    assert plan["risk_class"] == "R3" and "runtime_e2e" in plan["required_stages"] and "ir_sim" in plan["required_stages"]


def test_service_does_not_hide_completed_failure_with_environment_error(tmp_path):
    from test_ac_full_28 import platform
    service, actor, pid, sid, change = platform(tmp_path)
    cid = change["change_id"]
    def version(): return service.job_for_change(cid)["state_version"]
    oracle = tmp_path / "test_mixed.py"
    oracle.write_text("import pytest\n@pytest.fixture\ndef broken():\n raise RuntimeError('environment')\ndef test_product():\n assert False\ndef test_environment(broken):\n assert True\n")
    service.assess_risk(cid, actor, version(), ["app.py"])
    service.freeze_oracle(change["oracle_bundle_id"], actor, version(), [oracle])
    service.create_plan(cid, actor, version())
    service.evaluate_preflight(cid, actor, version())
    result = service.implement_and_verify(cid, actor, version(), {"app.py": "value=2\n"})
    assert result["verification"]["execution_status"] == "ERROR"
    assert result["verification"]["failed_count"] == 1 and result["decision"] == "FAIL"
    assert "REQUIREMENT_VIOLATION" in result["reason_codes"] and result["missing_evidence"]


def test_service_candidate_tree_drift_permanently_invalidates_approval(tmp_path):
    from test_ac_full_28 import platform
    from dev_verify_core.gate import ApprovalInvalidError
    service, actor, pid, sid, change = platform(tmp_path)
    cid = change["change_id"]
    def version(): return service.job_for_change(cid)["state_version"]
    oracle = tmp_path / "test_required.py"
    oracle.write_text("from app import value\ndef test_required():\n assert value==2\n")
    service.assess_risk(cid, actor, version(), ["app.py"])
    service.freeze_oracle(change["oracle_bundle_id"], actor, version(), [oracle])
    service.create_plan(cid, actor, version())
    service.evaluate_preflight(cid, actor, version())
    result = service.implement_and_verify(cid, actor, version(), {"app.py": "value=2\n"})
    assert result["decision"] == "PASS"
    approved = service.approve(cid, actor, version())
    root = service.cas_root / "candidates" / change["job_id"] / result["candidate_tree_hash"][7:]
    (root / "app.py").write_text("value=3\n")
    with pytest.raises(ApprovalInvalidError, match="TREE_DRIFT"):
        service.promote(cid, actor, version(), approved["approval_id"])
    assert service._row("approvals", "approval_id", approved["approval_id"])["status"] == "INVALIDATED"
    (root / "app.py").write_text("value=2\n")
    with pytest.raises(ApprovalInvalidError): service.promote(cid, actor, version(), approved["approval_id"])
    with service.db.read_conn() as conn:
        assert conn.execute("SELECT count(*) FROM baselines").fetchone()[0] == 0
