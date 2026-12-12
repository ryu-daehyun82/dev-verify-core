from __future__ import annotations

import sys
from pathlib import Path

import pytest

from dev_verify_core.canonical import PolicyViolation
from dev_verify_core.models import RiskClass
from dev_verify_core.patch_guard import PatchGuard
from dev_verify_core.risk_and_plan import (ContradictionJustificationRequired, DecisionRegistry, PlanService,
                                          ProfileResolver, ReuseIncompatibleError, ReuseService, RiskService,
                                          handle_post_diff_reclassify)
from dev_verify_core.understanding import (apply_fastapi_adapter, classify_unresolved_edge, extract_python_graph,
                                          issue_scope_waiver, promote_runtime_observed, query_impact_slice,
                                          snapshot_repository)


def source_tree(tmp_path, files):
    root = tmp_path / "repo"
    root.mkdir(exist_ok=True)
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return root


def test_snapshot_readonly_inventory_and_stable_hash(db, tmp_path):
    root = source_tree(tmp_path, {"never_import_me_chunk2.py": "raise RuntimeError('must not execute')\n",
                                 "broken.py": "def broken(\n", "guide.md": "hello", "blob.bin": b"\0\xff",
                                 ".env.local": "SECRET=private", ".git/hooks/pre-commit": "exit 1"})
    before = {p.relative_to(root).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns)
              for p in root.rglob("*") if p.is_file()}
    first = snapshot_repository(db, "p", root, "oid")
    assert first == snapshot_repository(db, "p", root, "oid")
    assert "never_import_me_chunk2" not in sys.modules
    assert before == {p.relative_to(root).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns)
                      for p in root.rglob("*") if p.is_file()}
    with db.read_conn() as c:
        rows = {r["relative_path_nfc"]: dict(r) for r in c.execute("SELECT * FROM snapshot_files WHERE snapshot_id=?", (first["snapshot_id"],))}
    assert rows["never_import_me_chunk2.py"]["parse_status"] == "SUPPORTED_PARSED"
    assert rows["broken.py"]["parse_status"] == "ERROR"
    assert rows["guide.md"]["parse_status"] == "TEXT_ONLY"
    assert rows["blob.bin"]["parse_status"] == rows[".env.local"]["parse_status"] == "EXCLUDED"
    assert snapshot_repository(db, "p", root, "other", max_files=1)["inventory_status"] == "PARTIAL"


def test_snapshot_symlink_escape(db, tmp_path):
    root = source_tree(tmp_path, {})
    outside = tmp_path / "outside.py"
    outside.write_text("safe = 1")
    (root / "escape.py").symlink_to(outside)
    with pytest.raises(PolicyViolation, match="PATH_ESCAPE_SYMLINK"):
        snapshot_repository(db, "p", root, "oid")


def test_python_encoding_cookie_is_parsed_without_import(db, tmp_path):
    root = source_tree(tmp_path, {"latin.py": b"# coding: latin-1\nname = 'caf\xe9'\n"})
    assert snapshot_repository(db, "p", root, "latin")["parse_counts"] == {"SUPPORTED_PARSED": 1}


def test_snapshot_marks_listing_errors_incomplete(db, tmp_path, monkeypatch):
    root = source_tree(tmp_path, {})

    def failed_walk(*args, **kwargs):
        kwargs["onerror"](PermissionError("inventory unavailable"))
        return iter(())

    monkeypatch.setattr("dev_verify_core.understanding.os.walk", failed_walk)
    assert snapshot_repository(db, "p", root, "failed")["inventory_status"] == "FAILED"


def test_snapshot_does_not_open_fifo(db, tmp_path):
    import os
    root = source_tree(tmp_path, {})
    os.mkfifo(root / "pipe")
    snap = snapshot_repository(db, "p", root, "fifo")
    with db.read_conn() as c:
        row = c.execute("SELECT parse_status,exclude_reason FROM snapshot_files WHERE snapshot_id=?", (snap["snapshot_id"],)).fetchone()
    assert tuple(row) == ("EXCLUDED", "SPECIAL_FILE")


def test_graph_shadowing_callbacks_classes_and_relative_imports(db, tmp_path):
    root = source_tree(tmp_path, {"pkg/__init__.py": "", "pkg/dep.py": "def helper():\n return 1\n",
        "pkg/main.py": "from .dep import helper\nimport importlib\n"
                       "def pure():\n return helper()\n"
                       "def shadow(helper):\n return helper()\n"
                       "def invoke():\n return dispatch(pure)\n"
                       "def dynamic():\n return importlib.import_module('anything')\n"
                       "class C:\n def method(self):\n  return helper()\n"})
    snap = snapshot_repository(db, "p", root, "oid")
    graph = extract_python_graph(db, "p", snap["snapshot_id"], root)
    names = {n["node_id"]: n["name"] for n in graph["nodes"]}
    assert any(names[e["from_id"]] == "pure" and names[e["to_id"]] == "helper" and e["resolution_kind"] == "STATIC_RESOLVED" for e in graph["edges"])
    assert all(e["resolution_kind"] != "STATIC_RESOLVED" for e in graph["edges"] if names[e["from_id"]] == "shadow")
    assert any(names[e["from_id"]] == "invoke" and names[e["to_id"]] == "pure" and e["resolution_kind"] == "STATIC_POSSIBLE" for e in graph["edges"])
    assert any(names[e["from_id"]] == "dynamic" and e["resolution_kind"] == "UNRESOLVED" for e in graph["edges"])


def graph_fixture(db, tmp_path, adapters=False):
    root = source_tree(tmp_path, {"support.py": "def dependency():\n    return 1\n",
        "api.py": "from support import dependency\nfrom fastapi import Depends\n"
                  "def local():\n    return dependency()\n"
                  "@router.post('/pay')\nasync def pay(user=Depends(local)):\n"
                  "    db.execute('update t set a=1')\n    client.get('/remote')\n"
                  "    queue.publish('event')\n    getattr(user, 'callback')()\n    print('ok')\n"})
    snap = snapshot_repository(db, "p", root, "oid")
    result = extract_python_graph(db, "p", snap["snapshot_id"], root, apply_framework_adapters=adapters)
    return root, snap, result


def test_ast_graph_resolution_framework_adapter_and_runtime_promotion(db, tmp_path):
    root, snap, result = graph_fixture(db, tmp_path)
    assert {n["kind"] for n in result["nodes"]} >= {"symbol", "endpoint", "effect_site"}
    assert {e["relation"] for e in result["edges"]} >= {"calls", "depends_on", "writes", "emits"}
    assert any(e["resolution_kind"] == "STATIC_RESOLVED" for e in result["edges"])
    with db.read_conn() as c:
        framework = c.execute("SELECT * FROM claims WHERE extractor_version='FASTAPI_ADAPTER'").fetchall()
        assert framework and all(r["epistemic_status"] == "INFERRED" for r in framework)
        unresolved = c.execute("SELECT e.edge_id,c.claim_id FROM graph_edges e JOIN claims c ON c.subject_ref=e.edge_id "
                               "WHERE e.resolution_kind='UNRESOLVED' LIMIT 1").fetchone()
        assert {r[0] for r in c.execute("SELECT severity FROM gaps")} >= {"BLOCKING_UNRESOLVED", "NON_BLOCKING_UNRESOLVED"}
    assert apply_fastapi_adapter(db, "p", snap["snapshot_id"]) == len(framework)
    promote_runtime_observed(db, unresolved["edge_id"], unresolved["claim_id"])
    with db.read_conn() as c:
        assert c.execute("SELECT resolution_kind FROM graph_edges WHERE edge_id=?", (unresolved[0],)).fetchone()[0] == "RUNTIME_OBSERVED"
        assert c.execute("SELECT resolution_status FROM gaps WHERE required_ref=?", (unresolved[0],)).fetchone()[0] == "RESOLVED"
        assert c.execute("SELECT epistemic_status FROM claims WHERE claim_id=?", (unresolved[1],)).fetchone()[0] == "CONFIRMED"
    (root / "api.py").write_text("raise RuntimeError('changed')")
    with pytest.raises(ValueError, match="STALE_EVIDENCE"):
        extract_python_graph(db, "p", snap["snapshot_id"], root)


@pytest.mark.parametrize("layer,relation,hop,sensitive,benign,expected", [
    ("L4_auth", "depends_on", 9, False, True, "BLOCKING_UNRESOLVED"),
    ("L3", "reads", 9, True, True, "BLOCKING_UNRESOLVED"),
    ("L3", "calls", 2, False, False, "BLOCKING_UNRESOLVED"),
    ("L3", "calls", 1, False, True, "NON_BLOCKING_UNRESOLVED"),
    ("L3", "calls", 3, False, False, "NON_BLOCKING_UNRESOLVED"),
])
def test_unresolved_severity(layer, relation, hop, sensitive, benign, expected):
    assert classify_unresolved_edge(layer, relation, hop, sensitive, benign) == expected


def test_recursive_cte_bounds_scope_and_waiver(db, tmp_path):
    _, snap, result = graph_fixture(db, tmp_path)
    start = result["nodes"][0]["node_id"]
    assert query_impact_slice(db, "p", snap["snapshot_id"], [start], max_nodes=1)["impact_incomplete"]
    assert query_impact_slice(db, "p", snap["snapshot_id"], [start], max_hop=0)["impact_incomplete"]
    assert not query_impact_slice(db, "p2", snap["snapshot_id"], [start])["nodes"]
    with db.read_conn() as c:
        gap = c.execute("SELECT gap_id FROM gaps LIMIT 1").fetchone()[0]
    with pytest.raises(PolicyViolation, match="WAIVER_FORBIDDEN"):
        issue_scope_waiver(db, gap, "p", snap["snapshot_id"], "bounded", "owner", is_r4_or_forbidden=True)
    issue_scope_waiver(db, gap, "p", snap["snapshot_id"], "bounded", "owner")
    with db.read_conn() as c:
        assert c.execute("SELECT resolution_status FROM gaps WHERE gap_id=?", (gap,)).fetchone()[0] == "WAIVED"


@pytest.mark.parametrize("path", ["auth.py", "authz/roles.md", "egress.py", "secrets.txt", "oracle/check.py",
                                  "gate.py", "policy.yml", "prompts/system.md", "isolation/config.txt"])
def test_r4_cannot_be_lowered_by_llm(path):
    assessment = RiskService().assess_from_paths_and_facts([path], {}, RiskClass.R0)
    assert assessment["risk_class"] == RiskClass.R4
    assert any("LLM_DOWNGRADE_IGNORED" in r for r in assessment["escalation_reasons"])


@pytest.mark.parametrize("paths,facts,expected", [
    (["README.md"], {}, "R0"), (["func.py"], {}, "R1"), (["config/help.md"], {}, "R1"),
    (["func.py"], {"effect_sites": ["db"]}, "R2"), (["func.py"], {"logic_ir_state_transition": True}, "R2"),
    (["dto.py"], {}, "R3"), (["schema.json"], {}, "R3"), (["models/base.py"], {}, "R3"),
    (["migration.sql"], {}, "R3"), (["uv.lock"], {}, "R3"), (["func.py"], {"cross_module_callers": 1}, "R3"),
])
def test_risk_floors(paths, facts, expected):
    assert RiskService().assess_from_paths_and_facts(paths, facts)["risk_class"] == expected


def test_risk_llm_escalation_and_blocking_preserved():
    edge = {"severity": "BLOCKING_UNRESOLVED", "edge_id": "e"}
    result = RiskService().assess_from_paths_and_facts(["a.py"], {}, RiskClass.R3, [edge])
    assert result["risk_class"] == "R3" and result["blocking_unresolved"] == [edge]


def test_profile_precedence_and_heuristics_cannot_remove_requirements():
    result = ProfileResolver().resolve_effective_profile(
        {"priority": "explicit", "forbidden_effects": [], "heuristics": {"skip_runtime_e2e": True}},
        [{"priority": "approved", "required_stages": ["runtime_e2e"], "forbidden_effects": ["network"]}],
        {"priority": "project"}, {"priority": "global", "default": 1})
    assert result["priority"] == "explicit" and result["default"] == 1
    assert result["forbidden_effects"] == ["network"] and result["required_stages"] == ["runtime_e2e"]
    assert not result["heuristics"] and len(result["profile_conflicts"]) >= 2


def test_profile_merges_all_approved_requirements():
    result = ProfileResolver().resolve_effective_profile(None,
        [{"required_stages": ["static"], "forbidden_effects": ["network"]},
         {"required_stages": ["runtime_e2e"], "forbidden_effects": ["secret_read"]}], None, {})
    assert result["required_stages"] == ["static", "runtime_e2e"]
    assert result["forbidden_effects"] == ["network", "secret_read"]


def test_plan_persists_obligations_and_na_identity(db):
    plan = PlanService().create_and_freeze_plan(db, "c", 1, {"risk_class": "R0"}, "oracle", {"obligations": [
        {"obligation_id": "static-obl", "gate_type": "PREFLIGHT", "check_type": "static", "allowed_collector": "ast"},
        {"obligation_id": "ir-obl", "gate_type": "PREFLIGHT", "check_type": "ir_sim", "allowed_collector": "ir",
         "applicable": False, "na_reason": "document only"}]}, 100, "policy")
    assert plan.not_applicable_stages["ir-obl"] == "document only"
    with db.read_conn() as c:
        rows = c.execute("SELECT * FROM obligations WHERE plan_id=? ORDER BY obligation_id", (plan.plan_id,)).fetchall()
        assert len(rows) == 2 and {r["check_type"] for r in rows} == {"ir_sim", "static"}


@pytest.mark.parametrize("risk,na", [("R0", {"ir_sim", "runtime_e2e"}), ("R1", {"ir_sim"})])
def test_plan_legal_na(db, risk, na):
    plan = PlanService().create_and_freeze_plan(db, "c", 1, {"risk_class": risk}, "oracle", {}, 100, "policy")
    assert set(plan.not_applicable_stages) == na and plan.oracle_frozen
    with db.read_conn() as c:
        assert c.execute("SELECT plan_hash FROM verification_plans WHERE plan_id=?", (plan.plan_id,)).fetchone()[0] == plan.plan_hash


@pytest.mark.parametrize("risk", ["R2", "R3", "R4"])
def test_plan_high_risk_cannot_omit_stages(db, risk):
    with pytest.raises(ValueError, match="MISSING_REQUIRED_STAGE"):
        PlanService().create_and_freeze_plan(db, "c", 1, {"risk_class": risk}, "oracle", {"required_stages": ["static"]}, 100, "policy")
    plan = PlanService().create_and_freeze_plan(db, "c", 1, {"risk_class": risk}, "oracle",
                                               {"required_stages": ["static", "ir_sim", "runtime_e2e"]}, 100, "policy")
    assert not plan.not_applicable_stages


@pytest.mark.parametrize("facts,guard,expected", [({}, {"status": "PASS"}, "WAITING"),
    ({"contract_scope_expanded": True}, {"status": "PASS"}, "WAITING"),
    ({}, {"status": "POLICY_VIOLATION"}, "REWORK")])
def test_postdiff_reclassification_invalidates_approval(db, facts, guard, expected):
    with db.immediate_tx() as c:
        c.execute("UPDATE jobs SET job_state='DIFF_RECLASSIFYING' WHERE job_id='j'")
        c.execute("INSERT INTO gate_decisions(decision_id,job_id,manifest_hash,plan_id,gate_type,decision,evidence_set_hash,policy_hash) "
                  "VALUES ('d','j','manifest','plan','RUNTIME','PASS','evidence','policy')")
        c.execute("INSERT INTO approvals(approval_id,job_id,change_id,change_revision,decision_id,candidate_tree_hash,verification_plan_hash,"
                  "oracle_hash,evidence_set_hash,policy_hash,approver_principal_id,approval_scope) "
                  "VALUES ('approval','j','c',1,'d','tree','planhash','oraclehash','evidence','policy','owner','BASELINE_PROMOTION')")
    result = handle_post_diff_reclassify(db, "j", ["auth.py"] if not facts else ["readme.md"], facts, guard)
    assert result["state"] == expected
    if expected == "WAITING":
        assert result["reason"] == "POST_DIFF_REQUIRES_BLIND_ORACLE_FREEZE"
    with db.read_conn() as c:
        assert c.execute("SELECT candidate_quarantined FROM jobs WHERE job_id='j'").fetchone()[0] == 1
        assert c.execute("SELECT status FROM approvals").fetchone()[0] == "INVALIDATED"
        assert c.execute("SELECT decision FROM gate_decisions").fetchone()[0] == "HOLD"


@pytest.mark.parametrize("new", ["import pytest\n@pytest.mark.skip\ndef test_a():\n assert 1 == 1\n",
    "import pytest\n@pytest.mark.xfail\ndef test_a():\n assert 1 == 1\n",
    "import pytest as p\ndef test_a():\n p.skip('x')\n assert 1 == 1\n",
    "def test_a():\n pass\n", "def test_a():\n assert True\n"])
def test_patchguard_rejects_test_weakening(tmp_path, new):
    base, candidate = tmp_path / "base", tmp_path / "candidate"
    base.mkdir(); candidate.mkdir()
    (base / "test_a.py").write_text("def test_a():\n assert 1 == 1\n")
    (candidate / "test_a.py").write_text(new)
    result = PatchGuard().inspect_patch(base, candidate, ["*.py"], [], ["test_a.py"], ["test_a.py"])
    assert result.status == "POLICY_VIOLATION"


def test_patchguard_existing_skip_conftest_protected_and_symlink(tmp_path):
    base, candidate = tmp_path / "base", tmp_path / "candidate"
    base.mkdir(); candidate.mkdir()
    text = "import pytest\n@pytest.mark.skip\ndef test_a():\n assert 1 == 1\n"
    (base / "test_a.py").write_text(text)
    (candidate / "test_a.py").write_text(text + "# comment\n")
    guard = PatchGuard()
    assert guard.inspect_patch(base, candidate, ["*"], [], ["test_a.py"], ["test_a.py"]).status == "PASS"
    (candidate / "conftest.py").write_text("fixture = 1\n")
    assert guard.inspect_patch(base, candidate, ["*"], [], [], ["conftest.py"]).conftest_modified
    (candidate / "policy.py").write_text("x = 1")
    assert guard.inspect_patch(base, candidate, ["*"], [], [], ["policy.py"]).policy_violation
    (candidate / "outside.py").symlink_to(tmp_path / "outside")
    with pytest.raises(PolicyViolation):
        guard.inspect_patch(base, candidate, ["*"], [], [], ["outside.py"])


def test_patchguard_cannot_hide_new_skip_or_assert_loss_in_another_test(tmp_path):
    base, candidate = tmp_path / "base", tmp_path / "candidate"
    base.mkdir(); candidate.mkdir()
    (base / "test_a.py").write_text("import pytest\n@pytest.mark.skip\ndef test_a():\n assert x\ndef test_b():\n assert y\n")
    (candidate / "test_a.py").write_text("import pytest\ndef test_a():\n assert x\n assert z\n@pytest.mark.skip\ndef test_b():\n pass\n")
    result = PatchGuard().inspect_patch(base, candidate, ["*"], [], ["test_a.py"], ["test_a.py"])
    assert {v.split(":")[0] for v in result.violations} >= {"TEST_SKIP_ADDED", "TEST_ASSERT_WEAKENED"}


def test_reuse_incompatible_persists_rejection_and_never_copies_pass(db):
    with db.immediate_tx() as c:
        c.execute("INSERT INTO reuse_assets(asset_id,revision,source_project_id,asset_kind,artifact_hash,capability_summary,"
                  "applicability_json,supported_versions_json,lifecycle_status) VALUES ('asset',1,'p','PARSER_ADAPTER','hash','parse',"
                  "'{}','{\"db_engine\":\"sqlite\",\"schema_version\":1,\"lock_digest\":\"lock\"}','ACTIVE')")
    service = ReuseService()
    env = {"db_engine": "sqlite", "schema_version": 1, "lock_digest": "lock"}
    for key in env:
        with pytest.raises(ReuseIncompatibleError):
            service.apply_reuse_asset(db, "asset", 1, "p", "j", {**env, key: "different"})
    with db.read_conn() as c:
        assert c.execute("SELECT COUNT(*) FROM reuse_applications WHERE compatibility_passed=0").fetchone()[0] == 3
        assert c.execute("SELECT COUNT(*) FROM gate_decisions").fetchone()[0] == 0
    assert service.apply_reuse_asset(db, "asset", 1, "p", "j", env)["requires_fresh_verification"]


def test_decision_appendonly_contradiction_and_override(db):
    import sqlite3
    registry = DecisionRegistry()
    ident = registry.record_decision(db, "p", "payment retries", "reuse idempotency key", "safe retries", {"db_engine": "sqlite"}, snapshot_id="s")
    registry.record_outcome(db, ident, 1, "j", "OBSERVED_CONTRADICTION", "duplicate observed")
    with db.read_conn() as c:
        assert c.execute("SELECT has_contradiction FROM rag_chunks").fetchone()[0] == 1
        assert c.execute("SELECT COUNT(*) FROM rag_index_outbox WHERE status='PENDING'").fetchone()[0] == 1
    with pytest.raises(ContradictionJustificationRequired):
        registry.validate_decision_reuse(db, "reuse idempotency key", {"db_engine": "sqlite"}, " ")
    registry.validate_decision_reuse(db, "reuse idempotency key", {"db_engine": "sqlite"}, "new constraint tested")
    with pytest.raises(sqlite3.IntegrityError), db.immediate_tx() as c:
        c.execute("UPDATE engineering_decisions SET rationale='rewrite'")
