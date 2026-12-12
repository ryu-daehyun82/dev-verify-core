from __future__ import annotations
import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
import httpx
import pytest
from dev_verify_core.api import create_app
from dev_verify_core.canonical import canonical_json_bytes
from dev_verify_core.cli import FIXTURE, PAYMENT_COMMANDS, payment_ir


def test_all_api_endpoints_and_authoritative_principal(tmp_path):
    async def exercise():
        source = tmp_path / "source"
        source.mkdir()
        shutil.copy2(FIXTURE / "payment_support.py", source)
        shutil.copy2(FIXTURE / "baseline_app.py", source / "app.py")
        app = create_app(tmp_path / "api.db", tmp_path / "cas")
        headers = {"X-Principal-Id": "alice", "X-Principal-Roles": "owner,verifier,implementer,reviewer"}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test", headers=headers) as client:
            health = await client.get("/v1/health")
            assert health.status_code == 200 and health.json()["capabilities"]["pydantic"]["available"]
            sequence = 0
            async def post(path, data, expected=200, roles=None, key=None):
                nonlocal sequence
                sequence += 1
                custom = {"Idempotency-Key": key or str(sequence)}
                if roles is not None: custom["X-Principal-Roles"] = roles
                response = await client.post(path, json=data, headers=custom)
                assert response.status_code == expected, (path, response.text)
                return response.json()
            project = await post("/v1/projects", {"name": "payment", "repo_root": str(source), "actor": "mallory"}, key="project")
            replay = await post("/v1/projects", {"name": "payment", "repo_root": str(source), "actor": "ignored"}, key="project")
            assert replay["project_id"] == project["project_id"] and project["owner_principal_id"] == "alice"
            pid = project["project_id"]
            snapshot = await post(f"/v1/projects/{pid}/snapshots", {})
            sid = snapshot["snapshot_id"]
            understood = await client.get(f"/v1/projects/{pid}/understanding")
            assert understood.status_code == 200 and understood.json()["nodes"]
            await post(f"/v1/projects/{pid}/requirements", {"requirement_id": "PAY-R1", "title": "one capture", "observable_spec": {"maximum": 1}})
            change_data = {"project_id": pid, "snapshot_id": sid, "allowed_paths": ["app.py"], "known_defect_ids": ["D1"], "intended_deltas": ["stable key"]}
            change = await post("/v1/changes", change_data, key="change")
            assert (await post("/v1/changes", change_data, key="change"))["job_id"] == change["job_id"]
            await post("/v1/changes", {**change_data, "allowed_paths": ["other.py"]}, expected=409, key="change")
            cid = change["change_id"]
            prefix = f"/v1/changes/{cid}"
            def version(): return app.state.service.job_for_change(cid)["state_version"]
            await post(prefix + "/risk-assessments", {"expected_state_version": 999, "changed_paths": ["app.py"]}, expected=409)
            await post(prefix + "/risk-assessments", {"changed_paths": ["app.py"]}, expected=422)
            risk = await post(prefix + "/risk-assessments", {"expected_state_version": version(), "changed_paths": ["app.py"], "diff_facts": {"effect_site": True}})
            assert risk["risk_class"] == "R2"
            freeze_path = f"/v1/oracle-bundles/{change['oracle_bundle_id']}/freeze"
            await post(freeze_path, {"expected_state_version": version(), "reviewer": {"roles": ["reviewer"]}}, expected=403, roles="implementer")
            await post(freeze_path, {"expected_state_version": version(), "oracle_test_paths": [str(FIXTURE / "oracle_tests" / "test_payment_oracle.py")]})
            plan = await post(prefix + "/verification-plans", {"expected_state_version": version()})
            assert plan["oracle_frozen"] and len(plan["required_stages"]) == 3
            preflight = await post(prefix + "/gate-evaluate", {"expected_state_version": version(), "gate_type": "PREFLIGHT", "logic_ir": payment_ir(), "commands": PAYMENT_COMMANDS})
            assert preflight["decision"] == "PASS"
            runtime = await post(prefix + "/gate-evaluate", {"expected_state_version": version(), "gate_type": "RUNTIME", "patches": {"app.py": (FIXTURE / "candidate_good_app.py").read_text()}, "diff_facts": {"effect_site": True}})
            assert runtime["decision"] == "PASS" and runtime["verification"]["executed_count"] == 6
            await post(prefix + "/approvals", {"expected_state_version": version(), "actor": "reviewer", "reviewer": "alice"}, expected=403, roles="implementer")
            approval = await post(prefix + "/approvals", {"expected_state_version": version(), "approver_principal_id": "mallory"})
            with app.state.service.db.read_conn() as conn:
                assert conn.execute("SELECT approver_principal_id FROM approvals").fetchone()[0] == "alice"
            promoted = await post(prefix + "/baseline-promotions", {"expected_state_version": version(), "approval_id": approval["approval_id"], "expected_baseline_version": 0})
            assert promoted["version"] == 1
            decision = await post("/v1/engineering-decisions", {"project_id": pid, "problem": "D1", "selected_option": "stable-key", "rationale": "retain uncertain outcome", "applicability": {"provider": "sqlite"}, "change_id": cid})
            listed = await client.get("/v1/engineering-decisions", params={"project_id": pid})
            assert listed.status_code == 200 and listed.json()[0]["engineering_decision_id"] == decision["decision_id"]
            pack = await post("/v1/rag/context-pack", {"project_id": pid, "snapshot_id": sid, "query": "capture key", "role": "VERIFIER_FREEZE"})
            assert "status" in pack
            digest = runtime["candidate_artifact"]
            artifact = await client.get(f"/v1/artifacts/{digest}", params={"project_id": pid})
            assert artifact.status_code == 200 and "app.py" in artifact.json()
            assert (await client.get(f"/v1/artifacts/{digest}")).status_code == 403
            assert (await client.get(f"/v1/artifacts/{digest}", headers={"X-Project-Id": pid})).status_code == 200
            assert (await client.get(f"/v1/artifacts/{digest}", params={"project_id": pid}, headers={"X-Principal-Id": "mallory"})).status_code == 403
            assert (await client.get(f"/v1/artifacts/{digest}", params={"project_id": pid}, headers={"X-Project-Id": "other"})).status_code == 403
            assert (await client.post("/v1/projects", json={"name": "x", "repo_root": str(source)})).status_code == 422
    asyncio.run(exercise())


def run_cli(*arguments):
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]))
    result = subprocess.run([sys.executable, "-m", "dev_verify_core.cli", *map(str, arguments)], text=True, capture_output=True, env=env, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    data = json.loads(result.stdout)
    assert result.stdout.strip().encode() == canonical_json_bytes(data)
    return data


def test_cli_probe_and_measured_demo_payment():
    assert run_cli("probe")["pytest"]["available"]
    result = run_cli("demo-payment")
    assert result["decision"] == "PASS"
    assert result["bad_adapter"]["preflight"] == "PASS" and result["bad_adapter"]["runtime"] == "FAIL"
    assert result["good_candidate"]["runtime"] == "PASS" and result["good_candidate"]["baseline_version"] == 1


def test_cli_init_snapshot_and_rag_search(tmp_path):
    db = tmp_path / "cli.db"
    assert run_cli("init-db", db)["status"] == "initialized"
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.py").write_text("def capture_key():\n    return 1\n")
    snapshot = run_cli("snapshot", source, "--db", db, "--principal", "alice")
    result = run_cli("rag-search", "capture", "--db", db, "--project-id", snapshot["project_id"], "--snapshot-id", snapshot["snapshot_id"], "--principal", "alice")
    assert result["chunks"]


def test_api_failed_and_empty_runtime_are_not_http_success(tmp_path):
    async def exercise():
        from test_ac_full_28 import platform
        service, actor, pid, sid, initial = platform(tmp_path)
        app = create_app(service.db.db_path, service.cas_root)
        headers = {"X-Principal-Id": "owner", "X-Principal-Roles": "owner,verifier,reviewer"}
        oracle = tmp_path / "test_required.py"
        oracle.write_text("from app import value\ndef test_required():\n assert value==2\n")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test", headers=headers) as client:
            for name, paths, verdict in (("bad", [oracle], "FAIL"), ("empty", [], "HOLD")):
                change = initial if name == "bad" else service.create_change(pid, sid, ["app.py"], actor, name)
                cid = change["change_id"]
                def version(): return service.job_for_change(cid)["state_version"]
                service.assess_risk(cid, actor, version(), ["app.py"])
                service.freeze_oracle(change["oracle_bundle_id"], actor, version(), paths)
                service.create_plan(cid, actor, version())
                service.evaluate_preflight(cid, actor, version())
                body = {"expected_state_version": version(), "gate_type": "RUNTIME", "patches": {"app.py": "value=3\n"},
                        "verification": {"returncode": 0, "failed_count": 0, "executed_count": 99}}
                endpoint = f"/v1/changes/{cid}/gate-evaluate"
                first = await client.post(endpoint, json=body, headers={"Idempotency-Key": name})
                assert first.status_code == 409 and first.json()["decision"] == verdict
                replay = await client.post(endpoint, json=body, headers={"Idempotency-Key": name})
                assert replay.status_code == 409 and replay.json()["decision_id"] == first.json()["decision_id"]
                if name == "bad": assert first.json()["verification"]["failed_count"] == 1
                else: assert first.json()["verification"]["collected_count"] == 0
    asyncio.run(exercise())
