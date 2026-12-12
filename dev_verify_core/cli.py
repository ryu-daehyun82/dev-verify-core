"""Command line entry points, including the measured payment vertical."""
from __future__ import annotations
import argparse
import copy
import shutil
import tempfile
from pathlib import Path
from .canonical import canonical_json_bytes, parse_strict_json
from .logic_ir import simulate_commands, validate_logic_ir
from .rag import RagService, RetrievalScope
from .runner import CapabilityProbe
from .service import PlatformService, Principal, canonical_rag_result
from .storage import SingleWriterDB

FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "payment_fixture"
PAYMENT_COMMANDS = [{"command": c} for c in ("submit", "timeout", "retry", "reconcile")]


def payment_ir(baseline=False):
    data = parse_strict_json((FIXTURE / "payment_logic_ir.json").read_bytes())
    if baseline:
        data = copy.deepcopy(data)
        data["transitions"]["retry"] = [
            {"set_state": {"capture_count": {"op": "add", "args": [{"state": "capture_count"}, 1]}}},
            {"emit_effect": {"kind": "capture", "logical_key": "k:retry", "payload": {"state": "payload_hash"}, "status": "ACK"}}]
    return data


def demo_payment():
    with tempfile.TemporaryDirectory(prefix="dvc-payment-") as temporary:
        root = Path(temporary)
        source = root / "source"
        source.mkdir()
        for name in ("payment_support.py", "baseline_app.py"):
            shutil.copy2(FIXTURE / name, source / ("app.py" if name == "baseline_app.py" else name))
        actor = Principal("local-human", frozenset({"owner", "verifier", "implementer", "reviewer"}))
        service = PlatformService(SingleWriterDB(root / "platform.db"), root / "cas")
        project = service.register_project("Payment fixture", source, actor)
        pid = project["project_id"]
        snapshot = service.snapshot(pid, actor)
        for number, text in enumerate(("one capture per logical key", "payload conflict", "unknown reconciliation", "stable bounded full refund", "authorization"), 1):
            service.register_requirement(pid, f"PAY-R{number}", text, {"invariant": text}, actor)
        baseline = simulate_commands(validate_logic_ir(payment_ir(True)), PAYMENT_COMMANDS)
        candidate = simulate_commands(validate_logic_ir(payment_ir()), PAYMENT_COMMANDS)
        assert baseline["decision"] == "FAIL" and candidate["decision"] == "PASS"
        results = {}
        for name, filename in (("bad_adapter", "candidate_bad_adapter_app.py"), ("good_candidate", "candidate_good_app.py")):
            change = service.create_change(pid, snapshot["snapshot_id"], ["app.py"], actor, name,
                intended_deltas=["preserve logical key after timeout"], known_defect_ids=["D1"], requirement_refs=[f"PAY-R{i}" for i in range(1, 6)])
            cid = change["change_id"]
            def version():
                return service.job_for_change(cid)["state_version"]
            risk = service.assess_risk(cid, actor, version(), ["app.py"], {"effect_site": True})
            service.freeze_oracle(change["oracle_bundle_id"], actor, version(), [FIXTURE / "oracle_tests" / "test_payment_oracle.py"], invariants=["PAY-R1", "PAY-R2", "PAY-R3", "PAY-R4", "PAY-R5"])
            plan = service.create_plan(cid, actor, version())
            preflight = service.evaluate_preflight(cid, actor, version(), payment_ir(), PAYMENT_COMMANDS)
            runtime = service.implement_and_verify(cid, actor, version(), {"app.py": (FIXTURE / filename).read_text()}, {"effect_site": True})
            registry = service.record_engineering_decision(pid, actor, problem="D1 duplicate capture after timeout", selected_option=name,
                rationale="preserve immutable key and reconcile uncertain outcome", applicability={"provider": "sqlite-stub"}, change_id=cid, snapshot_id=snapshot["snapshot_id"])
            service.record_outcome(registry["decision_id"], 1, cid, actor,
                "OBSERVED_SUPPORT" if runtime["decision"] == "PASS" else "OBSERVED_CONTRADICTION", "actual frozen pytest oracle")
            results[name] = {"preflight": preflight["decision"], "runtime": runtime["decision"],
                "collected_count": runtime["verification"]["collected_count"], "executed_count": runtime["verification"]["executed_count"],
                "failed_count": runtime["verification"]["failed_count"], "effects": runtime["verification"].get("effects", []),
                "risk_class": risk["risk_class"], "oracle_frozen": plan["oracle_frozen"]}
            if name == "good_candidate":
                assert runtime["decision"] == "PASS", runtime
                approval = service.approve(cid, actor, version())
                promoted = service.promote(cid, actor, version(), approval["approval_id"])
                results[name].update(approved_by=actor.principal_id, baseline_version=promoted["version"],
                                     approval_mode="demo-human-principal",
                                     candidate_tree_hash=promoted["candidate_tree_hash"])
            else:
                assert runtime["decision"] == "FAIL", runtime
            pack = service.context_pack(pid, snapshot["snapshot_id"], actor, query="logical key capture")
        assert results["bad_adapter"]["preflight"] == "PASS"
        return {"baseline": {"decision": baseline["decision"], "violated_invariant": baseline["violated_invariant"], "counterexample": baseline["counterexample"]},
                "candidate_ir": candidate["decision"], **results, "context_pack_status": pack["status"], "decision": "PASS"}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="dev_verify_core")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("probe")
    commands.add_parser("demo-payment")
    init = commands.add_parser("init-db")
    init.add_argument("db_path", type=Path)
    snapshot = commands.add_parser("snapshot")
    snapshot.add_argument("repo_root", type=Path)
    snapshot.add_argument("--db", type=Path, required=True)
    snapshot.add_argument("--principal", default="local-human")
    search = commands.add_parser("rag-search")
    search.add_argument("query")
    search.add_argument("--db", type=Path, required=True)
    search.add_argument("--project-id", required=True)
    search.add_argument("--snapshot-id", required=True)
    search.add_argument("--principal", required=True)
    args = parser.parse_args(argv)
    if args.command == "probe":
        result = CapabilityProbe.probe()
    elif args.command == "demo-payment":
        result = demo_payment()
    elif args.command == "init-db":
        db = SingleWriterDB(args.db_path)
        db.init_schema()
        result = {"db_path": str(db.db_path), "status": "initialized"}
    else:
        service = PlatformService(SingleWriterDB(args.db), args.db.parent / "cas")
        actor = Principal(args.principal, frozenset({"owner", "verifier"}))
        if args.command == "snapshot":
            with service.db.read_conn() as conn:
                project = conn.execute("SELECT project_id FROM projects WHERE canonical_repo_root=?", (str(args.repo_root.resolve()),)).fetchone()
            pid = project[0] if project else service.register_project(args.repo_root.name, args.repo_root, actor)["project_id"]
            result = {"project_id": pid, **service.snapshot(pid, actor)}
        else:
            service.authorize(args.project_id, actor)
            snapshot = service._row("snapshots", "snapshot_id", args.snapshot_id)
            if snapshot["project_id"] != args.project_id:
                raise PermissionError("SNAPSHOT_ACCESS_DENIED")
            result = canonical_rag_result(RagService().search_hybrid(service.db, RetrievalScope((args.project_id,), args.snapshot_id), args.query))
    print(canonical_json_bytes(result).decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
