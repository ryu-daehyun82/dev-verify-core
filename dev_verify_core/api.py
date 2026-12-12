"""HTTP boundary. Identity comes exclusively from trusted principal headers.

Deploy behind a proxy that authenticates and replaces these headers. Repository
content and request body actor/reviewer claims never create a Principal.
"""
from __future__ import annotations
import sqlite3
from pathlib import Path
from fastapi import Body, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from .canonical import PolicyViolation, parse_strict_json, sha256_canonical
from .runner import CapabilityProbe
from .service import PlatformService, Principal
from .storage import CoreStorageError, IdempotencyConflictError, SingleWriterDB


def create_app(db_path: Path, cas_root: Path) -> FastAPI:
    app = FastAPI(title="Dev Verify Core", version="1.0")
    service = PlatformService(SingleWriterDB(db_path), cas_root)
    app.state.service = service

    def principal(request):
        identity = request.headers.get("X-Principal-Id", "").strip()
        roles = frozenset(r.strip().lower() for r in request.headers.get("X-Principal-Roles", "").split(",") if r.strip())
        if not identity or not roles:
            raise PermissionError("PRINCIPAL_HEADERS_REQUIRED")
        return Principal(identity, roles)

    def required(data, key, typ=None):
        if key not in data or (typ and type(data[key]) is not typ):
            raise ValueError("invalid_or_missing:" + key)
        return data[key]

    def version(data):
        value = required(data, "expected_state_version", int)
        if value < 1:
            raise ValueError("invalid_expected_state_version")
        return value

    def dispatch(path, params, data, actor, key):
        if path == "/v1/projects":
            return service.register_project(required(data, "name", str), Path(required(data, "repo_root", str)), actor)
        if path == "/v1/projects/{project_id}/snapshots":
            return service.snapshot(params["project_id"], actor, data.get("base_commit_oid", "WORKTREE"))
        if path == "/v1/projects/{project_id}/requirements":
            return service.register_requirement(params["project_id"], required(data, "requirement_id", str), required(data, "title", str),
                                                required(data, "observable_spec", dict), actor, data.get("revision", 1))
        if path == "/v1/changes":
            return service.create_change(required(data, "project_id", str), required(data, "snapshot_id", str),
                required(data, "allowed_paths", list), actor, key,
                **{k: data[k] for k in ("intended_deltas", "known_defect_ids", "forbidden_paths", "requirement_refs", "budget_limit_micro_usd") if k in data})
        if path == "/v1/oracle-bundles/{bundle_id}/freeze":
            return service.freeze_oracle(params["bundle_id"], actor, version(data),
                [Path(p) for p in data.get("oracle_test_paths", [])], data.get("invariants"), data.get("normalization_policy"), data.get("blind", True))
        if "change_id" in params:
            change = params["change_id"]
            expected = version(data)
            if path.endswith("/risk-assessments"):
                return service.assess_risk(change, actor, expected, required(data, "changed_paths", list), data.get("diff_facts"), data.get("llm_proposed_class"))
            if path.endswith("/verification-plans"):
                return service.create_plan(change, actor, expected, data.get("obligations_spec"))
            if path.endswith("/gate-evaluate"):
                gate = required(data, "gate_type", str)
                if gate == "PREFLIGHT":
                    return service.evaluate_preflight(change, actor, expected, data.get("logic_ir"), data.get("commands"), data.get("fault_plan"))
                if gate == "RUNTIME":
                    # Client reports/observations are intentionally never used.
                    return service.implement_and_verify(change, actor, expected, required(data, "patches", dict), data.get("diff_facts"), data.get("timeout_sec", 30))
                raise ValueError("invalid_gate_type")
            if path.endswith("/approvals"):
                return service.approve(change, actor, expected, data.get("bindings"))
            if path.endswith("/baseline-promotions"):
                return service.promote(change, actor, expected, required(data, "approval_id", str), data.get("expected_baseline_version", 0))
        if path == "/v1/engineering-decisions":
            args = {k: data[k] for k in ("decision_id", "revision", "change_id", "snapshot_id", "rejected_options", "tradeoffs", "invalidation_triggers", "status", "supersedes_revision") if k in data}
            return service.record_engineering_decision(required(data, "project_id", str), actor,
                problem=required(data, "problem", str), selected_option=required(data, "selected_option", str),
                rationale=required(data, "rationale", str), applicability=required(data, "applicability", dict), **args)
        if path == "/v1/rag/context-pack":
            return service.context_pack(required(data, "project_id", str), required(data, "snapshot_id", str), actor,
                data.get("role", "ANALYZER"), data.get("query", ""),
                **{k: data[k] for k in ("exact_paths", "exact_req_ids", "budget_tokens", "candidate_source_prefix") if k in data})
        raise KeyError(path)

    def translate(exc):
        if isinstance(exc, PermissionError):
            return HTTPException(403, str(exc))
        if isinstance(exc, (CoreStorageError, sqlite3.IntegrityError)):
            return HTTPException(getattr(exc, "status_code", 409), str(exc))
        if isinstance(exc, KeyError):
            return HTTPException(404, str(exc))
        if isinstance(exc, PolicyViolation):
            return HTTPException(403, exc.reason_code)
        return HTTPException(422, str(exc))

    def make_write(path):
        def write(request: Request, data: dict = Body(...)):
            try:
                actor = principal(request)
                key = request.headers.get("Idempotency-Key", "").strip()
                if not key:
                    raise ValueError("Idempotency-Key_required")
                data = {k: v for k, v in data.items() if k not in {"reviewer", "actor", "principal", "approver_principal_id"}}
                identity = sha256_canonical({"path": request.url.path, "data": data})
                request_key = sha256_canonical({"actor": actor.principal_id, "path": request.url.path, "key": key})
                # Persisted response replay is scoped to the authenticated project
                # owner. It cannot resurrect roles that the current caller lacks.
                with service.db._lock:
                    with service.db.read_conn() as conn:
                        row = conn.execute("SELECT project_id,payload_json FROM event_ledger WHERE entity_id=? AND event_type='API_RESPONSE' ORDER BY event_seq DESC LIMIT 1", (request_key,)).fetchone()
                    if row:
                        service.authorize(row["project_id"], actor)
                        if path.endswith(("/approvals", "/baseline-promotions")):
                            actor.require("reviewer")
                        if path.endswith("/freeze"):
                            actor.require("verifier", "reviewer")
                        cached = parse_strict_json(row["payload_json"])
                        if cached["identity"] != identity:
                            raise IdempotencyConflictError()
                        return JSONResponse(cached["response"], status_code=cached.get("http_status", 200))
                    response = dispatch(path, request.path_params, data, actor, key)
                    project_id = response.get("project_id") or data.get("project_id") or request.path_params.get("project_id")
                    if not project_id and "change_id" in request.path_params:
                        project_id = service.job_for_change(request.path_params["change_id"])["project_id"]
                    if not project_id and "bundle_id" in request.path_params:
                        bundle = service._row("oracle_bundles", "oracle_bundle_id", request.path_params["bundle_id"])
                        project_id = service.job_for_change(bundle["change_id"])["project_id"]
                    status = 409 if path.endswith("/gate-evaluate") and response.get("decision") in {"FAIL", "HOLD"} else 200
                    service.ledger.append(project_id, None, "api_request", request_key, "API_RESPONSE", actor.principal_id,
                                          {"identity": identity, "response": response, "http_status": status})
                    return JSONResponse(response, status_code=status)
            except (PermissionError, CoreStorageError, sqlite3.IntegrityError, ValueError, KeyError, OSError, ValidationError, PolicyViolation) as exc:
                raise translate(exc) from exc
        return write

    for path in ("/v1/projects", "/v1/projects/{project_id}/snapshots", "/v1/projects/{project_id}/requirements",
                 "/v1/changes", "/v1/changes/{change_id}/risk-assessments", "/v1/changes/{change_id}/verification-plans",
                 "/v1/oracle-bundles/{bundle_id}/freeze", "/v1/changes/{change_id}/gate-evaluate",
                 "/v1/changes/{change_id}/approvals", "/v1/changes/{change_id}/baseline-promotions",
                 "/v1/engineering-decisions", "/v1/rag/context-pack"):
        app.add_api_route(path, make_write(path), methods=["POST"])

    @app.get("/v1/health")
    def health():
        return {"status": "ok", "capabilities": CapabilityProbe.probe()}

    @app.get("/v1/projects/{project_id}/understanding")
    def understanding(project_id: str, request: Request):
        try:
            return service.understanding(project_id, principal(request))
        except (PermissionError, KeyError) as exc:
            raise translate(exc) from exc

    @app.get("/v1/engineering-decisions")
    def decisions(project_id: str, request: Request):
        try:
            return service.list_decisions(project_id, principal(request))
        except (PermissionError, KeyError) as exc:
            raise translate(exc) from exc

    @app.get("/v1/artifacts/{blob_hash}")
    def artifact(blob_hash: str, request: Request, project_id: str | None = None):
        try:
            header_project = request.headers.get("X-Project-Id")
            if header_project and project_id and header_project != project_id:
                raise PermissionError("PROJECT_SCOPE_CONFLICT")
            project_id = project_id or header_project
            if not project_id:
                raise PermissionError("PROJECT_SCOPE_REQUIRED")
            data = service.get_artifact(blob_hash, project_id, principal(request))
            return Response(data, media_type="application/octet-stream")
        except (PermissionError, KeyError, ValueError) as exc:
            raise translate(exc) from exc

    return app
