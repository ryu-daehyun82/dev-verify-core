"""Read-only source inventory and conservative, non-executing Python analysis."""
from __future__ import annotations

import ast
import fnmatch
import os
import re
import stat
from collections import Counter
from pathlib import Path
from uuid import uuid4

from .canonical import PolicyViolation, canonical_json_bytes, normalize_rel_path, sha256_bytes, sha256_canonical
from .storage import EventLedger, SingleWriterDB, _required_row


def _json(value):
    return canonical_json_bytes(value).decode()


def _inventory(root: Path, exclusions: tuple[str, ...], errors: list | None = None):
    def excluded(path):
        return any(fnmatch.fnmatchcase(path, g) or
                   (g.endswith("/**") and fnmatch.fnmatchcase(path, g[:-3])) or
                   ("/" not in g and any(fnmatch.fnmatchcase(p, g) for p in path.split("/")))
                   for g in exclusions)

    def on_error(error):
        if errors is None:
            raise error
        errors.append(error)

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=on_error):
        dirs.sort()
        files.sort()
        for name in dirs[:]:
            path = Path(directory) / name
            rel = path.relative_to(root).as_posix()
            normalize_rel_path(rel, root)
            if excluded(rel) or path.is_symlink():
                dirs.remove(name)
                yield rel, path, True
        for name in files:
            path = Path(directory) / name
            rel = path.relative_to(root).as_posix()
            normalize_rel_path(rel, root)
            yield rel, path, excluded(rel)


def snapshot_repository(db: SingleWriterDB, project_id: str, repo_root: Path, base_commit_oid: str,
                        exclusion_globs: tuple[str, ...] = (".git/**", ".venv/**", "__pycache__/**", "*.pyc", ".env*"),
                        max_files: int = 5000) -> dict:
    if max_files < 1:
        raise ValueError("invalid_max_files")
    root = Path(repo_root).resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(root)
    entries, seen, errors = [], set(), []
    inventory_status = "LISTED"
    for raw, path, excluded in _inventory(root, exclusion_globs, errors):
        if len(entries) >= max_files:
            inventory_status = "PARTIAL"
            break
        rel = normalize_rel_path(raw, root)
        if rel in seen:
            raise PolicyViolation("DUPLICATE_NORMALIZED_PATH")
        seen.add(rel)
        status, reason, content = "EXCLUDED", "EXCLUSION_POLICY", b""
        try:
            metadata = path.stat()
            size = metadata.st_size
            if not excluded and not stat.S_ISREG(metadata.st_mode):
                excluded, reason = True, "SPECIAL_FILE"
        except OSError as exc:
            errors.append(exc)
            size, excluded, status, reason = 0, True, "ERROR", "READ_ERROR"
        if not excluded:
            try:
                content = path.read_bytes()
                size = len(content)
                if b"\x00" in content:
                    reason = "BINARY"
                else:
                    if path.suffix == ".py":
                        try:
                            ast.parse(content, filename=rel)
                            status, reason = "SUPPORTED_PARSED", None
                        except (SyntaxError, ValueError):
                            status, reason = "ERROR", "SYNTAX_ERROR"
                    else:
                        try:
                            content.decode("utf-8-sig")
                            status, reason = "TEXT_ONLY", None
                        except UnicodeDecodeError:
                            reason = "BINARY"
            except OSError:
                status, reason = "ERROR", "READ_ERROR"
                inventory_status = "PARTIAL"
        entries.append({"path": rel, "content_hash": sha256_bytes(content), "byte_size": size,
                        "parse_status": status, "exclude_reason": reason,
                        "language": "python" if path.suffix == ".py" else None})
    entries.sort(key=lambda e: e["path"])
    if errors:
        inventory_status = "PARTIAL" if entries else "FAILED"
    exclusion_hash = sha256_canonical(list(exclusion_globs))
    snapshot_hash = sha256_canonical({"base_commit_oid": base_commit_oid, "exclusion_policy_hash": exclusion_hash,
                                      "inventory_status": inventory_status, "entries": entries})
    with db.immediate_tx() as conn:
        previous = conn.execute("SELECT snapshot_id FROM snapshots WHERE project_id=? AND snapshot_hash=?",
                                (project_id, snapshot_hash)).fetchone()
        snapshot_id = previous[0] if previous else str(uuid4())
        if not previous:
            seq = EventLedger(db).append(project_id, None, "snapshot", snapshot_id, "SNAPSHOT_LISTED", "analysis",
                                         {"snapshot_hash": snapshot_hash, "inventory_status": inventory_status})
            locks = [(e["path"], e["content_hash"]) for e in entries if "lock" in e["path"]]
            conn.execute("INSERT INTO snapshots(snapshot_id,project_id,base_commit_oid,exclusion_policy_hash,"
                         "dependency_lock_hash,env_digest,snapshot_hash,inventory_status,total_files,created_event_seq) "
                         "VALUES (?,?,?,?,?,?,?,?,?,?)", (snapshot_id, project_id, base_commit_oid, exclusion_hash,
                         sha256_canonical(locks), sha256_canonical({"analysis": "AST_ONLY"}), snapshot_hash,
                         inventory_status, len(entries), seq))
            for e in entries:
                conn.execute("INSERT INTO snapshot_files(snapshot_file_id,snapshot_id,relative_path_nfc,content_hash,"
                             "byte_size,language,parse_status,exclude_reason) VALUES (?,?,?,?,?,?,?,?)",
                             (str(uuid4()), snapshot_id, e["path"], e["content_hash"], e["byte_size"],
                              e["language"], e["parse_status"], e["exclude_reason"]))
    return {"snapshot_id": snapshot_id, "snapshot_hash": snapshot_hash, "inventory_status": inventory_status,
            "total_files": len(entries), "parse_counts": dict(Counter(e["parse_status"] for e in entries))}


def classify_unresolved_edge(from_layer: str, relation: str, hop_distance: int,
                             touches_security_or_forbidden: bool, is_benign_sink: bool = False) -> str:
    blocking = (from_layer in {"L4_auth", "L4", "security", "security_boundary"}
                or touches_security_or_forbidden
                or (hop_distance <= 2 and relation in {"calls", "writes", "emits"} and not is_benign_sink))
    return "BLOCKING_UNRESOLVED" if blocking else "NON_BLOCKING_UNRESOLVED"


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _call_name(node.value) + "." + node.attr
    return "<dynamic>"


def extract_python_graph(db: SingleWriterDB, project_id: str, snapshot_id: str, repo_root: Path,
                         *, apply_framework_adapters: bool = True) -> dict:
    root = Path(repo_root).resolve(strict=True)
    with db.read_conn() as conn:
        snap = _required_row(conn, "snapshots", "snapshot_id", snapshot_id)
        if snap["project_id"] != project_id:
            raise ValueError("snapshot_project_mismatch")
        rows = conn.execute("SELECT * FROM snapshot_files WHERE snapshot_id=? AND parse_status='SUPPORTED_PARSED' "
                            "AND language='python'", (snapshot_id,)).fetchall()
    actual = {normalize_rel_path(raw, root): path for raw, path, exc in _inventory(root, ()) if not exc}
    trees = {}
    for row in rows:
        path = actual.get(row["relative_path_nfc"])
        if path is None or sha256_bytes(path.read_bytes()) != row["content_hash"]:
            raise ValueError("STALE_EVIDENCE")
        trees[row["relative_path_nfc"]] = ast.parse(path.read_bytes())
    nodes, edges, definitions, owners, module_names, imports = {}, [], {}, {}, {}, {}
    parents, scope_defs, shadowed, scope_kinds = {}, {}, {}, {}

    def node(path, name, subtype, tree=None):
        logical = path + ":" + name
        ident = sha256_canonical([project_id, snapshot_id, logical])
        nodes.setdefault(ident, {"node_id": ident, "logical_id": logical, "name": name,
                                "kind": subtype if subtype in {"endpoint", "effect_site"} else "symbol",
                                "path": path, "start": getattr(tree, "lineno", 1),
                                "end": getattr(tree, "end_lineno", 1),
                                "layer": "L4" if re.search(r"auth|security|policy|secret|egress", path, re.I) else "L3"})
        return ident

    # Build every definition before resolving imports or forward calls.
    for path, tree in trees.items():
        module = path.removesuffix(".py").replace("/", ".").removesuffix(".__init__")
        module_names[module] = path
        module_id = node(path, "<module>", "module", tree)
        definitions[path, "<module>"] = module_id
        parents[module_id], scope_kinds[module_id] = None, "module"

        def visit_defs(current, prefix="", owner=module_id):
            owners[path, id(current)] = owner
            for child in ast.iter_child_nodes(current):
                if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    qual = prefix + child.name
                    ident = node(path, qual, type(child).__name__, child)
                    definitions[path, qual] = ident
                    if child.name in scope_defs.get(owner, {}):
                        shadowed.setdefault(owner, set()).add(child.name)
                    scope_defs.setdefault(owner, {})[child.name] = ident
                    parents[ident], scope_kinds[ident] = owner, type(child).__name__
                    visit_defs(child, qual + ".", ident)
                else:
                    visit_defs(child, prefix, owner)
        visit_defs(tree)
        for item in ast.walk(tree):
            owner = owners[path, id(item)]
            if isinstance(item, ast.arg):
                shadowed.setdefault(owner, set()).add(item.arg)
            elif isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)):
                shadowed.setdefault(owner, set()).add(item.id)
            elif isinstance(item, (ast.Global, ast.Nonlocal)):
                shadowed.setdefault(owner, set()).update(item.names)
            elif isinstance(item, ast.ExceptHandler) and item.name:
                shadowed.setdefault(owner, set()).add(item.name)
            if isinstance(item, ast.Import):
                for alias in item.names:
                    imports.setdefault(owner, {})[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
            elif isinstance(item, ast.ImportFrom):
                package = module.split(".") if path.endswith("/__init__.py") else module.split(".")[:-1]
                prefix = ".".join(package[:len(package) - item.level + 1]) if item.level else ""
                target = ".".join(p for p in (prefix, item.module) if p)
                for alias in item.names:
                    imports.setdefault(owner, {})[alias.asname or alias.name] = target + "." + alias.name

    def scopes(owner):
        yield owner
        current = parents[owner]
        while current:
            # A method's free variables do not resolve in the class namespace.
            if scope_kinds[current] != "ClassDef":
                yield current
            current = parents[current]

    def binding(owner, name):
        head = name.split(".")[0]
        for scope in scopes(owner):
            if head in shadowed.get(scope, ()):
                return "shadowed", None
            if head in scope_defs.get(scope, {}):
                return "definition", scope_defs[scope][head]
            if head in imports.get(scope, {}):
                return "import", imports[scope][head]
        return None, None

    def resolve(path, owner, name):
        head, _, tail = name.partition(".")
        kind, value = binding(owner, head)
        if kind == "definition":
            if not tail:
                return value
            if scope_kinds[value] == "ClassDef":
                return definitions.get((path, nodes[value]["name"] + "." + tail))
        if kind == "import":
            fullname = value + ("." + tail if tail else "")
            for module, target_path in module_names.items():
                if fullname.startswith(module + "."):
                    found = definitions.get((target_path, fullname[len(module) + 1:]))
                    if found:
                        return found
        return None

    def edge(path, source, target, relation, resolution, label=""):
        identity = sha256_canonical([source, target, relation])
        if not any(e["edge_id"] == identity for e in edges):
            edges.append({"edge_id": identity, "from_id": source, "to_id": target, "relation": relation,
                          "resolution_kind": resolution, "label": label})

    for path, tree in trees.items():
        framework_calls = set()
        for item in ast.walk(tree):
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                owner = owners[path, id(item)]
                for decorator in item.decorator_list:
                    if isinstance(decorator, ast.Call) and re.fullmatch(r"(?:app|router)\.(get|post|put|delete|patch)", _call_name(decorator.func)):
                        endpoint = node(path, "fastapi:route:" + str(decorator.lineno), "endpoint", decorator)
                        edge(path, endpoint, owner, "calls", "STATIC_POSSIBLE", "FASTAPI_ADAPTER")
                        framework_calls.add(id(decorator))
        for item in ast.walk(tree):
            if not isinstance(item, ast.Call) or id(item) in framework_calls:
                continue
            source = owners[path, id(item)]
            name = _call_name(item.func)
            target = resolve(path, source, name)
            resolved = "STATIC_RESOLVED" if target else "UNRESOLVED"
            # Builtin value operations have no user-dispatched effect in this model.
            builtin = binding(source, name)[0] is None
            if builtin and name in {"len", "str", "int", "float", "bool", "range", "print", "repr"}:
                resolved = "STATIC_POSSIBLE"
            depends_kind, depends_value = binding(source, name)
            if ((name == "Depends" and depends_kind != "shadowed") or
                    (depends_kind == "import" and depends_value == "fastapi.Depends")) and item.args:
                dep = resolve(path, source, _call_name(item.args[0]))
                edge(path, source, dep or node(path, "unresolved:Depends:" + str(item.lineno), "symbol", item),
                     "depends_on", "STATIC_POSSIBLE", "FASTAPI_ADAPTER" if dep else "")
                continue
            relation = "calls"
            leaf = name.split(".")[-1]
            if leaf in {"execute", "executemany", "commit", "insert", "update", "delete", "save"}:
                relation = "writes"
            elif leaf in {"emit", "publish", "send", "enqueue", "put_nowait"}:
                relation = "emits"
            effect = relation != "calls" or bool(re.search(r"(?:requests|httpx|client|session)\.(get|post|put|delete|request)$", name))
            if not target:
                target = node(path, ("effect:" if effect else "unresolved:") + name + ":" + str(item.lineno),
                              "effect_site" if effect else "symbol", item)
            edge(path, source, target, relation, resolved, "BENIGN" if builtin and name in {"print", "repr"} else "")
            # A function passed as a value is not proof that it was called.
            for arg in [*item.args, *(kw.value for kw in item.keywords)]:
                callback = resolve(path, source, _call_name(arg))
                if callback:
                    edge(path, source, callback, "calls", "STATIC_POSSIBLE", "CALLBACK")
    with db.immediate_tx() as conn:
        for n in nodes.values():
            conn.execute("INSERT OR IGNORE INTO graph_nodes(node_id,logical_id,revision_id,project_id,snapshot_id,kind,layer,"
                         "name,relative_path_nfc,start_line,end_line) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                         (n["node_id"], n["logical_id"], snapshot_id, project_id, snapshot_id, n["kind"], n["layer"],
                          n["name"], n["path"], n["start"], n["end"]))
        for e in edges:
            conn.execute("INSERT OR IGNORE INTO graph_edges(edge_id,project_id,valid_snapshot_id,from_id,to_id,relation,"
                         "resolution_kind) VALUES (?,?,?,?,?,?,?)", (e["edge_id"], project_id, snapshot_id, e["from_id"],
                         e["to_id"], e["relation"], e["resolution_kind"]))
            confirmed = e["resolution_kind"] == "STATIC_RESOLVED"
            conn.execute("INSERT OR IGNORE INTO claims(claim_id,project_id,snapshot_id,subject_ref,predicate,"
                         "object_ref_or_value,epistemic_status,extractor_version) VALUES (?,?,?,?,?,?,?,?)",
                         (e["edge_id"] + ":claim", project_id, snapshot_id, e["edge_id"], e["relation"], e["to_id"],
                          "CONFIRMED" if confirmed else "INFERRED", "FASTAPI_ADAPTER" if e["label"] == "FASTAPI_ADAPTER" else "ast-1"))
            if not confirmed:
                severity = classify_unresolved_edge(nodes[e["from_id"]]["layer"], e["relation"], 1,
                                                      nodes[e["from_id"]]["layer"] == "L4", e["label"] == "BENIGN")
                conn.execute("INSERT OR IGNORE INTO gaps(gap_id,project_id,snapshot_id,required_ref,observed_ref,kind,severity) "
                             "VALUES (?,?,?,?,?,?,?)", (e["edge_id"] + ":gap", project_id, snapshot_id, e["edge_id"],
                             e["to_id"], e["label"] or "UNRESOLVED_CALL", severity))
        if apply_framework_adapters:
            apply_fastapi_adapter(db, project_id, snapshot_id)
        result_edges = [dict(r) for r in conn.execute("SELECT * FROM graph_edges WHERE project_id=? AND valid_snapshot_id=?",
                                                    (project_id, snapshot_id))]
    return {"nodes": list(nodes.values()), "edges": result_edges, "node_count": len(nodes), "edge_count": len(result_edges)}


def apply_fastapi_adapter(db: SingleWriterDB, project_id: str, snapshot_id: str) -> int:
    with db.immediate_tx() as conn:
        rows = conn.execute("SELECT c.claim_id,c.subject_ref FROM claims c JOIN graph_edges e ON e.edge_id=c.subject_ref "
                            "WHERE c.project_id=? AND c.snapshot_id=? AND c.extractor_version='FASTAPI_ADAPTER' "
                            "AND e.resolution_kind='STATIC_POSSIBLE'", (project_id, snapshot_id)).fetchall()
        for r in rows:
            conn.execute("UPDATE graph_edges SET resolution_kind='STATIC_RESOLVED' WHERE edge_id=?", (r["subject_ref"],))
            conn.execute("UPDATE claims SET epistemic_status='CONFIRMED' WHERE claim_id=?", (r["claim_id"],))
            conn.execute("UPDATE gaps SET resolution_status='RESOLVED' WHERE required_ref=?", (r["subject_ref"],))
        return len(rows)


def query_impact_slice(db: SingleWriterDB, project_id: str, snapshot_id: str, start_node_ids: list[str],
                       max_hop: int = 4, max_nodes: int = 200) -> dict:
    if max_hop < 0 or max_nodes < 1:
        raise ValueError("invalid_analysis_bounds")
    # UNION deduplicates (node, depth), avoiding exponential path enumeration.
    cap = max_nodes * (max_hop + 1) + 1
    with db.read_conn() as conn:
        rows = conn.execute("""WITH RECURSIVE slice(node_id,depth) AS (
            SELECT node_id,0 FROM graph_nodes WHERE project_id=? AND snapshot_id=? AND tombstoned=0
              AND node_id IN (SELECT value FROM json_each(?))
            UNION
            SELECT CASE WHEN e.from_id=s.node_id THEN e.to_id ELSE e.from_id END,s.depth+1
            FROM slice s JOIN graph_edges e ON (e.from_id=s.node_id OR e.to_id=s.node_id)
            JOIN graph_nodes n ON n.node_id=CASE WHEN e.from_id=s.node_id THEN e.to_id ELSE e.from_id END
            WHERE e.project_id=? AND e.valid_snapshot_id=? AND e.tombstoned=0
              AND n.project_id=? AND n.snapshot_id=? AND n.tombstoned=0 AND s.depth<? LIMIT ?
        ) SELECT node_id,MIN(depth) AS hop_distance FROM slice GROUP BY node_id ORDER BY hop_distance,node_id""",
                            (project_id, snapshot_id, _json(start_node_ids), project_id, snapshot_id,
                             project_id, snapshot_id, max_hop, cap)).fetchall()
        selected = rows[:max_nodes]
        ids = [r["node_id"] for r in selected]
        nodes = [dict(r) for r in conn.execute("SELECT * FROM graph_nodes WHERE node_id IN (SELECT value FROM json_each(?)) "
                                             "AND project_id=? AND snapshot_id=? AND tombstoned=0", (_json(ids), project_id, snapshot_id))]
        edges = [dict(r) for r in conn.execute("SELECT * FROM graph_edges WHERE project_id=? AND valid_snapshot_id=? "
                    "AND tombstoned=0 AND from_id IN (SELECT value FROM json_each(?)) "
                    "AND to_id IN (SELECT value FROM json_each(?))", (project_id, snapshot_id, _json(ids), _json(ids)))]
    return {"nodes": nodes, "edges": edges, "node_ids": ids,
            "impact_incomplete": len(rows) >= max_nodes or any(r["hop_distance"] >= max_hop for r in selected),
            "max_hop": max_hop, "max_nodes": max_nodes}


def promote_runtime_observed(db: SingleWriterDB, edge_id: str, claim_id: str) -> None:
    with db.immediate_tx() as conn:
        edge = _required_row(conn, "graph_edges", "edge_id", edge_id)
        claim = _required_row(conn, "claims", "claim_id", claim_id)
        if (claim["project_id"], claim["snapshot_id"], claim["subject_ref"]) != (edge["project_id"], edge["valid_snapshot_id"], edge_id):
            raise ValueError("claim_edge_mismatch")
        conn.execute("UPDATE graph_edges SET resolution_kind='RUNTIME_OBSERVED' WHERE edge_id=?", (edge_id,))
        conn.execute("UPDATE claims SET epistemic_status='CONFIRMED' WHERE claim_id=?", (claim_id,))
        conn.execute("UPDATE gaps SET resolution_status='RESOLVED' WHERE project_id=? AND snapshot_id=? AND required_ref=?",
                     (edge["project_id"], edge["valid_snapshot_id"], edge_id))


def issue_scope_waiver(db: SingleWriterDB, gap_id: str, project_id: str, expires_snapshot_id: str,
                       reason: str, signed_by: str, *, is_r4_or_forbidden: bool = False) -> str:
    if is_r4_or_forbidden:
        raise PolicyViolation("WAIVER_FORBIDDEN")
    if not reason.strip() or not signed_by.strip():
        raise ValueError("waiver_requires_reason_and_signature")
    with db.immediate_tx() as conn:
        gap = _required_row(conn, "gaps", "gap_id", gap_id)
        snapshot = _required_row(conn, "snapshots", "snapshot_id", expires_snapshot_id)
        if gap["project_id"] != project_id or snapshot["project_id"] != project_id:
            raise ValueError("waiver_project_mismatch")
        sensitive = conn.execute("SELECT 1 FROM graph_edges e JOIN graph_nodes n ON n.node_id IN (e.from_id,e.to_id) "
                                 "WHERE e.edge_id=? AND n.layer='L4'", (gap["required_ref"],)).fetchone()
        if sensitive or "FORBIDDEN" in gap["kind"].upper() or "R4" in gap["kind"].upper():
            raise PolicyViolation("WAIVER_FORBIDDEN")
        ident = str(uuid4())
        conn.execute("INSERT INTO scope_waivers(waiver_id,gap_id,project_id,expires_snapshot_id,reason,signed_by) VALUES (?,?,?,?,?,?)",
                     (ident, gap_id, project_id, expires_snapshot_id, reason, signed_by))
        conn.execute("UPDATE gaps SET resolution_status='WAIVED' WHERE gap_id=?", (gap_id,))
        return ident
