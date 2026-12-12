from __future__ import annotations

import json
import math
import re
import struct
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from uuid import uuid4

from .canonical import canonical_json_bytes, normalize_rel_path, sha256_bytes
from .storage import EventLedger, SingleWriterDB, _required_row

_IDENT_RE = re.compile(r"[A-Za-z0-9_./:-]{2,}")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_KO_SEQ_RE = re.compile(r"[가-힣]{2,}")
_KO_SUFFIXES = ("에서는", "으로는", "에게는", "에서", "으로", "에게", "까지", "부터", "은", "는", "이", "가", "을", "를", "의", "에", "도", "로", "와", "과")
AUTHORITY_WEIGHT = {1: 1.40, 2: 1.30, 3: 1.15, 4: 1.00, 5: 0.70}
ROLE_BUDGETS = {"ANALYZER": (35, 20, 35, 10), "DESIGNER": (25, 35, 25, 15),
                "CODER": (45, 25, 20, 10), "VERIFIER_RUN": (20, 45, 20, 15),
                "APPROVER": (25, 40, 15, 20), "VERIFIER_FREEZE": (0, 60, 25, 15)}


def _json(value):
    return canonical_json_bytes(value).decode()


def build_search_tokens(text: str) -> str:
    """The v1.0 design, section 3.1 (including suffixes and 2/3-grams)."""
    tokens = []
    for ident in _IDENT_RE.findall(text):
        tokens.append(ident.lower())
        for seg in re.split(r"[/_.:-]+", ident):
            if not seg:
                continue
            tokens.append(seg.lower())
            tokens.extend(p.lower() for p in _CAMEL_RE.split(seg) if len(p) >= 2)
    for word in _KO_SEQ_RE.findall(text):
        tokens.append(word)
        stem = word
        for suf in _KO_SUFFIXES:
            if len(stem) > len(suf) + 1 and stem.endswith(suf):
                stem = stem[:-len(suf)]
                tokens.append(stem)
                break
        if len(stem) >= 3:
            tokens.extend(stem[i:i + 2] for i in range(len(stem) - 1))
        if len(stem) >= 4:
            tokens.extend(stem[i:i + 3] for i in range(len(stem) - 2))
    return " ".join(dict.fromkeys(tokens))


def scan_secrets_and_pii(text: str) -> list[str]:
    # Return detector names only, never the credential or PII itself.
    patterns = {
        "API_KEY": r"\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|xoxb-[A-Za-z0-9-]{10,})",
        "PEM_PRIVATE_KEY": r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
        "JWT": r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        "DB_CREDENTIAL": r"\bpostgres(?:ql)?://[^\s:/@]+:[^\s@]+@",
        "KR_RRN": r"(?<!\d)\d{6}[- ]?[1-8]\d{6}(?!\d)",
        "KR_PHONE": r"(?<!\d)(?:\+82[- .]?1[016789]|01[016789])[- .]?\d{3,4}[- .]?\d{4}(?!\d)",
        "EMAIL": r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b",
    }
    found = [kind for kind, pattern in patterns.items() if re.search(pattern, text)]
    for match in re.finditer(r"(?<![\w])[A-Za-z0-9_+/=-]{32,}(?![\w])", text):
        token = match.group()
        counts = Counter(token)
        entropy = -sum(n / len(token) * math.log2(n / len(token)) for n in counts.values())
        threshold = 3.0 if re.fullmatch(r"[a-fA-F0-9]+", token) else 4.0
        if entropy >= threshold:
            found.append("HIGH_ENTROPY_TOKEN")
            break
    return found


@dataclass(frozen=True)
class RetrievalScope:
    allowed_project_ids: tuple[str, ...]
    snapshot_id: str
    max_classification: int = 2
    destination_mask: int = 0
    as_of_event_seq: int | None = None
    excluded_change_ids: tuple[str, ...] = ()

    def __post_init__(self):
        if not 0 <= self.max_classification <= 3 or self.destination_mask < 0:
            raise ValueError("invalid_retrieval_scope")
        if self.as_of_event_seq is not None and (type(self.as_of_event_seq) is not int or self.as_of_event_seq < 0):
            raise ValueError("invalid_retrieval_scope")
        object.__setattr__(self, "allowed_project_ids", tuple(self.allowed_project_ids))
        object.__setattr__(self, "excluded_change_ids", tuple(self.excluded_change_ids))


@dataclass
class ContextPackResult:
    status: str
    reason_codes: list[str] = field(default_factory=list)
    chunks: list[dict] = field(default_factory=list)
    conflicts_and_warnings: list[dict] = field(default_factory=list)
    slots: dict[str, list[dict]] = field(default_factory=dict)
    budget_allocation: dict[str, int] = field(default_factory=dict)
    used_tokens: int = 0
    data_classification: int = 0
    egress_allowed_mask: int = 0
    excluded_chunks: list[dict] = field(default_factory=list)

    def __getitem__(self, key):
        return getattr(self, key)


def _prefilter(scope: RetrievalScope, *, alias: str = "c", include_tombstones: bool = False):
    """Shared by every candidate SELECT, including warnings and embeddings.

    The fixed v1 schema has no origin metadata column. Origin is stored as an
    immutable event, and also recognized in source_ref or JSON body metadata.
    """
    c = alias
    clauses = [f"{c}.project_id IN (SELECT value FROM json_each(?))",
               f"({c}.snapshot_id IS NULL OR {c}.snapshot_id=?)",
               f"{c}.data_classification<=?",
               f"(?=0 OR ({c}.egress_allowed_mask & ?)=?)",
               f"(? IS NULL OR {c}.created_event_seq<=?)"]
    args = [_json(scope.allowed_project_ids), scope.snapshot_id, scope.max_classification,
            scope.destination_mask, scope.destination_mask, scope.destination_mask,
            scope.as_of_event_seq, scope.as_of_event_seq]
    if not include_tombstones:
        clauses.append(f"{c}.tombstone_at IS NULL")
    clauses.append(f"""NOT EXISTS (SELECT 1 FROM json_each(?) x WHERE
        instr('/' || replace(replace(replace({c}.source_ref,':','/'),'#','/'),'|','/') || '/', '/' || x.value || '/')>0
        OR CASE WHEN json_valid({c}.body_text) THEN
          COALESCE(json_extract({c}.body_text,'$.origin_change_id'),json_extract({c}.body_text,'$.change_id'),
                   json_extract({c}.body_text,'$.metadata.origin_change_id'),json_extract({c}.body_text,'$.metadata.change_id'))=x.value
          ELSE 0 END
        OR EXISTS (SELECT 1 FROM event_ledger l WHERE l.entity_type='rag_chunk' AND l.entity_id={c}.chunk_id
          AND l.project_id={c}.project_id AND l.event_type='RAG_CHUNK_INDEXED'
          AND json_extract(l.payload_json,'$.origin_change_id')=x.value))""")
    args.append(_json(scope.excluded_change_ids))
    return " AND ".join(clauses), args


def _chunk_source(scope):
    """Project immutable decision-outcome events onto the v1 mutable flag.

    Keep the original decision searchable before its later contradiction. The
    same event cutoff/excluded-change filter applies to penalties and warnings.
    Parameters from this subquery precede parameters from the WHERE clause.
    """
    matching = """l.project_id=c0.project_id AND l.entity_type='engineering_decision'
        AND l.event_type='DECISION_OUTCOME_RECORDED'
        AND c0.source_ref='decision:' || l.entity_id || ':' || json_extract(l.payload_json,'$.revision')
        AND json_extract(l.payload_json,'$.outcome_status')='OBSERVED_CONTRADICTION'"""
    source = f"""(SELECT c0.*,CASE WHEN c0.corpus_kind='ENGINEERING_DECISION'
        AND EXISTS (SELECT 1 FROM event_ledger l WHERE {matching})
        THEN EXISTS (SELECT 1 FROM event_ledger l JOIN jobs j ON j.job_id=l.job_id
          WHERE {matching} AND (? IS NULL OR l.event_seq<=?)
          AND j.change_id NOT IN (SELECT value FROM json_each(?)))
        ELSE c0.has_contradiction END AS retrieval_has_contradiction FROM rag_chunks c0)"""
    return source, [scope.as_of_event_seq, scope.as_of_event_seq, _json(scope.excluded_change_ids)]


def _chunk_dict(row):
    chunk = dict(row)
    chunk["has_contradiction"] = chunk.pop("retrieval_has_contradiction", chunk["has_contradiction"])
    return chunk


def _validate_vector(vector, expected_dim):
    if (expected_dim < 1 or not isinstance(vector, (list, tuple)) or len(vector) != expected_dim
            or any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in vector)):
        raise ValueError("DIMENSION_MISMATCH")


def _unit_vector(vector):
    scale = max((abs(v) for v in vector), default=0)
    if not scale:
        return [0.0] * len(vector)
    scaled = [v / scale for v in vector]
    norm = math.sqrt(sum(v * v for v in scaled))
    return [v / norm for v in scaled]


def _scoped_graph_slice(conn, scope, start_node_ids):
    where, args = _prefilter(scope)
    source, source_args = _chunk_source(scope)
    # Every step of the recursion joins eligible nodes. An invisible node cannot
    # become a bridge to another candidate, even if its path is guessed.
    rows = conn.execute(f"""WITH RECURSIVE eligible AS MATERIALIZED (
        SELECT DISTINCT n.node_id,n.project_id,n.logical_id,n.relative_path_nfc FROM graph_nodes n
        JOIN {source} c ON c.project_id=n.project_id AND
          (c.source_ref=n.logical_id OR c.relative_path_nfc=n.relative_path_nfc)
        WHERE {where} AND n.snapshot_id=? AND n.tombstoned=0
    ), walk(project_id,node_id,depth) AS (
        SELECT project_id,node_id,0 FROM eligible WHERE node_id IN (SELECT value FROM json_each(?))
        UNION
        SELECT w.project_id,t.node_id,w.depth+1 FROM walk w JOIN graph_edges e
          ON (e.from_id=w.node_id OR e.to_id=w.node_id) AND e.project_id=w.project_id
        JOIN eligible t ON t.node_id=CASE WHEN e.from_id=w.node_id THEN e.to_id ELSE e.from_id END
          AND t.project_id=w.project_id
        WHERE e.valid_snapshot_id=? AND e.tombstoned=0 AND w.depth<4 LIMIT 1001
    ) SELECT node_id,MIN(depth) AS hop_distance FROM walk GROUP BY node_id ORDER BY hop_distance,node_id""",
                        (*source_args, *args, scope.snapshot_id, _json(start_node_ids), scope.snapshot_id)).fetchall()
    selected = rows[:200]
    incomplete = len(rows) >= 200 or any(r["hop_distance"] >= 4 for r in selected)
    chunks = conn.execute(f"SELECT DISTINCT c.* FROM {source} c JOIN graph_nodes n ON c.project_id=n.project_id "
                          "AND (c.source_ref=n.logical_id OR c.relative_path_nfc=n.relative_path_nfc) "
                          f"WHERE {where} AND n.snapshot_id=? AND n.tombstoned=0 "
                          "AND n.node_id IN (SELECT value FROM json_each(?)) ORDER BY c.chunk_id",
                          (*source_args, *args, scope.snapshot_id, _json([r["node_id"] for r in selected]))).fetchall()
    return chunks, incomplete


class RagService:
    def index_chunk(self, db: SingleWriterDB, chunk_id: str, project_id: str, body_text: str,
                    snapshot_id: str | None = None, *, corpus_kind: str = "CODE_SYMBOL", authority_tier: int = 1,
                    epistemic_status: str = "CONFIRMED", source_ref: str = "", symbol_name: str = "",
                    relative_path_nfc: str = "", title_or_req_id: str = "", content_hash: str | None = None,
                    chunker_version: str = "ast-1", tokenizer_version: str = "tok-1",
                    data_classification: int = 0, egress_allowed_mask: int = 0, has_contradiction: bool = False,
                    created_event_seq: int | None = None, origin_change_id: str | None = None,
                    metadata: dict | None = None) -> dict:
        source_ref = source_ref or relative_path_nfc or chunk_id
        scan_text = " ".join([body_text, source_ref, symbol_name, relative_path_nfc, title_or_req_id, _json(metadata or {})])
        findings = scan_secrets_and_pii(scan_text)
        with db.immediate_tx() as conn:
            _required_row(conn, "projects", "project_id", project_id)
            if snapshot_id and _required_row(conn, "snapshots", "snapshot_id", snapshot_id)["project_id"] != project_id:
                raise ValueError("snapshot_project_mismatch")
            if relative_path_nfc and snapshot_id:
                parent = conn.execute("SELECT data_classification FROM snapshot_files WHERE snapshot_id=? AND relative_path_nfc=?",
                                      (snapshot_id, relative_path_nfc)).fetchone()
                if parent:
                    data_classification = max(data_classification, parent[0])
            old = conn.execute("SELECT * FROM rag_chunks WHERE chunk_id=?", (chunk_id,)).fetchone()
            if old and old["project_id"] != project_id:
                raise ValueError("chunk_project_mismatch")
            if old:
                data_classification = max(data_classification, old["data_classification"])
                has_contradiction = has_contradiction or bool(old["has_contradiction"])
                if old["data_classification"] == 3 and old["egress_allowed_mask"] == 0:
                    egress_allowed_mask = 0
            if findings:
                data_classification, egress_allowed_mask = 3, 0
            origin_change_id = origin_change_id or (metadata or {}).get("origin_change_id") or (metadata or {}).get("change_id")
            seq = EventLedger(db).append(project_id, None, "rag_chunk", chunk_id, "RAG_CHUNK_INDEXED", "rag",
                                         {"origin_change_id": origin_change_id, "findings": findings})
            if created_event_seq is None:
                created_event_seq = seq
            if created_event_seq < 0:
                raise ValueError("invalid_event_seq")
            # Updating content makes it new evidence; never retain an older time.
            if old and old["body_text"] != body_text:
                created_event_seq = max(created_event_seq, seq, old["created_event_seq"])
            values = (chunk_id, project_id, snapshot_id, corpus_kind, authority_tier, epistemic_status, source_ref,
                      symbol_name, relative_path_nfc, title_or_req_id, body_text,
                      build_search_tokens(" ".join([symbol_name, relative_path_nfc, title_or_req_id, body_text])),
                      content_hash or sha256_bytes(body_text.encode()), chunker_version, tokenizer_version,
                      data_classification, egress_allowed_mask, int(has_contradiction), created_event_seq)
            conn.execute("""INSERT INTO rag_chunks(chunk_id,project_id,snapshot_id,corpus_kind,authority_tier,epistemic_status,
                source_ref,symbol_name,relative_path_nfc,title_or_req_id,body_text,search_tokens,content_hash,chunker_version,
                tokenizer_version,data_classification,egress_allowed_mask,has_contradiction,created_event_seq)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(chunk_id) DO UPDATE SET
                snapshot_id=excluded.snapshot_id,corpus_kind=excluded.corpus_kind,authority_tier=excluded.authority_tier,
                epistemic_status=excluded.epistemic_status,source_ref=excluded.source_ref,symbol_name=excluded.symbol_name,
                relative_path_nfc=excluded.relative_path_nfc,title_or_req_id=excluded.title_or_req_id,body_text=excluded.body_text,
                search_tokens=excluded.search_tokens,content_hash=excluded.content_hash,chunker_version=excluded.chunker_version,
                tokenizer_version=excluded.tokenizer_version,data_classification=excluded.data_classification,
                egress_allowed_mask=excluded.egress_allowed_mask,has_contradiction=excluded.has_contradiction,
                created_event_seq=excluded.created_event_seq,tombstone_at=NULL""", values)
            row = dict(conn.execute("SELECT * FROM rag_chunks WHERE chunk_id=?", (chunk_id,)).fetchone())
        return {**row, "secret_findings": findings}

    def enqueue_outbox(self, db: SingleWriterDB, project_id: str, snapshot_id: str | None, chunk_id: str,
                       op_kind: str = "UPSERT") -> str:
        ident = str(uuid4())
        with db.immediate_tx() as conn:
            row = _required_row(conn, "rag_chunks", "chunk_id", chunk_id)
            if row["project_id"] != project_id or row["snapshot_id"] != snapshot_id:
                raise ValueError("outbox_chunk_scope_mismatch")
            conn.execute("INSERT INTO rag_index_outbox(index_job_id,project_id,snapshot_id,chunk_id,op_kind) VALUES (?,?,?,?,?)",
                         (ident, project_id, snapshot_id, chunk_id, op_kind))
        return ident

    def process_outbox_batch(self, db: SingleWriterDB, batch_size: int = 100) -> dict:
        if batch_size < 1:
            raise ValueError("invalid_batch_size")
        done = failed = 0
        with db.immediate_tx() as conn:
            jobs = conn.execute("SELECT * FROM rag_index_outbox WHERE status='PENDING' ORDER BY rowid LIMIT ?", (batch_size,)).fetchall()
            for job in jobs:
                row = conn.execute("SELECT * FROM rag_chunks WHERE chunk_id=? AND project_id=? AND snapshot_id IS ?",
                                   (job["chunk_id"], job["project_id"], job["snapshot_id"])).fetchone()
                if row is None:
                    status, failed = "FAILED", failed + 1
                else:
                    if job["op_kind"] == "TOMBSTONE":
                        conn.execute("UPDATE rag_chunks SET tombstone_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE chunk_id=?",
                                     (job["chunk_id"],))
                    else:
                        # Rebuild derived tokens; the existing FTS triggers own
                        # the actual FTS update, including replayed deliveries.
                        tokens = build_search_tokens(" ".join(row[k] for k in ("symbol_name", "relative_path_nfc", "title_or_req_id", "body_text")))
                        conn.execute("UPDATE rag_chunks SET search_tokens=? WHERE chunk_id=?", (tokens, job["chunk_id"]))
                    status, done = "DONE", done + 1
                conn.execute("UPDATE rag_index_outbox SET status=? WHERE index_job_id=?", (status, job["index_job_id"]))
        return {"processed": done + failed, "done": done, "failed": failed}

    def tombstone_missing_for_snapshot(self, db: SingleWriterDB, project_id: str, snapshot_id: str,
                                       active_chunk_ids, inventory_status: str) -> int:
        if inventory_status != "LISTED":
            return 0
        with db.immediate_tx() as conn:
            snap = _required_row(conn, "snapshots", "snapshot_id", snapshot_id)
            if snap["project_id"] != project_id:
                raise ValueError("snapshot_project_mismatch")
            if snap["inventory_status"] != "LISTED":
                return 0
            return conn.execute("UPDATE rag_chunks SET tombstone_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') "
                                "WHERE project_id=? AND snapshot_id=? AND tombstone_at IS NULL "
                                "AND chunk_id NOT IN (SELECT value FROM json_each(?))",
                                (project_id, snapshot_id, _json(list(active_chunk_ids)))).rowcount

    def search_hybrid(self, db: SingleWriterDB, scope: RetrievalScope, query: str,
                      start_node_ids: list[str] = (), exact_paths: list[str] = (), exact_req_ids: list[str] = (),
                      query_vector: list[float] | None = None, expected_dim: int = 1024, top_k: int = 20) -> dict:
        if top_k < 1:
            raise ValueError("invalid_top_k")
        if query_vector is not None:
            _validate_vector(query_vector, expected_dim)
        where, args = _prefilter(scope)
        source, source_args = _chunk_source(scope)
        query_args = [*source_args, *args]
        candidates, ranks = {}, {}
        exact, graph, lexical, vectors = [], [], [], []
        incomplete, missing = False, False

        def add(stage, rows):
            for rank, row in enumerate(rows, 1):
                chunk = _chunk_dict(row)
                ident = chunk["chunk_id"]
                candidates[ident] = chunk
                ranks.setdefault(ident, {})[stage] = rank

        with db.read_conn() as conn:
            conn.execute("BEGIN")
            for column, targets in (("relative_path_nfc", exact_paths), ("title_or_req_id", exact_req_ids)):
                for target in targets:
                    rows = conn.execute(f"SELECT c.* FROM {source} c WHERE {where} AND c.{column}=? ORDER BY c.chunk_id",
                                        (*query_args, target)).fetchall()
                    if not rows:
                        missing = True
                    exact.extend(rows)
            add("exact", exact)
            if start_node_ids:
                graph, incomplete = _scoped_graph_slice(conn, scope, start_node_ids)
                add("graph", graph)
            tokens = re.findall(r"[\w]+", build_search_tokens(query))
            # OR is deliberate: originals and their alternate spellings are
            # indexed together; demanding all originals loses mixed spelling hits.
            fts_query = " OR ".join('"' + t.replace('"', '""') + '"' for t in dict.fromkeys(tokens))
            if fts_query:
                lexical = conn.execute(f"SELECT c.*,bm25(rag_chunks_fts,4.0,2.5,3.0,1.0) AS lex_score "
                         f"FROM rag_chunks_fts JOIN {source} c ON c.chunk_seq=rag_chunks_fts.rowid "
                         f"WHERE {where} AND rag_chunks_fts MATCH ? ORDER BY lex_score,c.chunk_id LIMIT ?",
                         (*query_args, fts_query, max(40, top_k))).fetchall()
                add("lexical", lexical)
            if query_vector is not None:
                rows = conn.execute(f"SELECT c.*,e.vector_dim,e.embedding_blob FROM {source} c JOIN rag_chunk_embeddings e "
                                    f"ON e.chunk_seq=c.chunk_seq WHERE {where}", query_args).fetchall()
                query_unit = _unit_vector(query_vector)
                for row in rows:
                    try:
                        if row["vector_dim"] != expected_dim:
                            raise ValueError("DIMENSION_MISMATCH")
                        blob = row["embedding_blob"]
                        if isinstance(blob, str) or bytes(blob).lstrip().startswith(b"["):
                            vector = json.loads(blob)
                        else:
                            vector = list(struct.unpack("<" + "f" * expected_dim, blob))
                        _validate_vector(vector, expected_dim)
                    except (TypeError, struct.error, json.JSONDecodeError) as exc:
                        raise ValueError("DIMENSION_MISMATCH") from exc
                    cosine = sum(x * y for x, y in zip(query_unit, _unit_vector(vector)))
                    chunk = dict(row)
                    chunk.pop("embedding_blob")
                    chunk["vector_score"] = cosine
                    vectors.append(chunk)
                vectors.sort(key=lambda c: (-c["vector_score"], c["chunk_id"]))
                vectors = vectors[:max(40, top_k)]
                add("vector", vectors)
            # Warnings have a dedicated, untruncated slot and the same SQL ACL.
            warning_rows = conn.execute(f"SELECT c.* FROM {source} c WHERE {where} "
                        "AND (c.epistemic_status='CONFLICT' OR c.retrieval_has_contradiction=1) ORDER BY c.chunk_id", query_args).fetchall()
        scored = []
        for ident, chunk in candidates.items():
            score = sum(1 / (60 + r) for r in ranks[ident].values()) * AUTHORITY_WEIGHT[chunk["authority_tier"]]
            score *= 0.35 if chunk["has_contradiction"] else 1
            score *= 0.75 if chunk["epistemic_status"] == "INFERRED" else 1
            scored.append({**chunk, "score": score, "ranks": ranks[ident]})
        scored.sort(key=lambda c: (-c["score"], c["chunk_id"]))
        reasons = (["MISSING_EXACT_SOURCE"] if missing else []) + (["IMPACT_INCOMPLETE"] if incomplete else [])
        return {"status": "HOLD" if reasons else "READY", "reason_codes": reasons,
                "missing_exact": missing, "impact_incomplete": incomplete, "chunks": scored[:top_k],
                "results": scored[:top_k], "exact_chunks": [_chunk_dict(r) for r in exact],
                "conflicts_and_warnings": [_chunk_dict(r) for r in warning_rows]}


class ContextPackAssembler:
    def assemble(self, db: SingleWriterDB, scope: RetrievalScope, role: str, query: str,
                 exact_paths: list[str] = (), exact_req_ids: list[str] = (), budget_tokens: int = 12000,
                 candidate_source_prefix: str | None = None) -> ContextPackResult:
        if role not in ROLE_BUDGETS or budget_tokens < 0:
            raise ValueError("invalid_context_pack_request")
        search = RagService().search_hybrid(db, scope, query, exact_paths=exact_paths, exact_req_ids=exact_req_ids)
        allocation = {k: budget_tokens * percent // 100 for k, percent in
                      zip(("exact", "contracts", "graph", "references"), ROLE_BUDGETS[role])}
        result = ContextPackResult(status=search["status"], reason_codes=list(search["reason_codes"]),
                                   slots={k: [] for k in allocation}, budget_allocation=allocation)
        exact_ids = {r["chunk_id"] for r in search["exact_chunks"]}
        if search["missing_exact"]:
            # Distinguish a required secret hidden by the egress prefilter without
            # returning any bytes from it to an external pack.
            if scope.destination_mask:
                local = replace(scope, destination_mask=0, max_classification=3)
                probe = RagService().search_hybrid(db, local, "", exact_paths=exact_paths, exact_req_ids=exact_req_ids)
                if not probe["missing_exact"]:
                    result.reason_codes = ["EXTERNAL_DISALLOWED"]
            return result
        # Check the exact source against both the manifest and current disk.
        with db.read_conn() as conn:
            for chunk in search["exact_chunks"]:
                path = chunk["relative_path_nfc"]
                if not path:
                    continue
                row = conn.execute("SELECT sf.*,p.canonical_repo_root FROM snapshot_files sf JOIN snapshots s ON s.snapshot_id=sf.snapshot_id "
                                   "JOIN projects p ON p.project_id=s.project_id WHERE sf.snapshot_id=? AND s.project_id=? AND sf.relative_path_nfc=?",
                                   (scope.snapshot_id, chunk["project_id"], path)).fetchone()
                if row is None or row["parse_status"] in {"EXCLUDED", "ERROR"}:
                    result.status, result.reason_codes = "HOLD", ["STALE_EVIDENCE"]
                    return result
                root = Path(row["canonical_repo_root"])
                try:
                    normalize_rel_path(path, root)
                    stale = sha256_bytes((root / path).read_bytes()) != row["content_hash"]
                except (OSError, ValueError):
                    stale = True
                if stale or chunk["content_hash"] != row["content_hash"]:
                    result.status, result.reason_codes = "HOLD", ["STALE_EVIDENCE"]
                    return result
        pool = {c["chunk_id"]: c for c in [*search["chunks"], *search["exact_chunks"], *search["conflicts_and_warnings"]]}
        warning_ids = {c["chunk_id"] for c in search["conflicts_and_warnings"]}
        usage = dict.fromkeys(allocation, 0)
        for ident, chunk in pool.items():
            if role == "VERIFIER_FREEZE" and chunk["corpus_kind"] == "CODE_SYMBOL" and (
                    (candidate_source_prefix and (chunk["source_ref"].startswith(candidate_source_prefix)
                                                 or chunk["relative_path_nfc"].startswith(candidate_source_prefix)))
                    or chunk["source_ref"].startswith(("candidate:", "candidate/", "candidate_tree"))):
                result.excluded_chunks.append({"chunk_id": ident, "reason": "BLIND_ORACLE_FREEZE"})
                if ident in exact_ids:
                    result.status, result.reason_codes = "HOLD", ["BLIND_ORACLE_FREEZE"]
                continue
            fields = " ".join(str(chunk.get(k, "")) for k in ("body_text", "symbol_name", "relative_path_nfc", "title_or_req_id", "source_ref"))
            if scope.destination_mask and scan_secrets_and_pii(fields):
                with db.immediate_tx() as conn:
                    conn.execute("UPDATE rag_chunks SET data_classification=3,egress_allowed_mask=0 WHERE chunk_id=? AND project_id=?",
                                 (ident, chunk["project_id"]))
                result.excluded_chunks.append({"chunk_id": ident, "reason": "EXTERNAL_DISALLOWED"})
                if ident in exact_ids:
                    result.status, result.reason_codes = "HOLD", ["EXTERNAL_DISALLOWED"]
                continue
            cost = max(1, math.ceil(len(fields.encode("utf-8")) / 3))
            if ident in warning_ids:
                result.conflicts_and_warnings.append(chunk)
            slot = ("exact" if ident in exact_ids else "contracts" if chunk["corpus_kind"] in {"DOC_CONTRACT", "ENGINEERING_DECISION"}
                    else "graph" if chunk["corpus_kind"] in {"CODE_SYMBOL", "GRAPH_CLAIM_GAP"} else "references")
            if usage[slot] + cost <= allocation[slot]:
                result.slots[slot].append(chunk)
                result.chunks.append(chunk)
                usage[slot] += cost
            elif ident in exact_ids:
                result.status, result.reason_codes = "HOLD", ["CONTEXT_BUDGET_EXCEEDED"]
        result.used_tokens = sum(usage.values())
        delivered = result.chunks + result.conflicts_and_warnings
        result.data_classification = max((c["data_classification"] for c in delivered), default=0)
        if delivered:
            mask = delivered[0]["egress_allowed_mask"]
            for chunk in delivered[1:]:
                mask &= chunk["egress_allowed_mask"]
            result.egress_allowed_mask = mask
        return result
