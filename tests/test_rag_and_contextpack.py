from __future__ import annotations

import math
import struct
from dataclasses import replace

import pytest

from dev_verify_core.canonical import sha256_bytes
from dev_verify_core.rag import (ContextPackAssembler, RagService, RetrievalScope, build_search_tokens,
                                 scan_secrets_and_pii)
from dev_verify_core.risk_and_plan import DecisionRegistry


def scope(**kwargs):
    return RetrievalScope(("p",), "s", **kwargs)


def index(db, ident, body="handlePaymentTimeout 결제타임아웃중복처리", **kwargs):
    options = dict(project_id="p", snapshot_id="s", source_ref=ident, created_event_seq=1)
    options.update(kwargs)
    return RagService().index_chunk(db, ident, body_text=body, **options)


def ids(result):
    return {r["chunk_id"] for r in result["chunks"]}


def test_exact_design_tokenization():
    tokens = build_search_tokens("src/handlePaymentTimeout.py handle_payment_timeout 결제에서는 결제타임아웃중복처리").split()
    assert {"src/handlepaymenttimeout.py", "handlepaymenttimeout", "payment", "timeout", "handle_payment_timeout",
            "결제에서는", "결제", "결제타", "중복", "복처리"} <= set(tokens)
    assert len(tokens) == len(set(tokens))


@pytest.mark.parametrize("query", ["payment", "결제", "handle_payment_timeout", "중복처리", "타임아웃", 'a" OR "x'])
def test_mixed_code_korean_fts(db, query):
    index(db, "payment", symbol_name="handlePaymentTimeout", relative_path_nfc="pay.py")
    result = RagService().search_hybrid(db, scope(), query)
    if query != 'a" OR "x':
        assert "payment" in ids(result)


def test_all_retrieval_stages_prefilter_project_time_destination_change(db):
    index(db, "visible", relative_path_nfc="pay.py", title_or_req_id="REQ-1", egress_allowed_mask=1)
    index(db, "other", project_id="p2", snapshot_id="s2", relative_path_nfc="pay.py", title_or_req_id="REQ-1", egress_allowed_mask=1)
    index(db, "future", created_event_seq=100, relative_path_nfc="pay.py", title_or_req_id="REQ-1", egress_allowed_mask=1,
          epistemic_status="CONFLICT", has_contradiction=True)
    index(db, "classified", data_classification=3, relative_path_nfc="pay.py", egress_allowed_mask=1)
    index(db, "no-egress", relative_path_nfc="pay.py", egress_allowed_mask=0)
    index(db, "heldout", origin_change_id="eval", relative_path_nfc="pay.py", title_or_req_id="REQ-1", egress_allowed_mask=1)
    index(db, "metadata-heldout", body='{"metadata":{"change_id":"eval"},"text":"payment 결제"}', egress_allowed_mask=1)
    # All embeddings are present, including bad dimensions outside the scope.
    with db.immediate_tx() as c:
        for row in c.execute("SELECT chunk_seq,chunk_id FROM rag_chunks").fetchall():
            dim = 3 if row["chunk_id"] == "other" else 2
            c.execute("INSERT INTO rag_chunk_embeddings VALUES (?,?,?,?)", (row[0], "model", dim, struct.pack("<" + "f" * dim, *([1.] * dim))))
    scoped = scope(destination_mask=1, as_of_event_seq=5, excluded_change_ids=("eval",))
    result = RagService().search_hybrid(db, scoped, "payment 결제", exact_paths=["pay.py"], exact_req_ids=["REQ-1"],
                                       query_vector=[1., 1.], expected_dim=2)
    assert ids(result) == {"visible"}
    assert {r["chunk_id"] for r in result["exact_chunks"]} == {"visible"}
    assert not result["conflicts_and_warnings"]


def test_graph_stage_prefilter(db):
    for name, project, snapshot, seq in (("visible", "p", "s", 1), ("future", "p", "s", 20), ("other", "p2", "s2", 1)):
        index(db, name, "unique graph", project_id=project, snapshot_id=snapshot, created_event_seq=seq,
              source_ref="logical:" + name, relative_path_nfc=name + ".py", symbol_name=name)
        with db.immediate_tx() as c:
            c.execute("INSERT INTO graph_nodes(node_id,logical_id,revision_id,project_id,snapshot_id,kind,layer,name,relative_path_nfc) "
                      "VALUES (?,?,1,?,?,'symbol','L3',?,?)", (name, "logical:" + name, project, snapshot, name, name + ".py"))
    with db.immediate_tx() as c:
        c.execute("INSERT INTO graph_edges VALUES ('e','p','s','visible','future','calls','STATIC_RESOLVED',0)")
    result = RagService().search_hybrid(db, scope(as_of_event_seq=5), "", start_node_ids=["visible", "other"])
    assert ids(result) == {"visible"}
    assert "graph" in result["chunks"][0]["ranks"]


def test_future_graph_node_cannot_bridge_to_visible_candidates(db):
    for name, seq in (("seed", 1), ("future", 50), ("beyond", 1)):
        index(db, name, "graph only", created_event_seq=seq, source_ref="logical:" + name,
              relative_path_nfc=name + ".py", symbol_name=name)
        with db.immediate_tx() as c:
            c.execute("INSERT INTO graph_nodes(node_id,logical_id,revision_id,project_id,snapshot_id,kind,layer,name,relative_path_nfc) "
                      "VALUES (?,?,1,'p','s','symbol','L3',?,?)", (name, "logical:" + name, name, name + ".py"))
    with db.immediate_tx() as c:
        c.execute("INSERT INTO graph_edges VALUES ('first','p','s','seed','future','calls','STATIC_RESOLVED',0)")
        c.execute("INSERT INTO graph_edges VALUES ('second','p','s','future','beyond','calls','STATIC_RESOLVED',0)")
    result = RagService().search_hybrid(db, scope(as_of_event_seq=5), "", start_node_ids=["seed"])
    assert ids(result) == {"seed"}


@pytest.mark.parametrize("vector", [[1.], [1., float("nan")], [1., float("inf")]])
def test_query_vector_dimension_and_nonfinite_rejected(db, vector):
    with pytest.raises(ValueError, match="DIMENSION_MISMATCH"):
        RagService().search_hybrid(db, scope(), "x", query_vector=vector, expected_dim=2)


def test_stored_bad_vector_is_not_silently_ignored(db):
    row = index(db, "bad-vector")
    with db.immediate_tx() as c:
        c.execute("INSERT INTO rag_chunk_embeddings VALUES (?,?,?,?)", (row["chunk_seq"], "model", 2, struct.pack("<ff", 0., math.nan)))
    with pytest.raises(ValueError, match="DIMENSION_MISMATCH"):
        RagService().search_hybrid(db, scope(), "payment", query_vector=[1., 0.], expected_dim=2)


def test_contradiction_penalty_and_untruncated_warning_slot(db):
    index(db, "supported", corpus_kind="ENGINEERING_DECISION", authority_tier=4)
    index(db, "contradicted", corpus_kind="ENGINEERING_DECISION", authority_tier=4, has_contradiction=True)
    index(db, "inferred", corpus_kind="ENGINEERING_DECISION", authority_tier=4, epistemic_status="INFERRED")
    index(db, "conflict", epistemic_status="CONFLICT")
    result = RagService().search_hybrid(db, scope(), "payment", top_k=1)
    assert {r["chunk_id"] for r in result["conflicts_and_warnings"]} == {"contradicted", "conflict"}
    all_results = RagService().search_hybrid(db, scope(), "payment", top_k=10)
    scores = {r["chunk_id"]: r["score"] for r in all_results["chunks"]}
    assert scores["contradicted"] < scores["inferred"] < scores["supported"]
    pack = ContextPackAssembler().assemble(db, scope(), "DESIGNER", "payment", budget_tokens=0)
    assert {r["chunk_id"] for r in pack.conflicts_and_warnings} == {"contradicted", "conflict"}


def test_record_outcome_updates_rag_penalty(db):
    registry = DecisionRegistry()
    decision = registry.record_decision(db, "p", "payment", "retry", "avoid duplicate", {}, snapshot_id="s")
    service = RagService()
    before = service.search_hybrid(db, scope(), "payment")["chunks"][0]["score"]
    registry.record_outcome(db, decision, 1, "j", "OBSERVED_CONTRADICTION", "duplicate observed")
    after = service.search_hybrid(db, scope(), "payment")
    assert after["chunks"][0]["score"] == pytest.approx(before * .35)
    assert after["conflicts_and_warnings"]


def test_future_contradiction_does_not_leak_into_historical_score_or_warnings(db):
    registry = DecisionRegistry()
    decision = registry.record_decision(db, "p", "payment", "retry", "bounded retries", {}, snapshot_id="s")
    with db.read_conn() as c:
        cutoff = c.execute("SELECT MAX(event_seq) FROM event_ledger").fetchone()[0]
    historical = scope(as_of_event_seq=cutoff)
    service = RagService()
    before = service.search_hybrid(db, historical, "payment")
    registry.record_outcome(db, decision, 1, "j", "OBSERVED_CONTRADICTION", "later duplicate")
    replay = service.search_hybrid(db, historical, "payment")
    assert ids(replay) == ids(before)
    assert replay["chunks"][0]["score"] == before["chunks"][0]["score"]
    assert not replay["chunks"][0]["has_contradiction"] and not replay["conflicts_and_warnings"]
    # Excluding the outcome's change also excludes its later penalty, while the
    # independent decision record remains available.
    heldout = service.search_hybrid(db, scope(excluded_change_ids=("c",)), "payment")
    assert heldout["chunks"][0]["score"] == before["chunks"][0]["score"]
    assert not heldout["conflicts_and_warnings"]


@pytest.mark.parametrize("ref", ["change:heldout", "change:heldout:code", "heldout/file.py", "result#heldout|run"])
def test_source_ref_holdout_boundaries(db, ref):
    index(db, "excluded", source_ref=ref)
    assert not ids(RagService().search_hybrid(db, scope(excluded_change_ids=("heldout",)), "payment"))


@pytest.mark.parametrize("secret,kind", [
    ("sk-" + "abcdefgh12345678abcdefgh12345678", "API_KEY"),
    ("AIza" + "abcdefgh12345678abcdefgh12345678", "API_KEY"),
    ("ghp_" + "abcdefgh12345678abcdefgh12345678", "API_KEY"),
    ("xoxb" + "-1234567890-abcdefgh12345678", "API_KEY"),
    ("-----BEGIN RSA " + "PRIVATE KEY-----", "PEM_PRIVATE_KEY"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signatureTokenHere", "JWT"),
    ("postgres://user:password@localhost/db", "DB_CREDENTIAL"),
    ("0123456789abcdef0123456789abcdef", "HIGH_ENTROPY_TOKEN"),
    ("900101-1234567", "KR_RRN"), ("010-1234-5678", "KR_PHONE"),
])
def test_secret_patterns_and_no_raw_values_returned(secret, kind):
    findings = scan_secrets_and_pii(secret)
    assert kind in findings and secret not in findings


def test_index_secret_escalates_and_external_pack_blocks(db):
    row = index(db, "secret", "payment sk-" + "abcdefgh12345678abcdefgh12345678", relative_path_nfc="secret.py", egress_allowed_mask=1)
    assert row["data_classification"] == 3 and row["egress_allowed_mask"] == 0
    assert not ids(RagService().search_hybrid(db, scope(destination_mask=1, max_classification=3), "payment"))
    pack = ContextPackAssembler().assemble(db, scope(destination_mask=1), "CODER", "payment", exact_paths=["secret.py"])
    assert pack.status == "HOLD" and pack.reason_codes == ["EXTERNAL_DISALLOWED"]
    assert not pack.chunks and not pack.conflicts_and_warnings


def test_pack_rescans_legacy_secret_and_warning_metadata(db):
    row = index(db, "legacy", "payment", egress_allowed_mask=1, epistemic_status="CONFLICT")
    with db.immediate_tx() as c:
        c.execute("UPDATE rag_chunks SET source_ref='sk-" + "abcdefgh12345678abcdefgh12345678' WHERE chunk_id='legacy'")
    pack = ContextPackAssembler().assemble(db, scope(destination_mask=1), "CODER", "payment")
    assert not pack.chunks and not pack.conflicts_and_warnings
    assert pack.excluded_chunks == [{"chunk_id": "legacy", "reason": "EXTERNAL_DISALLOWED"}]
    with db.read_conn() as c:
        assert c.execute("SELECT data_classification,egress_allowed_mask FROM rag_chunks WHERE chunk_id='legacy'").fetchone()[:] == (3, 0)


def test_freeze_candidate_code_excluded_even_from_warnings(db):
    index(db, "candidate", source_ref="candidate:tree:pay.py", epistemic_status="CONFLICT")
    index(db, "baseline", source_ref="baseline:pay.py", corpus_kind="DOC_CONTRACT", authority_tier=2)
    pack = ContextPackAssembler().assemble(db, scope(), "VERIFIER_FREEZE", "payment", candidate_source_prefix="candidate:tree:")
    assert {r["chunk_id"] for r in pack.chunks} == {"baseline"}
    assert not pack.conflicts_and_warnings
    assert pack.excluded_chunks == [{"chunk_id": "candidate", "reason": "BLIND_ORACLE_FREEZE"}]


def exact_source(db, tmp_path):
    root = tmp_path / "p"
    root.mkdir()
    raw = b"def handle_payment_timeout():\n    return 'payment'\n"
    (root / "pay.py").write_bytes(raw)
    with db.immediate_tx() as c:
        c.execute("INSERT INTO snapshot_files(snapshot_file_id,snapshot_id,relative_path_nfc,content_hash,byte_size,language,parse_status) "
                  "VALUES ('file','s','pay.py',?,?,'python','SUPPORTED_PARSED')", (sha256_bytes(raw), len(raw)))
    index(db, "exact", raw.decode(), relative_path_nfc="pay.py")
    return root


def test_exact_missing_and_tombstoned_hold(db):
    service = RagService()
    assert service.search_hybrid(db, scope(), "payment", exact_paths=["missing.py"])["missing_exact"]
    index(db, "removed", relative_path_nfc="removed.py")
    with db.immediate_tx() as c:
        c.execute("UPDATE rag_chunks SET tombstone_at='2026-12-12' WHERE chunk_id='removed'")
    assert service.search_hybrid(db, scope(), "payment", exact_paths=["removed.py"])["status"] == "HOLD"
    pack = ContextPackAssembler().assemble(db, scope(), "CODER", "payment", exact_paths=["missing.py"])
    assert pack.status == "HOLD" and pack.reason_codes == ["MISSING_EXACT_SOURCE"]


def test_stale_exact_content_or_disk_causes_hold(db, tmp_path):
    root = exact_source(db, tmp_path)
    assembler = ContextPackAssembler()
    assert assembler.assemble(db, scope(), "CODER", "payment", exact_paths=["pay.py"]).status == "READY"
    (root / "pay.py").write_text("changed = True")
    pack = assembler.assemble(db, scope(), "CODER", "payment", exact_paths=["pay.py"])
    assert pack.status == "HOLD" and pack.reason_codes == ["STALE_EVIDENCE"]


def test_exact_hash_mismatch_with_snapshot_causes_hold(db, tmp_path):
    exact_source(db, tmp_path)
    with db.immediate_tx() as c:
        c.execute("UPDATE rag_chunks SET content_hash='stale' WHERE chunk_id='exact'")
    pack = ContextPackAssembler().assemble(db, scope(), "ANALYZER", "payment", exact_paths=["pay.py"])
    assert pack.status == "HOLD" and pack.reason_codes == ["STALE_EVIDENCE"]


def test_tombstone_requires_complete_inventory_and_outbox_replay(db):
    service = RagService()
    index(db, "kept"); index(db, "missing")
    assert service.tombstone_missing_for_snapshot(db, "p", "s", ["kept"], "PARTIAL") == 0
    assert service.tombstone_missing_for_snapshot(db, "p", "s", ["kept"], "FAILED") == 0
    assert ids(service.search_hybrid(db, scope(), "payment")) == {"kept", "missing"}
    assert service.tombstone_missing_for_snapshot(db, "p", "s", ["kept"], "LISTED") == 1
    service.enqueue_outbox(db, "p", "s", "kept")
    assert service.process_outbox_batch(db) == {"processed": 1, "done": 1, "failed": 0}
    assert service.process_outbox_batch(db)["processed"] == 0
    assert ids(service.search_hybrid(db, scope(), "payment")) == {"kept"}


def test_fts_upsert_removes_old_tokens(db):
    index(db, "mutable", "payment")
    assert ids(RagService().search_hybrid(db, scope(), "payment")) == {"mutable"}
    index(db, "mutable", "refund")
    assert not ids(RagService().search_hybrid(db, scope(), "payment"))
    assert ids(RagService().search_hybrid(db, scope(), "refund")) == {"mutable"}
