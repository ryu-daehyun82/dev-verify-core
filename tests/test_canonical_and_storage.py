from __future__ import annotations

import os
import sqlite3
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor

import pytest

from dev_verify_core.canonical import (PolicyViolation, canonical_json_bytes, compute_tree_hash,
                                       normalize_rel_path, parse_strict_json, sha256_bytes, sha256_canonical)
from dev_verify_core.storage import (BudgetExceededError, BudgetService, CASArtifactStore, EventLedger,
                                     IdempotencyConflictError, IdempotencyExpiredError, IdempotencyStore, SingleWriterDB)


def test_canonical_order_types_and_unicode():
    assert canonical_json_bytes({"z": True, "a": [None, 3, "한글", (False,)]}) == canonical_json_bytes(
        {"a": [None, 3, "한글", [False]], "z": True})
    assert canonical_json_bytes({"한": "글"}) == '{"한":"글"}'.encode()
    assert sha256_canonical({"a": 1}) == sha256_bytes(b'{"a":1}')


@pytest.mark.parametrize("value", [0.1, float("nan"), float("inf"), {"nested": [1.0]}])
def test_canonical_rejects_float(value):
    with pytest.raises(ValueError, match="float_forbidden_in_canonical_json"):
        canonical_json_bytes(value)


@pytest.mark.parametrize("value", [{1: "key"}, {"nested": {False: 1}}, {1, 2}, b"bytes", object()])
def test_canonical_rejects_unsupported(value):
    with pytest.raises(ValueError):
        canonical_json_bytes(value)


@pytest.mark.parametrize("raw", ['{"a":1,"a":2}', '{"nested":{"a":1,"a":2}}', '{"a":1,"\\u0061":2}'])
def test_strict_duplicate_keys(raw):
    with pytest.raises(ValueError, match="duplicate_json_key"):
        parse_strict_json(raw)


@pytest.mark.parametrize("raw", ["NaN", "Infinity", "-Infinity", '{"nested":[NaN]}'])
def test_strict_constants(raw):
    with pytest.raises(ValueError, match="non_finite_json_constant"):
        parse_strict_json(raw)


def test_strict_utf8():
    assert parse_strict_json('{"한":true}'.encode()) == {"한": True}
    with pytest.raises(UnicodeDecodeError):
        parse_strict_json(b'"\xff"')


def test_tree_hash_unicode_modes_order_and_raw_bytes(tmp_path):
    nfc = "한글.py"
    nfd = unicodedata.normalize("NFD", nfc)
    roots = [tmp_path / "mac", tmp_path / "linux"]
    for root, name in zip(roots, [nfd, nfc]):
        root.mkdir()
        (root / name).write_bytes(b"print('ok')\n")
        (root / "b").write_bytes(b"b")
        (root / name).chmod(0o644)
        (root / "b").chmod(0o644)
    original = compute_tree_hash(roots[0], [nfd, "b"], "exclude")
    assert original == compute_tree_hash(roots[1], ["b", nfc], "exclude")
    assert normalize_rel_path(nfd, roots[0]) == nfc
    (roots[1] / "b").chmod(0o755)
    assert original != compute_tree_hash(roots[1], ["b", nfc], "exclude")
    (roots[1] / "b").chmod(0o644)
    (roots[1] / nfc).write_bytes(b"print('ok')\r\n")
    assert original != compute_tree_hash(roots[1], ["b", nfc], "exclude")
    assert original != compute_tree_hash(roots[0], [nfd, "b"], "other-exclude")


@pytest.mark.parametrize("path", ["../escape", "a/../../escape", "/etc/passwd", "C:\\escape"])
def test_path_escape(tmp_path, path):
    with pytest.raises(PolicyViolation, match="PATH_ESCAPE_SYMLINK"):
        normalize_rel_path(path, tmp_path)


def test_symlink_existing_new_and_dangling_escape(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "outside").write_bytes(b"secret")
    (root / "file").symlink_to(tmp_path / "outside")
    (root / "parent").symlink_to(tmp_path, target_is_directory=True)
    (root / "dangling").symlink_to(tmp_path / "missing")
    for path in ["file", "parent/new/deep", "dangling/new"]:
        with pytest.raises(PolicyViolation) as error:
            normalize_rel_path(path, root)
        assert error.value.reason_code == "PATH_ESCAPE_SYMLINK"
    assert normalize_rel_path("safe/new/file", root) == "safe/new/file"
    (root / "real").mkdir()
    (root / "inside").symlink_to(root / "real", target_is_directory=True)
    assert normalize_rel_path("inside/new", root) == "inside/new"


def test_schema_pragmas_readonly_rollback_and_append_only(db):
    db.init_schema()
    with db.read_conn() as conn:
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA synchronous").fetchone()[0] == 1
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM projects")
    with pytest.raises(RuntimeError):
        with db.immediate_tx():
            EventLedger(db).append("p", "j", "job", "j", "TEST", "test", {"a": 1})
            raise RuntimeError("rollback")
    with db.read_conn() as conn:
        assert conn.execute("SELECT count(*) FROM event_ledger").fetchone()[0] == 0
    EventLedger(db).append("p", "j", "job", "j", "TEST", "test", {"a": 1})
    with pytest.raises(sqlite3.IntegrityError, match="APPEND_ONLY"):
        with db.immediate_tx() as conn:
            conn.execute("UPDATE event_ledger SET actor_id='other'")


def test_20_concurrent_ledger_writers(db):
    barrier = threading.Barrier(20)
    def append(index):
        # Separate wrappers also exercise SQLite's cross-connection serialization.
        barrier.wait(timeout=10)
        return EventLedger(SingleWriterDB(db.db_path)).append("p", "j", "job", "j", "TEST", "test", {"i": index})
    with ThreadPoolExecutor(max_workers=20) as pool:
        sequences = list(pool.map(append, range(20)))
    assert len(set(sequences)) == 20
    with db.read_conn() as conn:
        rows = conn.execute("SELECT * FROM event_ledger").fetchall()
    assert len(rows) == 20
    for row in rows:
        assert row["payload_hash"] == sha256_bytes(row["payload_json"].encode())


def test_ac10_idempotency_and_tombstone(db):
    store = IdempotencyStore(db)
    created, first = store.reserve_or_get("p", "key", "request", "manifest", "j", "2099-01-01")
    assert created
    created, second = store.reserve_or_get("p", "key", "request", "new-manifest", "j", "2099-02-01")
    assert not created and second == first
    with pytest.raises(IdempotencyConflictError) as error:
        store.reserve_or_get("p", "key", "different", "manifest", "j", "2099-01-01")
    assert error.value.status_code == 409
    with db.immediate_tx() as conn:
        conn.execute("UPDATE idempotency_keys SET status='TOMBSTONE_EXPIRED'")
    with pytest.raises(IdempotencyExpiredError):
        store.reserve_or_get("p", "key", "request", "manifest", "j", "2099-01-01")


def test_two_phase_budget_concurrent_limit_and_idempotent_finish(db):
    with db.immediate_tx() as conn:
        for index in range(1, 20):
            conn.execute("INSERT INTO attempts(attempt_id,job_id,step_id,attempt_no,lease_epoch,execution_status,dispatch_key,adapter_id) "
                         "VALUES (?,'j','step',?,1,'PLANNED',?,'local')", (f"b{index}", index + 1, f"budget{index}"))
    barrier = threading.Barrier(20)
    def reserve(attempt):
        barrier.wait(timeout=10)
        try:
            return BudgetService(SingleWriterDB(db.db_path)).reserve_budget("j", attempt, 30)
        except BudgetExceededError:
            return None
    with ThreadPoolExecutor(max_workers=20) as pool:
        reservations = [r for r in pool.map(reserve, ["a"] + [f"b{i}" for i in range(1, 20)]) if r]
    assert len(reservations) == 3
    service = BudgetService(db)
    service.settle_budget(reservations[0], 25)
    service.settle_budget(reservations[0], 1000)
    service.release_budget(reservations[0])
    service.release_budget(reservations[1])
    service.release_budget(reservations[1])
    service.settle_budget(reservations[1], 1000)
    with db.read_conn() as conn:
        row = conn.execute("SELECT * FROM jobs WHERE job_id='j'").fetchone()
        assert (row["reserved_micro_usd"], row["spent_micro_usd"]) == (30, 25)
        assert row["state_version"] == 6


@pytest.mark.parametrize("amount", [-1, 1.2, True])
def test_budget_rejects_invalid_amounts(db, amount):
    with pytest.raises(ValueError):
        BudgetService(db).reserve_budget("j", "a", amount)


def test_ac15_atomic_artifact_ac17_acl_and_gc(db, tmp_path, monkeypatch):
    store = CASArtifactStore(db, tmp_path / "cas_store")
    data = b"same content"
    real_replace = os.replace
    calls = []
    def checked_replace(source, destination):
        assert source.read_bytes() == data
        calls.append(destination)
        return real_replace(source, destination)
    monkeypatch.setattr(os, "replace", checked_replace)
    record = store.put_artifact("p", "j", "a", "manifest", "report", "verifier", "key", data)
    again = store.put_artifact("p", "j", "a", "manifest", "report", "verifier", "key", b"ignored retry")
    assert record == again and len(calls) == 1
    assert store.get_artifact_bytes(record["blob_hash"], ["p"]) == data
    for projects in [[], ["p2"], ["unknown"]]:
        with pytest.raises(PermissionError, match="ACCESS_DENIED_ARTIFACT"):
            store.get_artifact_bytes(record["blob_hash"], projects)
    other = store.put_artifact("p2", "j2", "a2", "manifest2", "report", "verifier", "key", data)
    assert other["occurrence_id"] != record["occurrence_id"] and other["blob_hash"] == record["blob_hash"]
    with db.immediate_tx() as conn:
        conn.execute("UPDATE artifact_occurrences SET status='DELETED_REDACT' WHERE project_id='p2'")
    with pytest.raises(PermissionError):
        store.get_artifact_bytes(record["blob_hash"], ["p2"])
    now = time.time()
    orphan = store._blob_path(sha256_bytes(b"orphan"))
    orphan.parent.mkdir(parents=True, exist_ok=True)
    orphan.write_bytes(b"orphan")
    os.utime(orphan, (now - 90000, now - 90000))
    young = store._blob_path(sha256_bytes(b"young"))
    young.parent.mkdir(parents=True, exist_ok=True)
    young.write_bytes(b"young")
    assert store.gc_orphan_blobs(now_ts=now) == [sha256_bytes(b"orphan")]
    assert young.exists() and calls[0].exists()
    assert not list((store.cas_root / "tmp").iterdir())


def test_atomic_artifact_db_failure_leaves_only_gc_eligible_orphan(db, tmp_path):
    store = CASArtifactStore(db, tmp_path)
    with pytest.raises(sqlite3.IntegrityError):
        store.put_artifact("p", "j", "a", "manifest", "report", "v", "bad", b"orphan", data_classification=9)
    with db.read_conn() as conn:
        assert conn.execute("SELECT count(*) FROM artifact_blobs").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM artifact_occurrences").fetchone()[0] == 0
    assert store.gc_orphan_blobs(grace_seconds=0, now_ts=time.time() + 1) == [sha256_bytes(b"orphan")]


def test_failed_rename_has_no_database_occurrence(db, tmp_path, monkeypatch):
    store = CASArtifactStore(db, tmp_path)
    def fail(*args):
        raise OSError("crash before rename")
    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        store.put_artifact("p", "j", "a", "manifest", "report", "v", "bad", b"content")
    with db.read_conn() as conn:
        assert conn.execute("SELECT count(*) FROM artifact_occurrences").fetchone()[0] == 0
    assert not list((store.cas_root / "tmp").iterdir())


def test_artifact_cannot_claim_another_project_job(db, tmp_path):
    store = CASArtifactStore(db, tmp_path)
    with pytest.raises(PermissionError):
        store.put_artifact("p2", "j", "a", "manifest", "report", "v", "bad", b"secret")
