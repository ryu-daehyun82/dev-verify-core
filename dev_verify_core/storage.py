from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from uuid import uuid4

from .canonical import canonical_json_bytes, normalize_rel_path, sha256_bytes, sha256_canonical


class CoreStorageError(Exception):
    reason_code = "STORAGE_ERROR"
    status_code = 409

    def __init__(self, message: str | None = None):
        super().__init__(message or self.reason_code)


class StorageIntegrityError(CoreStorageError, sqlite3.IntegrityError):
    reason_code = "INTEGRITY_CONFLICT"
    status_code = 409


StorageConnection = sqlite3.Connection
StorageRow = sqlite3.Row


class IdempotencyConflictError(CoreStorageError):
    reason_code = "IDEMPOTENCY_CONFLICT"


class IdempotencyExpiredError(CoreStorageError):
    reason_code = "IDEMPOTENCY_EXPIRED"
    status_code = 410


class BudgetExceededError(CoreStorageError):
    reason_code = "BUDGET_EXCEEDED"


class CasConflictError(CoreStorageError):
    reason_code = "CAS_CONFLICT"


class StaleLeaseEpochError(CoreStorageError):
    reason_code = "STALE_LEASE_EPOCH"


class SingleWriterDB:
    """Short-lived connections; reentrant transactions share the writer connection.

    Nested immediate_tx blocks use savepoints so state changes and outbox writes
    can be composed into a single atomic commit by the caller.
    """

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path).absolute()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._local = threading.local()

    def _connect(self, readonly: bool = False) -> sqlite3.Connection:
        if readonly:
            conn = sqlite3.connect(self.db_path.as_uri() + "?mode=ro", uri=True, isolation_level=None)
        else:
            conn = sqlite3.connect(self.db_path, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            if readonly:
                conn.execute("PRAGMA query_only = ON")
        except BaseException:
            conn.close()
            raise
        return conn

    @contextmanager
    def immediate_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            active = getattr(self._local, "conn", None)
            if active is not None:
                savepoint = "s" + uuid4().hex
                active.execute(f"SAVEPOINT {savepoint}")
                try:
                    yield active
                    active.execute(f"RELEASE SAVEPOINT {savepoint}")
                except sqlite3.IntegrityError as exc:
                    active.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                    active.execute(f"RELEASE SAVEPOINT {savepoint}")
                    if isinstance(exc, StorageIntegrityError):
                        raise
                    raise StorageIntegrityError(str(exc)) from exc
                except BaseException:
                    active.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                    active.execute(f"RELEASE SAVEPOINT {savepoint}")
                    raise
                return
            conn = self._connect()
            self._local.conn = conn
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.commit()
            except sqlite3.IntegrityError as exc:
                conn.rollback()
                if isinstance(exc, StorageIntegrityError):
                    raise
                raise StorageIntegrityError(str(exc)) from exc
            except BaseException:
                conn.rollback()
                raise
            finally:
                self._local.conn = None
                conn.close()

    @contextmanager
    def read_conn(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect(readonly=True)
        try:
            yield conn
        finally:
            conn.close()

    def checkpoint_truncate(self) -> None:
        with self._lock:
            if not self.db_path.exists():
                return
            conn = self._connect()
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                conn.close()

    def init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(Path(__file__).with_name("schema_sqlite.sql").read_text(encoding="utf-8"))
            finally:
                conn.close()


class EventLedger:
    def __init__(self, db: SingleWriterDB):
        self.db = db

    def append(self, project_id: str, job_id: str | None, entity_type: str,
               entity_id: str, event_type: str, actor_id: str, payload: dict) -> int:
        encoded = canonical_json_bytes(payload).decode("utf-8")
        with self.db.immediate_tx() as conn:
            cursor = conn.execute(
                "INSERT INTO event_ledger(project_id,job_id,entity_type,entity_id,event_type,actor_id,"
                "payload_json,payload_hash) VALUES (?,?,?,?,?,?,?,?)",
                (project_id, job_id, entity_type, entity_id, event_type, actor_id,
                 encoded, sha256_canonical(payload)))
            return int(cursor.lastrowid)


class IdempotencyStore:
    def __init__(self, db: SingleWriterDB):
        self.db = db

    def reserve_or_get(self, project_id: str, idempotency_key: str,
                       request_identity_hash: str, resolved_manifest_hash: str,
                       job_id: str, expires_at: str) -> tuple[bool, dict]:
        with self.db.immediate_tx() as conn:
            existing = conn.execute("SELECT * FROM idempotency_keys WHERE project_id=? AND idempotency_key=?",
                                    (project_id, idempotency_key)).fetchone()
            if existing:
                if existing["status"] == "TOMBSTONE_EXPIRED":
                    raise IdempotencyExpiredError()
                if existing["request_identity_hash"] != request_identity_hash:
                    raise IdempotencyConflictError()
                return False, dict(existing)
            conn.execute("INSERT INTO idempotency_keys(project_id,idempotency_key,request_identity_hash,"
                         "resolved_manifest_hash,job_id,expires_at) VALUES (?,?,?,?,?,?)",
                         (project_id, idempotency_key, request_identity_hash, resolved_manifest_hash, job_id, expires_at))
            return True, dict(conn.execute("SELECT * FROM idempotency_keys WHERE project_id=? AND idempotency_key=?",
                                           (project_id, idempotency_key)).fetchone())


def _micro_usd(value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("invalid_micro_usd")


def _required_row(conn: sqlite3.Connection, table: str, key: str, value: str) -> sqlite3.Row:
    # All callers supply internal, fixed table/column identifiers.
    row = conn.execute(f"SELECT * FROM {table} WHERE {key}=?", (value,)).fetchone()
    if row is None:
        raise KeyError(f"{table}:{value}")
    return row


class BudgetService:
    def __init__(self, db: SingleWriterDB):
        self.db = db

    def reserve_budget(self, job_id: str, attempt_id: str, estimated_micro_usd: int) -> str:
        _micro_usd(estimated_micro_usd)
        with self.db.immediate_tx() as conn:
            job = _required_row(conn, "jobs", "job_id", job_id)
            attempt = _required_row(conn, "attempts", "attempt_id", attempt_id)
            if attempt["job_id"] != job_id:
                raise ValueError("attempt_job_mismatch")
            previous = conn.execute("SELECT * FROM budget_reservations WHERE attempt_id=?", (attempt_id,)).fetchone()
            if previous:
                if previous["reserved_micro_usd"] != estimated_micro_usd:
                    raise IdempotencyConflictError()
                return previous["reservation_id"]
            remaining = job["budget_limit_micro_usd"] - job["spent_micro_usd"] - job["reserved_micro_usd"]
            if estimated_micro_usd > remaining:
                raise BudgetExceededError()
            reservation_id = str(uuid4())
            conn.execute("INSERT INTO budget_reservations(reservation_id,job_id,attempt_id,reserved_micro_usd,status) "
                         "VALUES (?,?,?,?,'RESERVED')", (reservation_id, job_id, attempt_id, estimated_micro_usd))
            if conn.execute("UPDATE jobs SET reserved_micro_usd=reserved_micro_usd+?,state_version=state_version+1 "
                            "WHERE job_id=? AND state_version=?", (estimated_micro_usd, job_id, job["state_version"])).rowcount != 1:
                raise CasConflictError()
            return reservation_id

    def settle_budget(self, reservation_id: str, actual_micro_usd: int) -> None:
        _micro_usd(actual_micro_usd)
        self._finish(reservation_id, actual_micro_usd)

    def release_budget(self, reservation_id: str) -> None:
        self._finish(reservation_id, None)

    def _finish(self, reservation_id: str, actual: int | None) -> None:
        with self.db.immediate_tx() as conn:
            res = _required_row(conn, "budget_reservations", "reservation_id", reservation_id)
            if res["status"] != "RESERVED":
                return
            job = _required_row(conn, "jobs", "job_id", res["job_id"])
            if conn.execute("UPDATE jobs SET reserved_micro_usd=reserved_micro_usd-?,spent_micro_usd=spent_micro_usd+?,"
                            "state_version=state_version+1 WHERE job_id=? AND state_version=?",
                            (res["reserved_micro_usd"], actual or 0, res["job_id"], job["state_version"])).rowcount != 1:
                raise CasConflictError()
            conn.execute("UPDATE budget_reservations SET actual_micro_usd=?,status=?,settled_at="
                         "strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE reservation_id=?",
                         (actual, "RELEASED" if actual is None else "SETTLED", reservation_id))


class CASArtifactStore:
    """CAS below the sidecar DB directory; metadata remains relocatable."""

    def __init__(self, db: SingleWriterDB, root: Path | None = None):
        self.db = db
        self.root = Path(root if root is not None else db.db_path.parent / "cas_store").resolve()
        if not self.root.is_relative_to(db.db_path.parent.resolve()):
            raise ValueError("cas_root_must_be_below_db_directory")
        self.root.mkdir(parents=True, exist_ok=True)
        self.cas_root = self.root / "cas"
        for relative in ("cas/tmp", "cas/sha256"):
            normalize_rel_path(relative, self.root)
            (self.root / relative).mkdir(parents=True, exist_ok=True)

    def _blob_path(self, blob_hash: str) -> Path:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", blob_hash):
            raise ValueError("invalid_blob_hash")
        digest = blob_hash[7:]
        relative = f"cas/sha256/{digest[:2]}/{digest[2:4]}/{digest}"
        normalize_rel_path(relative, self.root)
        return self.root / relative

    @staticmethod
    def _fsync_dir(path: Path) -> None:
        descriptor = os.open(path, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def put_artifact(self, project_id: str, job_id: str, attempt_id: str | None,
                     manifest_hash: str | None, artifact_kind: str, producer_id: str,
                     idempotency_key: str, data: bytes, data_classification: int = 0,
                     egress_allowed_mask: int = 0) -> dict:
        # Holding the writer transaction across rename and registration also fences
        # GC from deleting a just-renamed blob (including grace_seconds=0).
        with self.db.immediate_tx() as conn:
            key = (project_id, job_id, producer_id, idempotency_key)
            existing = conn.execute("SELECT * FROM artifact_occurrences WHERE project_id=? AND job_id=? "
                                    "AND producer_id=? AND idempotency_key=?", key).fetchone()
            if existing:
                return dict(existing)
            job = _required_row(conn, "jobs", "job_id", job_id)
            if job["project_id"] != project_id:
                raise PermissionError("ACCESS_DENIED_ARTIFACT")
            for table, column, identity in (("attempts", "attempt_id", attempt_id),
                                             ("run_manifests", "manifest_hash", manifest_hash)):
                if identity is not None and _required_row(conn, table, column, identity)["job_id"] != job_id:
                    raise PermissionError("ACCESS_DENIED_ARTIFACT")
            blob_hash = sha256_bytes(data)
            target = self._blob_path(blob_hash)
            target.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.cas_root / "tmp" / (uuid4().hex + ".part")
            normalize_rel_path(temporary.relative_to(self.root).as_posix(), self.root)
            try:
                with temporary.open("xb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                if sha256_bytes(temporary.read_bytes()) != blob_hash:
                    raise ValueError("artifact_hash_mismatch")
                os.replace(temporary, target)
                self._fsync_dir(target.parent)
                conn.execute("INSERT OR IGNORE INTO artifact_blobs(content_hash,storage_rel_path,byte_size) VALUES (?,?,?)",
                             (blob_hash, target.relative_to(self.db.db_path.parent).as_posix(), len(data)))
                occurrence_id = str(uuid4())
                conn.execute("INSERT INTO artifact_occurrences(occurrence_id,blob_hash,project_id,job_id,attempt_id,"
                             "manifest_hash,artifact_kind,producer_id,idempotency_key,data_classification,egress_allowed_mask) "
                             "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                             (occurrence_id, blob_hash, project_id, job_id, attempt_id, manifest_hash,
                              artifact_kind, producer_id, idempotency_key, data_classification, egress_allowed_mask))
                return dict(_required_row(conn, "artifact_occurrences", "occurrence_id", occurrence_id))
            finally:
                temporary.unlink(missing_ok=True)

    def get_artifact_bytes(self, blob_hash: str, allowed_project_ids: list[str]) -> bytes:
        if not allowed_project_ids:
            raise PermissionError("ACCESS_DENIED_ARTIFACT")
        placeholders = ",".join("?" for _ in allowed_project_ids)
        with self.db.read_conn() as conn:
            allowed = conn.execute(f"SELECT 1 FROM artifact_occurrences WHERE blob_hash=? AND project_id IN "
                                   f"({placeholders}) AND status='ACTIVE' LIMIT 1",
                                   (blob_hash, *allowed_project_ids)).fetchone()
            if not allowed:
                raise PermissionError("ACCESS_DENIED_ARTIFACT")
            data = self._blob_path(blob_hash).read_bytes()
            if sha256_bytes(data) != blob_hash:
                raise ValueError("artifact_hash_mismatch")
            return data

    def gc_orphan_blobs(self, grace_seconds: int = 86400, now_ts: float | None = None) -> list[str]:
        if grace_seconds < 0:
            raise ValueError("negative_gc_grace")
        cutoff = (time.time() if now_ts is None else now_ts) - grace_seconds
        removed: list[str] = []
        with self.db.immediate_tx() as conn:
            for path in sorted((self.cas_root / "sha256").glob("*/*/*")):
                if path.is_symlink() or not path.is_file() or not re.fullmatch(r"[0-9a-f]{64}", path.name):
                    continue
                blob_hash = "sha256:" + path.name
                if path != self._blob_path(blob_hash) or path.stat().st_mtime >= cutoff:
                    continue
                if conn.execute("SELECT 1 FROM artifact_blobs WHERE content_hash=?", (blob_hash,)).fetchone():
                    continue
                path.unlink()
                removed.append(blob_hash)
        return removed
