"""Local SQLite provider stub; no network, money, or production credentials."""
from __future__ import annotations
import hashlib
import json
import sqlite3
from pathlib import Path


class Conflict(Exception):
    status_code = 409


class Forbidden(Exception):
    status_code = 403


class WorkerCrash(Exception):
    pass


class PaymentEngine:
    stable_keys = True

    def __init__(self, db_path):
        self.db_path = Path(db_path)
        self.provider_path = self.db_path.with_suffix(".provider.sqlite")
        with self._db() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS requests (
              logical_key TEXT PRIMARY KEY, order_id TEXT, owner TEXT,
              payload_hash TEXT, amount INTEGER, status TEXT);
            CREATE TABLE IF NOT EXISTS inbox (event_id TEXT PRIMARY KEY);
            """)
        with self._provider() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS ledger (
              kind TEXT, provider_key TEXT, logical_key TEXT, amount INTEGER,
              payload_hash TEXT, PRIMARY KEY(kind,provider_key));
            CREATE TABLE IF NOT EXISTS effects (
              id INTEGER PRIMARY KEY, kind TEXT, logical_key TEXT,
              provider_key TEXT, payload_hash TEXT, status TEXT);
            """)

    def _db(self):
        c = sqlite3.connect(self.db_path, timeout=10)
        c.row_factory = sqlite3.Row
        return c

    def _provider(self):
        c = sqlite3.connect(self.provider_path, timeout=10)
        c.row_factory = sqlite3.Row
        return c

    @staticmethod
    def payload_hash(amount):
        return "sha256:" + hashlib.sha256(json.dumps({"amount": amount}, separators=(",", ":")).encode()).hexdigest()

    def submit(self, logical_key, amount, order_id="order-1", principal="alice", authorized=True,
               timeout=False, crash=False):
        if not authorized or principal != "alice":
            raise Forbidden("unauthorized")
        if type(amount) is not int or amount <= 0:
            raise Conflict("invalid_amount")
        payload_hash = self.payload_hash(amount)
        with self._db() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM requests WHERE logical_key=?", (logical_key,)).fetchone()
            if row and (row["owner"] != principal or row["order_id"] != order_id):
                raise Forbidden("key_owned_by_other_order")
            if row and row["payload_hash"] != payload_hash:
                raise Conflict("same_key_different_payload")
            if row and row["status"] in {"SUCCEEDED", "REFUNDED"}:
                return {"status": row["status"], "logical_key": logical_key}
            c.execute("INSERT OR IGNORE INTO requests VALUES (?,?,?,?,?,'PENDING')",
                      (logical_key, order_id, principal, payload_hash, amount))
        # Provider commit is separate from application commit. A crash can leave
        # a provider capture with an application record still PENDING/UNKNOWN.
        with self._provider() as provider:
            provider.execute("BEGIN IMMEDIATE")
            count = provider.execute("SELECT count(*) FROM ledger WHERE kind='capture' AND logical_key=?", (logical_key,)).fetchone()[0]
            provider_key = logical_key if self.stable_keys else logical_key + ":attempt:" + str(count)
            inserted = provider.execute("INSERT OR IGNORE INTO ledger VALUES ('capture',?,?,?,?)",
                                        (provider_key, logical_key, amount, payload_hash)).rowcount
            if inserted:
                provider.execute("INSERT INTO effects(kind,logical_key,provider_key,payload_hash,status) VALUES ('capture',?,?,?,'ACK')",
                                 (logical_key, provider_key, payload_hash))
        status = "UNKNOWN" if timeout or crash else "SUCCEEDED"
        with self._db() as c:
            # Late timeout must not regress a concurrently reconciled success.
            c.execute("UPDATE requests SET status=? WHERE logical_key=? AND status NOT IN ('SUCCEEDED','REFUNDED')", (status, logical_key))
        if crash:
            raise WorkerCrash("provider_committed_before_worker_exit")
        return {"status": status, "logical_key": logical_key, "provider_key": provider_key}

    def reconcile(self, logical_key):
        with self._provider() as provider:
            captured = provider.execute("SELECT 1 FROM ledger WHERE logical_key=? AND kind='capture'", (logical_key,)).fetchone()
        with self._db() as c:
            row = c.execute("SELECT status FROM requests WHERE logical_key=?", (logical_key,)).fetchone()
            if row is None:
                raise KeyError(logical_key)
            if captured and row[0] != "REFUNDED":
                c.execute("UPDATE requests SET status='SUCCEEDED' WHERE logical_key=?", (logical_key,))
            return c.execute("SELECT status FROM requests WHERE logical_key=?", (logical_key,)).fetchone()[0]

    def callback(self, event_id, logical_key, status="SUCCEEDED"):
        with self._db() as c:
            fresh = c.execute("INSERT OR IGNORE INTO inbox VALUES (?)", (event_id,)).rowcount
        # Callback claims are verified against provider state, not trusted as truth.
        return self.reconcile(logical_key) if fresh else self.status(logical_key)

    def status(self, logical_key):
        with self._db() as c:
            return c.execute("SELECT status FROM requests WHERE logical_key=?", (logical_key,)).fetchone()[0]

    def refund(self, logical_key, principal="alice", authorized=True, timeout=False):
        if not authorized or principal != "alice":
            raise Forbidden("unauthorized")
        with self._db() as c:
            row = c.execute("SELECT * FROM requests WHERE logical_key=?", (logical_key,)).fetchone()
        if row is None or row["status"] not in {"SUCCEEDED", "REFUND_UNKNOWN", "REFUNDED"}:
            raise Conflict("capture_not_confirmed")
        with self._provider() as provider:
            provider.execute("BEGIN IMMEDIATE")
            key = logical_key + ":full-refund"
            inserted = provider.execute("INSERT OR IGNORE INTO ledger VALUES ('refund',?,?,?,?)",
                                        (key, logical_key, row["amount"], row["payload_hash"])).rowcount
            if inserted:
                provider.execute("INSERT INTO effects(kind,logical_key,provider_key,payload_hash,status) VALUES ('refund',?,?,?,'ACK')",
                                 (logical_key, key, row["payload_hash"]))
        with self._db() as c:
            c.execute("UPDATE requests SET status=? WHERE logical_key=?", ("REFUND_UNKNOWN" if timeout else "REFUNDED", logical_key))
        return {"status": "REFUND_UNKNOWN" if timeout else "REFUNDED"}

    def ledger(self):
        with self._provider() as c:
            return [dict(row) for row in c.execute("SELECT * FROM ledger ORDER BY kind,provider_key")]

    def effects(self):
        with self._provider() as c:
            return [dict(row) for row in c.execute("SELECT * FROM effects ORDER BY id")]
