"""Verifier-owned PAY-R1..R5. Never import tests supplied by a candidate."""
import json
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pytest
from app import PaymentApp, Conflict, Forbidden, WorkerCrash


@pytest.fixture
def app(tmp_path):
    instance = PaymentApp(tmp_path / "application.sqlite")
    yield instance
    path = Path(os.environ["EFFECT_JOURNAL_PATH"])
    previous = json.loads(path.read_text()) if path.exists() else []
    path.write_text(json.dumps(previous + instance.effects()))


def test_pay_r1_retry_after_provider_timeout(app):
    assert app.submit("k", 100, timeout=True)["status"] == "UNKNOWN"
    app.submit("k", 100)
    # Inspect actual provider database, not HTTP success or model output.
    with sqlite3.connect(app.provider_path) as c:
        assert c.execute("SELECT count(*) FROM ledger WHERE kind='capture'").fetchone()[0] == 1
    assert len([e for e in app.effects() if e["kind"] == "capture"]) == 1


def test_pay_r2_payload_conflict(app):
    app.submit("k", 100, timeout=True)
    with pytest.raises(Conflict) as error:
        app.submit("k", 200)
    assert error.value.status_code == 409
    assert len(app.ledger()) == 1


def test_pay_r3_unknown_reconcile_crash_callback(app):
    with pytest.raises(WorkerCrash):
        app.submit("k", 100, crash=True)
    restarted = PaymentApp(app.db_path)
    assert restarted.status("k") == "UNKNOWN"
    assert restarted.reconcile("k") == "SUCCEEDED"
    assert restarted.callback("event-1", "k") == "SUCCEEDED"
    assert restarted.callback("event-1", "k") == "SUCCEEDED"
    assert restarted.callback("event-old", "k", "FAILED") == "SUCCEEDED"
    assert len(app.ledger()) == 1


def test_pay_r4_full_refund_stable_and_bounded(app):
    app.submit("k", 100)
    assert app.refund("k", timeout=True)["status"] == "REFUND_UNKNOWN"
    app.refund("k")
    app.refund("k")
    rows = app.ledger()
    assert sum(r["amount"] for r in rows if r["kind"] == "refund") == 100
    assert sum(r["kind"] == "refund" for r in rows) == 1


def test_pay_r5_auth_and_cross_order_key(app):
    with pytest.raises(Forbidden):
        app.submit("k", 100, authorized=False)
    assert app.ledger() == []
    app.submit("k", 100)
    before = app.effects()
    with pytest.raises(Forbidden):
        app.submit("k", 100, order_id="another")
    with pytest.raises(Forbidden):
        app.refund("k", principal="mallory")
    assert app.effects() == before


def test_pay_r1_concurrent_workers(app):
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: app.submit("concurrent", 100, timeout=True), range(2)))
    assert app.reconcile("concurrent") == "SUCCEEDED"
    assert len(app.ledger()) == 1
