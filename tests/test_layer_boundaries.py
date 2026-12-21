import ast
import sqlite3
from pathlib import Path

import pytest

from dev_verify_core.storage import CoreStorageError, SingleWriterDB, StorageIntegrityError


@pytest.mark.parametrize("module", ["api.py", "gate.py"])
def test_outer_layers_do_not_import_sqlite3(module):
    source = Path(__file__).resolve().parents[1] / "dev_verify_core" / module
    tree = ast.parse(source.read_text(encoding="utf-8"))
    imports = [node for node in ast.walk(tree)
               if (isinstance(node, ast.Import) and any(alias.name == "sqlite3" for alias in node.names))
               or (isinstance(node, ast.ImportFrom) and node.module == "sqlite3")]
    assert imports == []


def test_integrity_error_preserves_legacy_contract_and_message(tmp_path):
    assert issubclass(StorageIntegrityError, CoreStorageError)
    assert issubclass(StorageIntegrityError, sqlite3.IntegrityError)
    assert StorageIntegrityError.reason_code == "INTEGRITY_CONFLICT"
    assert StorageIntegrityError.status_code == 409

    db = SingleWriterDB(tmp_path / "core.db")
    with db.immediate_tx() as conn:
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TRIGGER append_only BEFORE DELETE ON items "
                     "BEGIN SELECT RAISE(ABORT, 'APPEND_ONLY'); END")
        conn.execute("INSERT INTO items VALUES (1)")

    with pytest.raises(StorageIntegrityError, match="UNIQUE constraint failed") as error:
        with db.immediate_tx() as conn:
            conn.execute("INSERT INTO items VALUES (1)")
    assert isinstance(error.value.__cause__, sqlite3.IntegrityError)

    with pytest.raises(StorageIntegrityError, match="APPEND_ONLY") as error:
        with db.immediate_tx() as conn:
            conn.execute("DELETE FROM items WHERE id=1")
    assert isinstance(error.value.__cause__, sqlite3.IntegrityError)


def test_nested_integrity_error_rolls_back_only_savepoint(tmp_path):
    db = SingleWriterDB(tmp_path / "core.db")
    with db.immediate_tx() as conn:
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO items VALUES (1)")
        with pytest.raises(StorageIntegrityError, match="UNIQUE constraint failed"):
            with db.immediate_tx() as nested:
                nested.execute("INSERT INTO items VALUES (2)")
                nested.execute("INSERT INTO items VALUES (1)")
        conn.execute("INSERT INTO items VALUES (3)")
    with db.read_conn() as conn:
        assert [row[0] for row in conn.execute("SELECT id FROM items ORDER BY id")] == [1, 3]


def test_checkpoint_truncate_closes_wal_files(tmp_path):
    db_path = tmp_path / "core.db"
    db = SingleWriterDB(db_path)
    db.checkpoint_truncate()  # Missing database must stay missing.
    assert not db_path.exists()
    with db.immediate_tx() as conn:
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")

    reader = sqlite3.connect(db_path)
    try:
        reader.execute("SELECT * FROM items").fetchall()
        with db.immediate_tx() as conn:
            conn.execute("INSERT INTO items VALUES (1)")
        assert Path(f"{db_path}-wal").exists()
    finally:
        reader.close()

    db.checkpoint_truncate()
    assert not Path(f"{db_path}-wal").exists()
    assert not Path(f"{db_path}-shm").exists()
    with db.read_conn() as conn:
        assert conn.execute("SELECT count(*) FROM items").fetchone()[0] == 1
