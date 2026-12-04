import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from netlab.store import Store
from netlab import migrations
from unittest import mock


class StoreMigrationTests(unittest.TestCase):
    def test_fresh_database_gets_initial_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fresh.db"

            Store(str(path))

            with closing(sqlite3.connect(path)) as db, db:
                self.assertEqual(
                    db.execute("PRAGMA user_version").fetchone()[0], 1
                )
                columns = [
                    row[1]
                    for row in db.execute("PRAGMA table_info(runs)")
                ]

            self.assertEqual(
                columns, ["id", "ts", "kind", "label", "data"]
            )

    def test_legacy_database_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.db"

            with closing(sqlite3.connect(path)) as db, db:
                db.execute(
                    "CREATE TABLE runs("
                    "id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, "
                    "label TEXT, data TEXT)"
                )
                db.execute(
                    "INSERT INTO runs(ts, kind, label, data) "
                    "VALUES(?, ?, ?, ?)",
                    (
                        "2026-12-04T21:09:06+0600",
                        "discovery",
                        "legacy record",
                        '{"rows":[{"ip":"192.0.2.1","mac":"aa:bb"}]}',
                    ),
                )

            Store(str(path))

            with closing(sqlite3.connect(path)) as db, db:
                self.assertEqual(
                    db.execute("PRAGMA user_version").fetchone()[0], 1
                )
                self.assertEqual(
                    db.execute("SELECT COUNT(*) FROM runs").fetchone()[0],
                    1,
                )
                row = db.execute(
                    "SELECT id, ts, kind, label, data FROM runs"
                ).fetchone()

            self.assertEqual(row[0], 1)
            self.assertEqual(row[1], "2026-12-04T21:09:06+0600")
            self.assertEqual(row[2], "discovery")
            self.assertEqual(row[3], "legacy record")
            self.assertEqual(
                row[4],
                '{"rows":[{"ip":"192.0.2.1","mac":"aa:bb"}]}',
            )

    def test_initialization_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "repeat.db"

            first = Store(str(path))
            first.save("dns", "test", {"rows": []})

            Store(str(path))

            with closing(sqlite3.connect(path)) as db, db:
                self.assertEqual(
                    db.execute("PRAGMA user_version").fetchone()[0], 1
                )
                self.assertEqual(
                    db.execute("SELECT COUNT(*) FROM runs").fetchone()[0],
                    1,
                )

    def test_newer_schema_version_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "future.db"

            with closing(sqlite3.connect(path)) as db, db:
                db.execute("PRAGMA user_version = 999")

            with self.assertRaises(RuntimeError):
                Store(str(path))

            with closing(sqlite3.connect(path)) as db, db:
                self.assertEqual(
                    db.execute("PRAGMA user_version").fetchone()[0], 999
                )



    def test_failed_migration_rolls_back(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rollback.db"

            with mock.patch.object(
                migrations, "_RUNS_SCHEMA", "INVALID SQL"
            ):
                with self.assertRaises(sqlite3.OperationalError):
                    Store(str(path))

            with closing(sqlite3.connect(path)) as db:
                version = db.execute(
                    "PRAGMA user_version"
                ).fetchone()[0]
                tables = db.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='table' AND name='runs'"
                ).fetchall()

            self.assertEqual(version, 0)
            self.assertEqual(tables, [])

if __name__ == "__main__":
    unittest.main()
