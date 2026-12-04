"""SQLite schema migrations for NetLab."""

LATEST_SCHEMA_VERSION = 1

_RUNS_SCHEMA = """
CREATE TABLE runs(
    id INTEGER PRIMARY KEY,
    ts TEXT,
    kind TEXT,
    label TEXT,
    data TEXT
)
"""

_EXPECTED_RUNS_COLUMNS = ["id", "ts", "kind", "label", "data"]


def migrate(db):
    """Apply pending migrations without losing existing history."""
    db.execute("BEGIN IMMEDIATE")

    version = db.execute("PRAGMA user_version").fetchone()[0]

    if version > LATEST_SCHEMA_VERSION:
        raise RuntimeError(
            f"Database schema version {version} is newer than "
            f"this NetLab version supports ({LATEST_SCHEMA_VERSION})."
        )

    if version == 0:
        table = db.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type='table' AND name='runs'"
        ).fetchone()

        if table is None:
            db.execute(_RUNS_SCHEMA)
        else:
            columns = [
                row[1] for row in db.execute("PRAGMA table_info(runs)")
            ]
            if columns != _EXPECTED_RUNS_COLUMNS:
                raise RuntimeError(
                    "Cannot migrate legacy database: unexpected "
                    f"runs table columns: {columns!r}"
                )

        db.execute("PRAGMA user_version = 1")
