import csv, io, json, sqlite3, time
from contextlib import closing

from .migrations import migrate


class Store:
    def __init__(self, path):
        self.path = path
        with closing(self._db()) as db, db:
            migrate(db)

    def _db(self):
        return sqlite3.connect(self.path, timeout=10)

    def save(self, kind, label, data):
        with closing(self._db()) as db, db:
            ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            return db.execute(
                "INSERT INTO runs(ts,kind,label,data) VALUES(?,?,?,?)",
                (ts, kind, label, json.dumps(data))
            ).lastrowid

    def list(self):
        with closing(self._db()) as db:
            return [
                dict(zip(("id", "ts", "kind", "label"), row))
                for row in db.execute(
                    "SELECT id,ts,kind,label FROM runs "
                    "ORDER BY id DESC LIMIT 500"
                )
            ]

    def get(self, run_id):
        with closing(self._db()) as db:
            row = db.execute(
                "SELECT id,ts,kind,label,data FROM runs WHERE id=?",
                (run_id,)
            ).fetchone()

        return None if row is None else {
            "id": row[0],
            "ts": row[1],
            "kind": row[2],
            "label": row[3],
            "data": json.loads(row[4])
        }

    def known_devices(self):
        with closing(self._db()) as db:
            rows = db.execute(
                "SELECT data FROM runs WHERE kind='discovery'"
            ).fetchall()

        return {
            device["mac"] or device["ip"]
            for (data,) in rows
            for device in json.loads(data)["rows"]
        }

    def latest(self, kind):
        with closing(self._db()) as db:
            row = db.execute(
                "SELECT data FROM runs WHERE kind=? "
                "ORDER BY id DESC LIMIT 1",
                (kind,)
            ).fetchone()

        return json.loads(row[0]) if row else None

    def csv(self, kind):
        """All rows of every run of one kind, with run id, time and label."""
        with closing(self._db()) as db:
            runs = db.execute(
                "SELECT id,ts,label,data FROM runs "
                "WHERE kind=? ORDER BY id",
                (kind,)
            ).fetchall()

        context = (
            "host", "method", "subnet",
            "operator", "network_type", "interval_s"
        )
        rows = []

        for run_id, timestamp, label, raw_data in runs:
            data = json.loads(raw_data)
            extra = {key: data[key] for key in context if key in data}
            rows += [
                {
                    "run_id": run_id,
                    "run_time": timestamp,
                    "label": label,
                    **extra,
                    **row
                }
                for row in data.get("rows", [])
            ]

        fields = list(dict.fromkeys(
            key for row in rows for key in row
        ))
        output = io.StringIO()
        writer = csv.DictWriter(output, fields)
        writer.writeheader()

        for row in rows:
            # Stop spreadsheet formula injection from network-supplied text.
            writer.writerow({
                key: "'" + value
                if isinstance(value, str)
                and value[:1] in "=+-@\t\r"
                else value
                for key, value in row.items()
            })

        return output.getvalue()
