import csv, io, json, sqlite3, time
from contextlib import closing

class Store:
    def __init__(self, path):
        self.path = path
        with closing(self._db()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, label TEXT, data TEXT)")

    def _db(self):
        return sqlite3.connect(self.path, timeout=10)

    def save(self, kind, label, data):
        with closing(self._db()) as db, db:
            ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            return db.execute("INSERT INTO runs(ts,kind,label,data) VALUES(?,?,?,?)",
                              (ts, kind, label, json.dumps(data))).lastrowid

    def list(self):
        with closing(self._db()) as db:
            return [dict(zip(("id", "ts", "kind", "label"), r)) for r in
                    db.execute("SELECT id,ts,kind,label FROM runs ORDER BY id DESC LIMIT 500")]

    def get(self, run_id):
        with closing(self._db()) as db:
            r = db.execute("SELECT id,ts,kind,label,data FROM runs WHERE id=?", (run_id,)).fetchone()
        return None if r is None else {"id": r[0], "ts": r[1], "kind": r[2], "label": r[3], "data": json.loads(r[4])}

    def known_devices(self):
        with closing(self._db()) as db:
            rows = db.execute("SELECT data FROM runs WHERE kind='discovery'").fetchall()
        return {d["mac"] or d["ip"] for (x,) in rows for d in json.loads(x)["rows"]}

    def csv(self, kind):
        """All rows of every run of one kind, with run id, time and label."""
        with closing(self._db()) as db:
            runs = db.execute("SELECT id,ts,label,data FROM runs WHERE kind=? ORDER BY id", (kind,)).fetchall()
        rows = [{"run_id": i, "time": t, "label": l, **r} for i, t, l, d in runs for r in json.loads(d).get("rows", [])]
        fields = list(dict.fromkeys(k for r in rows for k in r))
        out = io.StringIO()
        w = csv.DictWriter(out, fields)
        w.writeheader()
        for r in rows:
            # Stop spreadsheet formula injection from network-supplied text such as SSIDs.
            w.writerow({k: "'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" else v for k, v in r.items()})
        return out.getvalue()
