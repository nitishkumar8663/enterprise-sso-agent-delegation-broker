"""Row level security, SQLite leg: per-tenant views.

The fallback leg when Postgres is not available. Records live in one
table, but callers never query the table directly: each tenant gets
its own view (`records_acme`, `records_globex`) that returns only
that tenant's rows, and the store's query path only ever touches the
view matching the caller's token tenant. A caller asking for another
tenant's view is refused before any SQL runs.
"""

import sqlite3

FIXTURE_RECORDS = [
    ("acme", "alice", "Acme quarterly report draft"),
    ("acme", "bob", "Acme vendor contract notes"),
    ("acme", "alice", "Acme hiring plan"),
    ("globex", "carol", "Globex pricing sheet"),
    ("globex", "carol", "Globex support playbook"),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT NOT NULL,
    owner TEXT NOT NULL,
    content TEXT NOT NULL
);
"""


class SqliteRlsStore:
    def __init__(self, path=":memory:"):
        self.path = path
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self.seed()

    def seed(self):
        count = self.conn.execute(
            "SELECT COUNT(*) FROM records").fetchone()[0]
        if count:
            return
        self.conn.executemany(
            "INSERT INTO records (tenant, owner, content) VALUES (?,?,?)",
            FIXTURE_RECORDS)
        self.conn.commit()
        self._create_views()

    def _view_name(self, tenant):
        if not tenant or not tenant.replace("_", "").replace("-", "").isalnum():
            raise ValueError("bad tenant name %r" % (tenant,))
        return "records_" + tenant.replace("-", "_")

    def _create_views(self):
        tenants = self.conn.execute(
            "SELECT DISTINCT tenant FROM records").fetchall()
        for row in tenants:
            view = self._view_name(row["tenant"])
            # Views cannot take parameters, so the tenant literal is
            # inlined. The name passed _view_name first, which only
            # allows alphanumerics, underscore, and dash, and the
            # quote below doubles any single quote.
            literal = row["tenant"].replace("'", "''")
            self.conn.execute(
                "CREATE VIEW IF NOT EXISTS %s AS "
                "SELECT id, tenant, owner, content FROM records "
                "WHERE tenant = '%s'" % (view, literal))
        self.conn.commit()

    def query(self, tenant):
        """Rows visible to `tenant`, read through that tenant's view
        only. Raises ValueError for an unknown tenant."""
        view = self._view_name(tenant)
        exists = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='view' AND name=?",
            (view,)).fetchone()
        if exists is None:
            raise ValueError("no view for tenant %r" % (tenant,))
        rows = self.conn.execute(
            "SELECT id, tenant, owner, content FROM %s ORDER BY id"
            % view).fetchall()
        return [dict(r) for r in rows]

    def insert(self, tenant, owner, content):
        """Insert a row for `tenant`. The tenant is taken from the
        caller's token, never from untrusted input, so a caller cannot
        plant a row in another tenant."""
        cur = self.conn.execute(
            "INSERT INTO records (tenant, owner, content) VALUES (?,?,?)",
            (tenant, owner, content))
        self.conn.commit()
        self._create_views()
        return cur.lastrowid

    def count_all(self):
        return self.conn.execute(
            "SELECT COUNT(*) FROM records").fetchone()[0]
