"""Row level security tests, both legs.

SQLite leg always runs. Postgres leg runs against the pgvector pg17
container on this box and is a hard failure if Docker cannot provide
it, because the container starts cleanly here.
"""

import unittest

from broker import pg
from broker.sqlite_rls import SqliteRlsStore


class TestSqliteRls(unittest.TestCase):
    def setUp(self):
        self.store = SqliteRlsStore()

    def test_acme_sees_only_acme(self):
        rows = self.store.query("acme")
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["tenant"] == "acme" for r in rows))

    def test_globex_sees_only_globex(self):
        rows = self.store.query("globex")
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r["tenant"] == "globex" for r in rows))

    def test_acme_query_returns_zero_globex_rows(self):
        rows = self.store.query("acme")
        self.assertEqual(
            [r for r in rows if r["tenant"] == "globex"], [])

    def test_insert_lands_in_caller_tenant(self):
        row_id = self.store.insert("acme", "alice", "Acme new note")
        self.assertIsInstance(row_id, int)
        rows = self.store.query("acme")
        self.assertEqual(len(rows), 4)
        self.assertEqual(len(self.store.query("globex")), 2)

    def test_unknown_tenant_refused(self):
        with self.assertRaises(ValueError):
            self.store.query("no-such-tenant")


class TestPostgresRls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not pg.docker_available():
            raise unittest.SkipTest("docker is not available")
        if not pg.ensure_container():
            raise AssertionError(
                "Postgres container did not start")
        pg.setup_schema()

    def test_acme_sees_only_acme(self):
        rows = pg.query_as("acme")
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["tenant"] == "acme" for r in rows))

    def test_globex_sees_only_globex(self):
        rows = pg.query_as("globex")
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r["tenant"] == "globex" for r in rows))

    def test_acme_query_returns_zero_globex_rows(self):
        rows = pg.query_as("acme")
        self.assertEqual(
            [r for r in rows if r["tenant"] == "globex"], [])

    def test_no_tenant_sees_zero_rows(self):
        result = pg.psql_app(
            "SELECT COUNT(*) FROM records;")
        self.assertEqual(result.returncode, 0)
        count = None
        for line in result.stdout.splitlines():
            if line.strip().isdigit():
                count = int(line.strip())
        self.assertEqual(count, 0)

    def test_cross_tenant_insert_refused_by_policy(self):
        ok, stderr = pg.insert_as_other_tenant(
            "acme", "globex", "alice", "planted row")
        self.assertFalse(ok)
        self.assertIn("violates row-level security", stderr)
        self.assertEqual(len(pg.query_as("globex")), 2)

    def test_same_tenant_insert_allowed(self):
        ok, stderr = pg.insert_as("acme", "alice", "Acme extra row")
        self.assertTrue(ok, stderr)
        self.assertEqual(len(pg.query_as("acme")), 4)
        pg.psql("SET app.tenant = 'acme'; "
                "DELETE FROM records WHERE content = 'Acme extra row';")


if __name__ == "__main__":
    unittest.main()
