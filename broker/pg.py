"""Row level security, Postgres leg: real RLS policies.

Runs against the pgvector pg17 image in a container started on
loopback port 55433. All SQL goes through the container's psql over
`docker exec`, so host Python needs no Postgres driver. The policies
are real database policies, not application filters:

  ALTER TABLE records ENABLE ROW LEVEL SECURITY;
  CREATE POLICY tenant_isolation ON records
    USING (tenant = current_setting('app.tenant', true))
    WITH CHECK (tenant = current_setting('app.tenant', true));

Every query sets app.tenant first. A session that never sets it
sees zero rows. A cross-tenant insert fails inside the database.
"""

import os
import subprocess

CONTAINER = os.environ.get("BROKER_PG_CONTAINER", "broker-pg")
IMAGE = "pgvector/pgvector:pg17"
PORT = 55433
DB_USER = "broker"
DB_NAME = "broker"
# The user the Docker image creates is a superuser, and superusers
# bypass row level security. All data access therefore runs as this
# ordinary role, which has no bypass privilege. The role has no
# password: local socket connections inside the container use trust
# auth, so no credential is stored here.
APP_USER = "broker_app"

FIXTURE_RECORDS = [
    ("acme", "alice", "Acme quarterly report draft"),
    ("acme", "bob", "Acme vendor contract notes"),
    ("acme", "alice", "Acme hiring plan"),
    ("globex", "carol", "Globex pricing sheet"),
    ("globex", "carol", "Globex support playbook"),
]

SETUP_SQL = """
DROP TABLE IF EXISTS records;
CREATE TABLE records (
    id SERIAL PRIMARY KEY,
    tenant TEXT NOT NULL,
    owner TEXT NOT NULL,
    content TEXT NOT NULL
);
ALTER TABLE records ENABLE ROW LEVEL SECURITY;
ALTER TABLE records FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON records
    USING (tenant = current_setting('app.tenant', true))
    WITH CHECK (tenant = current_setting('app.tenant', true));
"""


def _docker(*args, timeout=60):
    result = subprocess.run(
        ["docker"] + list(args), capture_output=True, text=True,
        timeout=timeout)
    return result


def docker_available():
    result = _docker("info", timeout=15)
    return result.returncode == 0


def container_running():
    result = _docker("ps", "--filter", "name=^%s$" % CONTAINER,
                     "--format", "{{.Names}}")
    return CONTAINER in result.stdout.split()


def ensure_container():
    """Start the Postgres container if it is not running, and wait
    until it answers. Returns True when ready, False otherwise."""
    if container_running():
        return wait_ready()
    _docker("rm", "-f", CONTAINER)
    import secrets
    result = _docker(
        "run", "-d", "--name", CONTAINER,
        "-e", "POSTGRES_USER=" + DB_USER,
        "-e", "POSTGRES_PASSWORD=" + secrets.token_hex(16),
        "-e", "POSTGRES_DB=" + DB_NAME,
        "-p", "127.0.0.1:%d:5432" % PORT, IMAGE)
    if result.returncode != 0:
        return False
    return wait_ready()


def wait_ready(tries=30):
    import time
    for _ in range(tries):
        result = psql("SELECT 1;")
        if result.returncode == 0:
            return True
        time.sleep(1)
    return False


def psql(sql, user=DB_USER, timeout=30):
    """Run SQL through the container's psql as `user`. Returns the
    CompletedProcess. DDL runs as the superuser; data access runs as
    the app role (see psql_app)."""
    return _docker("exec", CONTAINER, "psql", "-U", user, "-d",
                   DB_NAME, "-v", "ON_ERROR_STOP=1", "-c", sql,
                   timeout=timeout)


def psql_app(sql, timeout=30):
    """Run SQL as the ordinary app role, the role row security
    actually constrains."""
    return psql(sql, user=APP_USER, timeout=timeout)


def setup_schema():
    result = psql(
        "DO $$ BEGIN "
        "IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '%s') "
        "THEN CREATE ROLE %s LOGIN; "
        "END IF; END $$;" % (APP_USER, APP_USER))
    if result.returncode != 0:
        raise RuntimeError("Postgres role setup failed: %s"
                           % result.stderr)
    result = psql(SETUP_SQL)
    if result.returncode != 0:
        raise RuntimeError("Postgres setup failed: %s" % result.stderr)
    result = psql(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON records TO %s; "
        "GRANT USAGE, SELECT ON SEQUENCE records_id_seq TO %s;"
        % (APP_USER, APP_USER))
    if result.returncode != 0:
        raise RuntimeError("Postgres grant failed: %s" % result.stderr)
    for tenant, owner, content in FIXTURE_RECORDS:
        safe = content.replace("'", "''")
        safe_tenant = tenant.replace("'", "''")
        safe_owner = owner.replace("'", "''")
        result = psql_app(
            "SET app.tenant = '%s'; "
            "INSERT INTO records (tenant, owner, content) "
            "VALUES ('%s', '%s', '%s');"
            % (safe_tenant, safe_tenant, safe_owner, safe))
        if result.returncode != 0:
            raise RuntimeError("Postgres seed failed: %s" % result.stderr)


def query_as(tenant):
    """Rows visible to `tenant` under the RLS policy. Returns a list
    of dicts."""
    result = psql_app(
        "SET app.tenant = '%s'; "
        "SELECT id, tenant, owner, content FROM records ORDER BY id;"
        % tenant.replace("'", "''"))
    if result.returncode != 0:
        raise RuntimeError("Postgres query failed: %s" % result.stderr)
    rows = []
    for line in result.stdout.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) == 4 and parts[0].isdigit():
            rows.append({"id": int(parts[0]), "tenant": parts[1],
                         "owner": parts[2], "content": parts[3]})
    return rows


def insert_as(tenant, owner, content):
    """Insert as `tenant`. Returns (ok, stderr). A cross-tenant
    insert fails here inside the database policy."""
    safe = content.replace("'", "''")
    safe_tenant = tenant.replace("'", "''")
    safe_owner = owner.replace("'", "''")
    result = psql_app(
        "SET app.tenant = '%s'; "
        "INSERT INTO records (tenant, owner, content) "
        "VALUES ('%s', '%s', '%s');"
        % (safe_tenant, safe_tenant, safe_owner, safe))
    return result.returncode == 0, result.stderr


def insert_as_other_tenant(session_tenant, row_tenant, owner, content):
    """Attempt to insert a row owned by `row_tenant` while the
    session tenant is `session_tenant`. The policy must refuse it."""
    safe = content.replace("'", "''")
    safe_session = session_tenant.replace("'", "''")
    safe_row = row_tenant.replace("'", "''")
    safe_owner = owner.replace("'", "''")
    result = psql_app(
        "SET app.tenant = '%s'; "
        "INSERT INTO records (tenant, owner, content) "
        "VALUES ('%s', '%s', '%s');"
        % (safe_session, safe_row, safe_owner, safe))
    return result.returncode == 0, result.stderr


def count_all():
    result = psql_app("SELECT COUNT(*) FROM records;")
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.isdigit():
            return int(line)
    raise RuntimeError("Postgres count failed: %s" % result.stderr)


def stop_container():
    _docker("rm", "-f", CONTAINER)
