"""Fixture user store.

Synthetic users only. There is no real directory behind this store:
no Entra ID, no Google Workspace, no Keycloak. The store is a SQLite
database so the SCIM endpoint and the OIDC login read and write the
same rows, and so a deactivated user stays deactivated across calls
in one process run.

Passwords are stored as SHA-256 of a fixed fixture salt plus the
password. These are demo credentials for synthetic accounts, never
real user passwords.
"""

import hashlib
import sqlite3

FIXTURE_SALT = "broker-fixture-salt"

# (id, username, password, display name, email, tenant, roles)
FIXTURE_USERS = [
    ("u-alice", "alice", "alice-pass", "Alice Analyst",
     "alice@acme.example", "acme", ["analyst"]),
    ("u-bob", "bob", "bob-pass", "Bob Operator",
     "bob@acme.example", "acme", ["operator"]),
    ("u-carol", "carol", "carol-pass", "Carol Analyst",
     "carol@globex.example", "globex", ["analyst"]),
    ("u-dave", "dave", "dave-pass", "Dave Admin",
     "dave@acme.example", "acme", ["admin"]),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL,
    tenant TEXT NOT NULL,
    roles TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1
);
"""


def hash_password(password):
    return hashlib.sha256(
        (FIXTURE_SALT + ":" + password).encode("utf-8")).hexdigest()


class UserStore:
    """SQLite backed fixture user store."""

    def __init__(self, path=":memory:"):
        self.path = path
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self.seed()

    def seed(self):
        for uid, username, password, name, email, tenant, roles in \
                FIXTURE_USERS:
            self.conn.execute(
                "INSERT OR IGNORE INTO users "
                "(id, username, password_hash, display_name, email,"
                " tenant, roles, active) VALUES (?,?,?,?,?,?,?,1)",
                (uid, username, hash_password(password), name, email,
                 tenant, ",".join(roles)))
        self.conn.commit()

    @staticmethod
    def _row_to_user(row):
        if row is None:
            return None
        return {
            "id": row["id"],
            "username": row["username"],
            "display_name": row["display_name"],
            "email": row["email"],
            "tenant": row["tenant"],
            "roles": row["roles"].split(",") if row["roles"] else [],
            "active": bool(row["active"]),
        }

    def get_by_id(self, user_id):
        row = self.conn.execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._row_to_user(row)

    def get_by_username(self, username):
        row = self.conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)).fetchone()
        return self._row_to_user(row)

    def authenticate(self, username, password):
        """Return the user dict on a correct password, else None.
        Deactivated users cannot log in."""
        row = self.conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)).fetchone()
        if row is None or not row["active"]:
            return None
        if row["password_hash"] != hash_password(password):
            return None
        return self._row_to_user(row)

    def list_users(self):
        rows = self.conn.execute(
            "SELECT * FROM users ORDER BY username").fetchall()
        return [self._row_to_user(r) for r in rows]

    def create_user(self, username, password, display_name, email,
                    tenant, roles):
        import uuid
        uid = "u-" + uuid.uuid4().hex[:12]
        self.conn.execute(
            "INSERT INTO users (id, username, password_hash,"
            " display_name, email, tenant, roles, active)"
            " VALUES (?,?,?,?,?,?,?,1)",
            (uid, username, hash_password(password), display_name,
             email, tenant, ",".join(roles)))
        self.conn.commit()
        return self.get_by_id(uid)

    def update_user(self, user_id, display_name=None, email=None,
                    tenant=None, roles=None, active=None):
        user = self.get_by_id(user_id)
        if user is None:
            return None
        fields = []
        values = []
        if display_name is not None:
            fields.append("display_name = ?")
            values.append(display_name)
        if email is not None:
            fields.append("email = ?")
            values.append(email)
        if tenant is not None:
            fields.append("tenant = ?")
            values.append(tenant)
        if roles is not None:
            fields.append("roles = ?")
            values.append(",".join(roles))
        if active is not None:
            fields.append("active = ?")
            values.append(1 if active else 0)
        if fields:
            values.append(user_id)
            self.conn.execute(
                "UPDATE users SET " + ", ".join(fields) + " WHERE id = ?",
                values)
            self.conn.commit()
        return self.get_by_id(user_id)

    def deactivate(self, user_id):
        return self.update_user(user_id, active=False)
