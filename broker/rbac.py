"""RBAC policy engine: roles, permissions, deny by default.

Scope names are reused from the raw MCP tool server: read, write,
admin. Admin implies read and write, exactly as that server defines
it. A role nobody defined grants nothing. A tool nobody registered
cannot be called. There is no allow list to fall through to.
"""

READ = "read"
WRITE = "write"
ADMIN = "admin"
SCOPES = (READ, WRITE, ADMIN)

# Role to the scopes it grants. Keep this table small and explicit:
# every new role is a deliberate line here, not a database row.
ROLE_SCOPES = {
    "analyst": frozenset([READ]),
    "operator": frozenset([READ, WRITE]),
    "admin": frozenset([READ, WRITE, ADMIN]),
}

# Tool name to the scope it needs. Mirrors the tool registry in
# tools.py; the registry is the source of truth at runtime and this
# table documents the same mapping for policy review.
TOOL_SCOPES = {
    "records_read": READ,
    "records_write": WRITE,
    "users_admin": ADMIN,
}


def scopes_for_roles(roles):
    """Union of scopes granted by a list of role names. Unknown roles
    grant nothing."""
    granted = set()
    for role in roles or []:
        granted |= set(ROLE_SCOPES.get(role, frozenset()))
    return frozenset(granted)


def scope_implies(held, needed):
    """True when a held scope set covers a needed scope. Admin covers
    read and write as well as admin."""
    if needed in held:
        return True
    if ADMIN in held and needed in (READ, WRITE):
        return True
    return False


def can_call(held_scopes, tool_name):
    """True when a token holding `held_scopes` may call `tool_name`.
    Unknown tools are denied."""
    needed = TOOL_SCOPES.get(tool_name)
    if needed is None:
        return False
    return scope_implies(set(held_scopes or []), needed)


def intersect_requested(roles, requested):
    """The scopes a user may actually be minted, given their roles and
    what they asked for. Requests above the role ceiling are dropped,
    not upgraded and not an error: the token carries what the roles
    allow, and the caller can see that in the token."""
    allowed = scopes_for_roles(roles)
    granted = set()
    for scope in requested or []:
        if scope in SCOPES and scope in allowed:
            granted.add(scope)
        elif scope == ADMIN and ADMIN in allowed:
            granted.add(scope)
    if ADMIN in granted:
        granted |= {READ, WRITE}
    return frozenset(granted)
