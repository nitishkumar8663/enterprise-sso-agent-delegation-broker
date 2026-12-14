"""Tool gateway: scoped JWTs plugged into the raw MCP tool server's
permission shape.

Tools declare a scope (read, write, admin) exactly as the raw MCP
tool server does, and a call is allowed only when the caller's token
carries that scope, with admin implying read and write. The token
also carries a per-tool claim, and a tool not listed there is refused
even when the scope alone would allow it. Every call is checked
against the token tenant as well: a read returns only the token
tenant's rows, and a write naming another tenant is refused before
it touches the store.

Error shape mirrors the MCP server: a dict with `code` and
`message`, using -32001 for insufficient scope.
"""

from .errors import ScopeError, TokenError
from .rbac import ADMIN, READ, TOOL_SCOPES, WRITE, can_call
from .sqlite_rls import SqliteRlsStore

INSUFFICIENT_SCOPE = -32001
NOT_AUTHORIZED = -32003


class ToolGateway:
    def __init__(self, jwt_service, store=None, audit=None):
        self.jwt = jwt_service
        self.store = store or SqliteRlsStore()
        self.audit = audit

    def _deny(self, actor, tool, reason):
        if self.audit is not None:
            self.audit.record("tool_denied", actor,
                              {"tool": tool, "reason": reason})

    def call(self, tool_name, bearer_token, args=None):
        """Call a tool with a bearer JWT. Returns (ok, payload) where
        ok is True on success. On refusal ok is False and payload is
        an error dict with a code and a message."""
        args = args or {}
        try:
            claims = self.jwt.verify(bearer_token)
        except TokenError as exc:
            return False, {"code": NOT_AUTHORIZED,
                           "message": "token rejected: %s" % exc.message}
        actor = claims.get("username", claims.get("sub", "?"))
        tenant = claims.get("tenant")
        held = set(claims.get("scope", "").split())
        if tool_name not in TOOL_SCOPES:
            self._deny(actor, tool_name, "unknown_tool")
            return False, {"code": NOT_AUTHORIZED,
                           "message": "unknown tool %r" % tool_name}
        if not can_call(held, tool_name):
            self._deny(actor, tool_name, "insufficient_scope")
            return False, {"code": INSUFFICIENT_SCOPE,
                           "message": "token lacks scope %s for tool %s"
                           % (TOOL_SCOPES[tool_name], tool_name)}
        tools_claim = claims.get("tools")
        if tools_claim is not None and tool_name not in tools_claim:
            self._deny(actor, tool_name, "tool_not_in_token")
            return False, {"code": INSUFFICIENT_SCOPE,
                           "message": "token does not list tool %s"
                           % tool_name}
        requested_tenant = args.get("tenant")
        if requested_tenant is not None and requested_tenant != tenant:
            self._deny(actor, tool_name, "tenant_mismatch")
            return False, {"code": NOT_AUTHORIZED,
                           "message": "token tenant %s cannot act for %s"
                           % (tenant, requested_tenant)}
        if tool_name == "records_read":
            rows = self.store.query(tenant)
            return True, {"rows": rows, "tenant": tenant}
        if tool_name == "records_write":
            content = args.get("content", "")
            owner = claims.get("username", "?")
            row_id = self.store.insert(tenant, owner, content)
            return True, {"id": row_id, "tenant": tenant}
        if tool_name == "users_admin":
            return True, {"message": "admin tool reached",
                          "tenant": tenant}
        return False, {"code": NOT_AUTHORIZED,
                       "message": "tool %s has no handler" % tool_name}
