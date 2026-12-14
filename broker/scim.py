"""SCIM 2.0 provisioning endpoint against the fixture user store.

Implements the subset of RFC 7644 the broker needs: create, list,
read, patch, and deactivate users. Responses use the SCIM core user
schema shape. Every change is audited, and deactivating a user
revokes that user's tokens at once through the JWT service.

Authentication of the SCIM caller is by bearer JWT with admin scope.
The HTTP layer enforces that; this module takes an already checked
admin flag so the logic stays testable without HTTP.
"""

from .errors import BrokerError, NotFoundError

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"


def user_to_scim(user):
    return {
        "schemas": [USER_SCHEMA],
        "id": user["id"],
        "userName": user["username"],
        "name": {"formatted": user["display_name"]},
        "emails": [{"value": user["email"], "primary": True}],
        "active": bool(user["active"]),
        "tenant": user["tenant"],
        "roles": list(user["roles"]),
    }


class ScimService:
    def __init__(self, user_store, jwt_service, audit):
        self.users = user_store
        self.jwt = jwt_service
        self.audit = audit

    def _require_admin(self, is_admin):
        if not is_admin:
            raise BrokerError("forbidden",
                              "SCIM calls need an admin token")

    def create(self, body, is_admin):
        self._require_admin(is_admin)
        username = body.get("userName")
        emails = body.get("emails") or []
        email = emails[0].get("value") if emails else ""
        name = (body.get("name") or {}).get("formatted") or username
        tenant = body.get("tenant", "acme")
        roles = body.get("roles") or ["analyst"]
        password = body.get("password")
        if not password:
            raise BrokerError("invalid_scim",
                              "password is required to create a user")
        if not username or not email:
            raise BrokerError("invalid_scim",
                              "userName and an email are required")
        if self.users.get_by_username(username) is not None:
            raise BrokerError("already_exists",
                              "a user with that userName already exists")
        user = self.users.create_user(username, password, name, email,
                                      tenant, roles)
        self.audit.record("scim_create", "scim-admin",
                          {"user": username, "tenant": tenant})
        return user_to_scim(user)

    def list_users(self, is_admin, filter_username=None):
        self._require_admin(is_admin)
        users = self.users.list_users()
        if filter_username:
            users = [u for u in users
                     if u["username"] == filter_username]
        return {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": len(users),
            "Resources": [user_to_scim(u) for u in users],
        }

    def get(self, user_id, is_admin):
        self._require_admin(is_admin)
        user = self.users.get_by_id(user_id)
        if user is None:
            raise NotFoundError("no user with id %s" % user_id)
        return user_to_scim(user)

    def patch(self, user_id, operations, is_admin):
        """Apply SCIM patch operations: replace of name, emails,
        active, tenant, or roles. Returns the updated resource."""
        self._require_admin(is_admin)
        user = self.users.get_by_id(user_id)
        if user is None:
            raise NotFoundError("no user with id %s" % user_id)
        display_name = email = tenant = roles = active = None
        changed = False
        for op in operations or []:
            if op.get("op", "replace").lower() != "replace":
                continue
            path = (op.get("path") or "").lower()
            value = op.get("value")
            if path in ("name.formatted", "displayname"):
                display_name = value
                changed = True
            elif path == "emails":
                if isinstance(value, list) and value:
                    email = value[0].get("value")
                    changed = True
            elif path == "active":
                active = bool(value)
                changed = True
            elif path == "tenant":
                tenant = value
                changed = True
            elif path == "roles":
                roles = list(value) if isinstance(value, list) else [value]
                changed = True
        if changed:
            user = self.users.update_user(
                user_id, display_name=display_name, email=email,
                tenant=tenant, roles=roles, active=active)
            self.audit.record("scim_patch", "scim-admin",
                              {"user": user["username"]})
            if active is False:
                self.jwt.revoke_user(user_id)
                self.audit.record("scim_deactivate", "scim-admin",
                                  {"user": user["username"]})
        return user_to_scim(user)

    def deactivate(self, user_id, is_admin):
        """SCIM delete: deactivate, do not erase. Deactivation
        revokes the user's tokens at once."""
        self._require_admin(is_admin)
        user = self.users.get_by_id(user_id)
        if user is None:
            raise NotFoundError("no user with id %s" % user_id)
        user = self.users.deactivate(user_id)
        self.jwt.revoke_user(user_id)
        self.audit.record("scim_deactivate", "scim-admin",
                          {"user": user["username"]})
        return user_to_scim(user)
