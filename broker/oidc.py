"""Local OIDC provider, authorization code flow, real oauthlib.

This is a real provider in the protocol sense: oauthlib validates the
client, the redirect, the response type, the grant type and the code,
and the token endpoint mints a signed JWT. What is a fixture is the
user directory behind it: synthetic users from users.py, not a real
identity directory. No federation happens here.

Scope handling: the scopes a client asks for are intersected with
what the user's roles allow (see rbac.intersect_requested). A token
never carries more than the roles grant, and the token response
carries the granted scope string so the caller can see the result.
"""

import base64
import time

from oauthlib.oauth2 import RequestValidator, WebApplicationServer

from .errors import AuthError, TokenError
from .rbac import SCOPES, TOOL_SCOPES, intersect_requested

OIDC_SCOPES = ("openid", "profile", "email")
ALLOWED_SCOPES = set(OIDC_SCOPES) | set(SCOPES)
CODE_TTL_SECONDS = 600


def make_default_clients(base_url):
    return {
        "broker-demo-client": {
            "secret": "demo-secret",
            "redirect_uris": [base_url + "/callback"],
            "name": "Broker demo client",
        },
    }


class _Validator(RequestValidator):
    """oauthlib request validator backed by the fixture store."""

    def __init__(self, provider):
        self.provider = provider

    # -- client authentication (token endpoint) --
    def client_authentication_required(self, request, *args, **kwargs):
        return True

    def authenticate_client(self, request, *args, **kwargs):
        client_id, secret = None, None
        auth = (request.headers or {}).get("Authorization", "")
        if auth.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth[6:]).decode("utf-8")
                client_id, secret = decoded.split(":", 1)
            except Exception:
                return False
        else:
            client_id = getattr(request, "client_id", None)
            secret = getattr(request, "client_secret", None)
        client = self.provider.clients.get(client_id)
        if client is None or client["secret"] != secret:
            return False
        import types
        request.client = types.SimpleNamespace(
            client_id=client_id, name=client["name"],
            redirect_uris=client["redirect_uris"])
        request.client_id = client_id
        return True

    def validate_client_id(self, client_id, request, *args, **kwargs):
        return client_id in self.provider.clients

    def validate_redirect_uri(self, client_id, redirect_uri, request,
                              *args, **kwargs):
        client = self.provider.clients.get(client_id)
        if client is None:
            return False
        return redirect_uri in client["redirect_uris"]

    def validate_response_type(self, client_id, response_type, request,
                               *args, **kwargs):
        return response_type == "code"

    def validate_grant_type(self, client_id, grant_type, request,
                            *args, **kwargs):
        return grant_type == "authorization_code"

    def validate_scopes(self, client_id, scopes, client, request,
                        *args, **kwargs):
        return all(s in ALLOWED_SCOPES for s in (scopes or []))

    def get_default_scopes(self, client_id, request, *args, **kwargs):
        return ["openid", "profile", "read"]

    # -- authorization codes --
    def save_authorization_code(self, client_id, code, request,
                                *args, **kwargs):
        user_id = getattr(self.provider, "_current_user", None)
        if user_id is None:
            user_id = (request.user if hasattr(request, "user") else None)
        record = {
            "code": code["code"] if isinstance(code, dict) else code,
            "client_id": client_id,
            "user_id": user_id,
            "redirect_uri": (
                (code.get("redirect_uri")
                 if isinstance(code, dict) else None)
                or getattr(request, "redirect_uri", None)),
            "scopes": list(code.get("scope") or request.scopes or [])
            if isinstance(code, dict) else list(request.scopes or []),
            "expires_at": int(time.time()) + CODE_TTL_SECONDS,
        }
        self.provider.codes[record["code"]] = record

    def invalidate_authorization_code(self, client_id, code, request,
                                      *args, **kwargs):
        self.provider.codes.pop(code, None)

    def validate_code(self, client_id, code, client, request,
                      *args, **kwargs):
        record = self.provider.codes.get(code)
        if record is None:
            return False
        if record["client_id"] != client_id:
            return False
        if record["expires_at"] < int(time.time()):
            return False
        return True

    def confirm_redirect_uri(self, client_id, code, redirect_uri, client,
                             request, *args, **kwargs):
        record = self.provider.codes.get(code)
        if record is None:
            return False
        return record["redirect_uri"] == redirect_uri

    # -- tokens --
    def save_bearer_token(self, token, request, *args, **kwargs):
        record = self.provider.codes.pop(getattr(request, "code", None),
                                         None)
        if record is None:
            raise AuthError("unknown_code",
                            "authorization code not found")
        user = self.provider.users.get_by_id(record["user_id"])
        if user is None or not user["active"]:
            raise AuthError("user_inactive",
                            "user is unknown or deactivated")
        requested = [s for s in record["scopes"] if s in SCOPES]
        granted = intersect_requested(user["roles"], requested)
        tools = sorted(t for t, s in TOOL_SCOPES.items() if s in granted)
        access_token, claims = self.provider.jwt.mint(
            user, granted, tools=tools)
        token["access_token"] = access_token
        token["scope"] = " ".join(sorted(granted))
        token["expires_in"] = self.provider.jwt.ttl
        self.provider.last_minted = {
            "user": user, "scopes": granted,
            "client_id": record["client_id"], "jti": claims["jti"],
        }
        if "openid" in record["scopes"]:
            token["id_token"] = self.provider.jwt.mint_id_token(
                user, record["client_id"])
        self.provider.audit.record(
            "token_minted", user["username"],
            {"scopes": sorted(granted), "jti": claims["jti"]})

    def get_id_token(self, token, token_handler, request,
                     *args, **kwargs):
        record = self.provider.codes.get(getattr(request, "code", None))
        if record is not None:
            user = self.provider.users.get_by_id(record["user_id"])
            if user is not None:
                return self.provider.jwt.mint_id_token(
                    user, record["client_id"])
        last = getattr(self.provider, "last_minted", None)
        if last is not None:
            return self.provider.jwt.mint_id_token(
                last["user"], last["client_id"])
        return None

    # -- unused grant types: refused by returning False --
    def validate_user(self, username, password, client, request,
                      *args, **kwargs):
        return False

    def validate_refresh_token(self, refresh_token, client, request,
                               *args, **kwargs):
        return False

    def validate_bearer_token(self, token, scopes, request,
                              *args, **kwargs):
        try:
            claims = self.provider.jwt.verify(token)
        except TokenError:
            return False
        if scopes:
            held = set(claims.get("scope", "").split())
            if not set(scopes) <= held:
                return False
        request.access_token = token
        request.user = claims.get("sub")
        return True

    def get_original_scopes(self, refresh_token, request, *args, **kwargs):
        return []

    def is_within_original_scope(self, request_scopes, refresh_token,
                                 request, *args, **kwargs):
        return False


class LocalOIDCProvider:
    """Wraps the oauthlib server with fixture users and JWT minting."""

    def __init__(self, user_store, jwt_service, audit, base_url,
                 clients=None):
        self.users = user_store
        self.jwt = jwt_service
        self.audit = audit
        self.base_url = base_url.rstrip("/")
        self.clients = clients or make_default_clients(self.base_url)
        self.codes = {}
        self._current_user = None
        self.last_minted = None
        self.server = WebApplicationServer(
            _Validator(self), token_expires_in=jwt_service.ttl)

    def discovery(self):
        return {
            "issuer": self.base_url,
            "authorization_endpoint": self.base_url + "/authorize",
            "token_endpoint": self.base_url + "/token",
            "userinfo_endpoint": self.base_url + "/userinfo",
            "jwks_uri": self.base_url + "/jwks",
            "revocation_endpoint": self.base_url + "/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "scopes_supported": sorted(ALLOWED_SCOPES),
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic", "client_secret_post"],
            "code_challenge_methods_supported": [],
        }

    def authorize(self, uri, user_id, headers=None):
        """Run the authorize endpoint for an already logged in user.
        Returns (headers, body, status) from oauthlib. A fatal
        client error (unknown client id) comes back as a JSON error
        response instead of an exception."""
        self._current_user = user_id
        try:
            return self.server.create_authorization_response(
                uri, headers=headers or {},
                credentials={"user_id": user_id})
        except Exception as exc:
            return self._error_response(exc)
        finally:
            self._current_user = None

    def token(self, uri, method, body, headers):
        """Run the token endpoint. Returns (headers, body, status)."""
        try:
            return self.server.create_token_response(
                uri, http_method=method, body=body, headers=headers or {})
        except Exception as exc:
            return self._error_response(exc)

    @staticmethod
    def _error_response(exc):
        import json
        error = getattr(exc, "error", "server_error")
        description = getattr(exc, "description", str(exc))
        status = getattr(exc, "status_code", 400) or 400
        body = json.dumps({"error": error,
                           "error_description": description})
        return ({"Content-Type": "application/json"}, body, status)

    def userinfo(self, bearer_token):
        claims = self.jwt.verify(bearer_token)
        user = self.users.get_by_id(claims["sub"])
        if user is None or not user["active"]:
            raise AuthError("user_inactive",
                            "user is unknown or deactivated")
        return {
            "sub": user["id"],
            "name": user["display_name"],
            "email": user["email"],
            "preferred_username": user["username"],
            "tenant": user["tenant"],
            "roles": list(user["roles"]),
        }

    def revoke(self, bearer_token):
        claims = self.jwt.verify(bearer_token)
        self.jwt.revoke_token(claims["jti"])
        self.audit.record("token_revoked", claims.get("username", "?"),
                          {"jti": claims["jti"]})
        return True
