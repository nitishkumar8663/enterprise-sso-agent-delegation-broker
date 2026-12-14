"""HTTP adapter for the broker, stdlib http.server only.

Routes:
  GET  /.well-known/openid-configuration
  GET  /jwks
  GET  /authorize (needs a session cookie, else a login form)
  GET  /login (form) and POST /login (fixture credentials)
  POST /token
  GET  /userinfo
  POST /revoke
  GET, POST, PATCH, DELETE /scim/v2/Users and /scim/v2/Users/<id>
  GET  /health

Sessions are server side: a random session id in an HttpOnly cookie
maps to a user id. Nothing about the session is trusted from the
client beyond that id.
"""

import json
import secrets
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .audit import AuditLog
from .errors import BrokerError
from .jwt_service import JwtService
from .keys import KID, generate_keypair, private_pem
from .oidc import LocalOIDCProvider
from .rbac import ADMIN
from .scim import ScimService
from .users import UserStore

DEFAULT_PORT = 18796
DEFAULT_BASE_URL = "http://127.0.0.1:18796"


class Broker:
    """All broker state in one object, so tests can build one without
    HTTP and the server can wrap one."""

    def __init__(self, base_url=DEFAULT_BASE_URL, user_db=":memory:",
                 audit_path=None):
        self.base_url = base_url
        self.private_key, self.public_pem, self.jwk = generate_keypair()
        self.jwt = JwtService(self.private_key, self.public_pem,
                              issuer=base_url)
        self.users = UserStore(user_db)
        self.audit = AuditLog(audit_path)
        self.oidc = LocalOIDCProvider(self.users, self.jwt, self.audit,
                                      base_url)
        self.scim = ScimService(self.users, self.jwt, self.audit)
        self.sessions = {}

    def login(self, username, password):
        user = self.users.authenticate(username, password)
        if user is None:
            return None
        session_id = secrets.token_hex(16)
        self.sessions[session_id] = user["id"]
        return session_id

    def session_user(self, session_id):
        user_id = self.sessions.get(session_id)
        if user_id is None:
            return None
        return self.users.get_by_id(user_id)

    def scim_is_admin(self, bearer_token):
        try:
            claims = self.jwt.verify(bearer_token)
        except Exception:
            return False
        return ADMIN in set(claims.get("scope", "").split())


def _send(handler, status, body, content_type="application/json",
          extra_headers=None):
    if body is None:
        raw = b""
    elif isinstance(body, str):
        raw = body.encode("utf-8")
    else:
        raw = body
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(raw)))
    for key, value in (extra_headers or {}).items():
        handler.send_header(key, value)
    handler.end_headers()
    handler.wfile.write(raw)


def _json(handler, status, obj, extra_headers=None):
    _send(handler, status, json.dumps(obj), "application/json",
          extra_headers)


def _bearer(handler):
    auth = handler.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return None


def _read_body(handler):
    length = int(handler.headers.get("Content-Length") or 0)
    if length <= 0:
        return b""
    return handler.rfile.read(length)


def _session_cookie(handler):
    cookie = handler.headers.get("Cookie", "")
    for part in cookie.split(";"):
        part = part.strip()
        if part.startswith("broker_session="):
            return part.split("=", 1)[1]
    return None


LOGIN_FORM = """<!doctype html><html><body>
<h1>Broker sign in (fixture users)</h1>
<form method="post" action="/login">
<label>Username <input name="username"></label><br>
<label>Password <input name="password" type="password"></label><br>
<input type="hidden" name="next" value="{next}">
<button type="submit">Sign in</button>
</form>
<p>Fixture users: alice, bob, carol, dave. Passwords are the username
plus "-pass". No real directory is behind this form.</p>
</body></html>"""


def make_handler(broker):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _full_url(self):
            return broker.base_url + self.path

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                if path == "/health":
                    _json(self, 200, {"status": "ok"})
                elif path == "/.well-known/openid-configuration":
                    _json(self, 200, broker.oidc.discovery())
                elif path == "/jwks":
                    _json(self, 200, {"keys": [broker.jwk]})
                elif path == "/authorize":
                    self._authorize()
                elif path == "/login":
                    query = urllib.parse.parse_qs(parsed.query)
                    nxt = query.get("next", ["/authorize"])[0]
                    _send(self, 200,
                          LOGIN_FORM.format(next=nxt.replace('"', "")),
                          "text/html")
                elif path == "/userinfo":
                    token = _bearer(self)
                    if not token:
                        _json(self, 401, {"error": "missing_token"})
                        return
                    try:
                        _json(self, 200, broker.oidc.userinfo(token))
                    except BrokerError as exc:
                        _json(self, 401, {"error": exc.code})
                elif path.startswith("/scim/v2/Users"):
                    self._scim_get(path, parsed.query)
                else:
                    _json(self, 404, {"error": "not_found"})
            except BrokerError as exc:
                _json(self, 400, {"error": exc.code,
                                  "message": exc.message})
            except Exception as exc:
                _json(self, 500, {"error": "internal",
                                  "message": str(exc)})

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                if path == "/login":
                    self._login()
                elif path == "/token":
                    body = _read_body(self)
                    headers = {"Content-Type":
                               self.headers.get("Content-Type", "")}
                    out_headers, out_body, status = broker.oidc.token(
                        self._full_url(), "POST",
                        body.decode("utf-8", "replace"), headers)
                    _send(self, status, out_body,
                          "application/json",
                          {k: v for k, v in out_headers.items()
                           if k.lower() != "content-length"})
                elif path == "/revoke":
                    token = _bearer(self)
                    if not token:
                        _json(self, 401, {"error": "missing_token"})
                        return
                    broker.oidc.revoke(token)
                    _json(self, 200, {"revoked": True})
                elif path == "/scim/v2/Users":
                    self._scim_create()
                else:
                    _json(self, 404, {"error": "not_found"})
            except BrokerError as exc:
                _json(self, 400, {"error": exc.code,
                                  "message": exc.message})
            except Exception as exc:
                _json(self, 500, {"error": "internal",
                                  "message": str(exc)})

        def do_PATCH(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                if path.startswith("/scim/v2/Users/"):
                    self._scim_patch(path)
                else:
                    _json(self, 404, {"error": "not_found"})
            except BrokerError as exc:
                _json(self, 400, {"error": exc.code,
                                  "message": exc.message})
            except Exception as exc:
                _json(self, 500, {"error": "internal",
                                  "message": str(exc)})

        def do_DELETE(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                if path.startswith("/scim/v2/Users/"):
                    self._scim_delete(path)
                else:
                    _json(self, 404, {"error": "not_found"})
            except BrokerError as exc:
                _json(self, 400, {"error": exc.code,
                                  "message": exc.message})
            except Exception as exc:
                _json(self, 500, {"error": "internal",
                                  "message": str(exc)})

        # -- handlers --
        def _authorize(self):
            session_id = _session_cookie(self)
            user = broker.session_user(session_id) if session_id else None
            if user is None:
                login_url = "/login?next=" + urllib.parse.quote(self.path)
                _send(self, 302, "", "text/plain",
                      {"Location": login_url})
                return
            out_headers, out_body, status = broker.oidc.authorize(
                self._full_url(), user["id"])
            _send(self, status, out_body, "text/plain",
                  {k: v for k, v in out_headers.items()
                   if k.lower() != "content-length"})

        def _login(self):
            body = _read_body(self).decode("utf-8", "replace")
            form = urllib.parse.parse_qs(body)
            username = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            nxt = form.get("next", ["/authorize"])[0]
            session_id = broker.login(username, password)
            if session_id is None:
                _send(self, 401, "login failed", "text/plain")
                return
            _send(self, 302, "", "text/plain",
                  {"Location": nxt,
                   "Set-Cookie": "broker_session=%s; HttpOnly; Path=/"
                   % session_id})

        def _scim_admin(self):
            return broker.scim_is_admin(_bearer(self))

        def _scim_get(self, path, query):
            is_admin = self._scim_admin()
            if not is_admin:
                _json(self, 403, {"error": "forbidden"})
                return
            parts = [p for p in path.split("/") if p]
            if len(parts) == 3:
                params = urllib.parse.parse_qs(query)
                filter_value = None
                for raw in params.get("filter", []):
                    if raw.startswith("userName eq "):
                        filter_value = raw[len("userName eq "):].strip(
                            '"')
                _json(self, 200,
                      broker.scim.list_users(True, filter_value))
            elif len(parts) == 4:
                try:
                    _json(self, 200,
                          broker.scim.get(parts[3], True))
                except BrokerError as exc:
                    _json(self, 404, {"error": exc.code})
            else:
                _json(self, 404, {"error": "not_found"})

        def _scim_create(self):
            if not self._scim_admin():
                _json(self, 403, {"error": "forbidden"})
                return
            body = json.loads(_read_body(self) or b"{}")
            _json(self, 201, broker.scim.create(body, True))

        def _scim_patch(self, path):
            if not self._scim_admin():
                _json(self, 403, {"error": "forbidden"})
                return
            user_id = path.rsplit("/", 1)[1]
            body = json.loads(_read_body(self) or b"{}")
            _json(self, 200,
                  broker.scim.patch(user_id,
                                    body.get("Operations", []), True))

        def _scim_delete(self, path):
            if not self._scim_admin():
                _json(self, 403, {"error": "forbidden"})
                return
            user_id = path.rsplit("/", 1)[1]
            _json(self, 200, broker.scim.deactivate(user_id, True))

    return Handler


def serve(port=DEFAULT_PORT, base_url=None):
    base_url = base_url or ("http://127.0.0.1:%d" % port)
    broker = Broker(base_url=base_url)
    server = ThreadingHTTPServer(("127.0.0.1", port),
                                 make_handler(broker))
    print("broker listening on %s" % base_url, flush=True)
    server.serve_forever()
    return server
