"""Frozen eval cases v2: Enterprise SSO and Agent Delegation Broker.

100 cases: 70 dev (D1-D70) / 30 holdout (H1-H30). Each case is a
function that builds a fresh in-memory Broker and asserts one
behaviour; a case passes only when every check inside it passes.
No case is weakened to make the numbers pass.

D1-D12 are the v1 eval cases E1-E12, implemented as executable
checks. D13-D70 extend the same surface. H1-H30 are new scenarios
written for v2, never used to tune the code.

Run with: python3 eval/run_eval.py
"""
import base64
import contextlib
import http.cookiejar
import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import jwt as pyjwt

from broker import pg
from broker.audit import AuditLog
from broker.keys import generate_keypair
from broker.rbac import can_call, intersect_requested, scope_implies, \
    scopes_for_roles
from broker.saml import FixtureIdP, SamlValidator
from broker.server import Broker, make_handler
from broker.sqlite_rls import SqliteRlsStore
from broker.tools import ToolGateway

BASE_URL = "http://127.0.0.1:18796"
NOW = 1700000000


def fresh_broker():
    return Broker(base_url=BASE_URL)


def check(condition, detail=""):
    if not condition:
        raise AssertionError(detail or "check failed")


def expect_code(fn, code):
    """Run fn, require a BrokerError with the given code. Returns the error."""
    try:
        fn()
    except Exception as exc:
        check(getattr(exc, "code", None) == code,
              "expected code %s, got %s (%s)"
              % (code, getattr(exc, "code", None), exc))
        return exc
    raise AssertionError("expected error code %s, call succeeded" % code)


# -- OIDC helpers (in-process, through the real oauthlib provider) --

def authorize_code(broker, user_id, scopes, client="broker-demo-client",
                   redirect=None, response_type="code"):
    uri = ("%s/authorize?response_type=%s&client_id=%s&redirect_uri=%s"
           "&scope=%s&state=test-state"
           % (BASE_URL, response_type, client,
              urllib.parse.quote(redirect or (BASE_URL + "/callback")),
              urllib.parse.quote(" ".join(scopes))))
    return broker.oidc.authorize(uri, user_id)


def get_code(broker, user_id, scopes):
    headers, _body, status = authorize_code(broker, user_id, scopes)
    check(status == 302, "authorize status %s" % status)
    location = headers.get("Location", "")
    query = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
    check("code" in query, "no code in redirect %s" % location)
    check(query.get("state", [None])[0] == "test-state", "state lost")
    return query["code"][0]


def exchange(broker, code, secret="demo-secret", redirect=None,
             grant="authorization_code", extra_headers=None):
    body = urllib.parse.urlencode({
        "grant_type": grant,
        "code": code or "",
        "redirect_uri": redirect or (BASE_URL + "/callback"),
        "client_id": "broker-demo-client",
        "client_secret": secret,
    })
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if extra_headers:
        headers.update(extra_headers)
    return broker.oidc.token(BASE_URL + "/token", "POST", body, headers)


def mint_via_oidc(broker, username, password, scopes):
    """Full OIDC flow for a fixture user. Returns the token dict."""
    user = broker.users.authenticate(username, password)
    check(user is not None, "fixture login failed for %s" % username)
    code = get_code(broker, user["id"], scopes)
    _h, body, status = exchange(broker, code)
    check(status == 200, "token status %s body %s" % (status, body))
    return json.loads(body)


def decode_access(broker, token):
    return pyjwt.decode(token, broker.jwt.public_key_pem,
                        algorithms=["RS256"], issuer=BASE_URL,
                        audience="broker-tools")


def mint_for(broker, username, scopes, tools=None):
    user = broker.users.get_by_username(username)
    token, _claims = broker.jwt.mint(user, scopes, tools=tools)
    return token


# -- HTTP helpers (real server on loopback, ephemeral port) --

@contextlib.contextmanager
def http_broker():
    """A Broker behind a real HTTP server on a free loopback port."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    base_url = "http://127.0.0.1:%d" % port
    broker = Broker(base_url=base_url)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(broker))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield broker, base_url
    finally:
        server.shutdown()
        server.server_close()


class HttpClient:
    def __init__(self, base_url):
        self.base_url = base_url
        self.jar = http.cookiejar.CookieJar()

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers,
                                 newurl):
                return None

        self.opener = urllib.request.build_opener(
            NoRedirect(), urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, method, path, body=None, headers=None):
        url = self.base_url + path
        data = None
        hdrs = dict(headers or {})
        if body is not None:
            if isinstance(body, dict):
                data = urllib.parse.urlencode(body).encode("utf-8")
                hdrs.setdefault("Content-Type",
                                "application/x-www-form-urlencoded")
            elif isinstance(body, str):
                data = body.encode("utf-8")
            else:
                data = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, headers=hdrs,
                                     method=method)
        try:
            with self.opener.open(req) as resp:
                return resp.status, resp.read().decode("utf-8"), resp
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8"), exc

    def login(self, username, password):
        status, _body, _resp = self.request("POST", "/login", {
            "username": username, "password": password,
            "next": "/authorize",
        })
        return status

    def oidc_token(self, scopes):
        scope = urllib.parse.quote(" ".join(scopes))
        redirect = urllib.parse.quote(self.base_url + "/callback")
        path = ("/authorize?response_type=code"
                "&client_id=broker-demo-client"
                "&redirect_uri=%s&scope=%s&state=demo" % (redirect, scope))
        status, _body, resp = self.request("GET", path)
        check(status == 302, "authorize status %s" % status)
        location = resp.headers.get("Location", "")
        code = urllib.parse.parse_qs(
            urllib.parse.urlparse(location).query)["code"][0]
        status, body, _resp = self.request("POST", "/token", {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.base_url + "/callback",
            "client_id": "broker-demo-client",
            "client_secret": "demo-secret",
        })
        check(status == 200, "token status %s body %s" % (status, body))
        return json.loads(body)


def saml_setup():
    private, public_pem, _jwk = generate_keypair()
    idp = FixtureIdP(private)
    validator = SamlValidator(public_pem)
    user = {"id": "u-alice", "email": "alice@acme.example",
            "tenant": "acme", "roles": ["analyst"],
            "display_name": "Alice Analyst"}
    return idp, validator, user


def pg_setup():
    check(pg.docker_available(), "docker is not available")
    check(pg.ensure_container(), "Postgres container did not start")
    pg.setup_schema()


# =====================================================================
# Dev cases D1-D70
# =====================================================================

def d01_oidc_code_flow():
    broker = fresh_broker()
    result = mint_via_oidc(broker, "alice", "alice-pass",
                           ["openid", "profile", "read"])
    check(result["token_type"] == "Bearer", "token_type")
    check(result["expires_in"] == 300, "expires_in %s" % result["expires_in"])
    check("access_token" in result and "id_token" in result, "tokens present")
    header = pyjwt.get_unverified_header(result["access_token"])
    check(header["alg"] == "RS256", "alg %s" % header["alg"])
    access = decode_access(broker, result["access_token"])
    check(access["sub"] == "u-alice", "sub")
    check(access["tenant"] == "acme", "tenant")
    check(access["exp"] - access["iat"] == 300, "lifetime")
    id_token = pyjwt.decode(result["id_token"], broker.jwt.public_key_pem,
                            algorithms=["RS256"], issuer=BASE_URL,
                            audience="broker-demo-client")
    check(id_token["sub"] == "u-alice", "id sub")
    check(id_token["email"] == "alice@acme.example", "id email")
    profile = broker.oidc.userinfo(result["access_token"])
    check(profile["preferred_username"] == "alice", "userinfo name")
    check(profile["tenant"] == "acme", "userinfo tenant")
    check(profile["roles"] == ["analyst"], "userinfo roles")


def d02_scope_downgrade():
    broker = fresh_broker()
    alice = mint_via_oidc(broker, "alice", "alice-pass",
                          ["openid", "profile", "read", "write"])
    check(decode_access(broker, alice["access_token"])["scope"] == "read",
          "alice scope %r" % alice["scope"])
    check(alice["scope"] == "read", "alice response scope")
    bob = mint_via_oidc(broker, "bob", "bob-pass",
                        ["openid", "profile", "read", "write"])
    check(set(decode_access(broker, bob["access_token"])["scope"].split())
          == {"read", "write"}, "bob scope %r" % bob["scope"])


def d03_expired_token_rejected():
    broker = fresh_broker()
    user = broker.users.get_by_username("alice")
    token, _ = broker.jwt.mint(user, ["read"], now=1000000)
    expect_code(lambda: broker.jwt.verify(token), "token_expired")


def d04_tampered_token_rejected():
    broker = fresh_broker()
    token = mint_for(broker, "alice", ["read"])
    head, payload, sig = token.split(".")
    tampered = payload[:-2] + ("AA" if payload[-2:] != "AA" else "BB")
    expect_code(lambda: broker.jwt.verify(head + "." + tampered + "." + sig),
                "bad_signature")


def d05_revocation():
    broker = fresh_broker()
    user = broker.users.get_by_username("alice")
    token, claims = broker.jwt.mint(user, ["read"])
    broker.jwt.verify(token)
    broker.jwt.revoke_token(claims["jti"])
    expect_code(lambda: broker.jwt.verify(token), "token_revoked")
    token2 = mint_for(broker, "alice", ["read"])
    broker.jwt.verify(token2)
    broker.scim.deactivate(user["id"], is_admin=True)
    expect_code(lambda: broker.jwt.verify(token2), "token_revoked")
    check(broker.users.authenticate("alice", "alice-pass") is None,
          "deactivated user still logs in")


def d06_tool_scope_refusal():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    token = mint_for(broker, "alice", ["read"])
    ok, payload = gateway.call("records_write", token,
                               {"content": "should not land"})
    check(not ok and payload["code"] == -32001,
          "write not refused: %s" % payload)
    ok, payload = gateway.call("records_read", token)
    check(ok and len(payload["rows"]) == 3, "write landed")
    admin = mint_for(broker, "dave", ["read", "write", "admin"])
    ok, _payload = gateway.call("records_read", admin)
    check(ok, "admin read failed")


def d07_tenant_isolation_sqlite():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    token = mint_for(broker, "alice", ["read"])
    ok, payload = gateway.call("records_read", token)
    check(ok and len(payload["rows"]) == 3, "acme rows %s" % payload)
    check(all(r["tenant"] == "acme" for r in payload["rows"]), "globex leak")
    ok, payload = gateway.call("records_read", token, {"tenant": "globex"})
    check(not ok and payload["code"] == -32003,
          "cross-tenant read not refused: %s" % payload)


def d08_tenant_isolation_postgres():
    pg_setup()
    rows = pg.query_as("acme")
    check(len(rows) == 3, "acme rows %d" % len(rows))
    check(all(r["tenant"] == "acme" for r in rows), "globex leak")
    ok_insert, stderr = pg.insert_as_other_tenant(
        "acme", "globex", "alice", "planted row")
    check(not ok_insert, "cross-tenant insert allowed")
    check("row-level security" in stderr, "stderr %s" % stderr)
    check(len(pg.query_as("globex")) == 2, "globex rows changed")


def d09_deny_by_default():
    broker = fresh_broker()
    check(scopes_for_roles(["superuser"]) == frozenset(),
          "unknown role grants scopes")
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    ok, payload = gateway.call("records_read", "garbage")
    check(not ok and payload["code"] == -32003, "no-token call passed")
    admin = mint_for(broker, "dave", ["read", "write", "admin"])
    ok, payload = gateway.call("drop_database", admin)
    check(not ok, "unknown tool passed: %s" % payload)


def d10_scim_lifecycle():
    broker = fresh_broker()
    created = broker.scim.create({
        "userName": "erin", "password": "erin-pass",
        "name": {"formatted": "Erin New"},
        "emails": [{"value": "erin@acme.example"}],
        "tenant": "acme", "roles": ["analyst"]}, is_admin=True)
    check(created["userName"] == "erin" and created["active"], "create")
    fetched = broker.scim.get(created["id"], is_admin=True)
    check(fetched["emails"][0]["value"] == "erin@acme.example", "read back")
    updated = broker.scim.patch(created["id"], [
        {"op": "replace", "path": "name.formatted", "value": "Erin Renamed"}],
        is_admin=True)
    check(updated["name"]["formatted"] == "Erin Renamed", "patch")
    broker.scim.deactivate(created["id"], is_admin=True)
    check(broker.users.authenticate("erin", "erin-pass") is None,
          "deactivated user still logs in")
    fetched = broker.scim.get(created["id"], is_admin=True)
    check(not fetched["active"], "still active after deactivate")


def d11_saml_assertion():
    idp, validator, user = saml_setup()
    xml = idp.mint_assertion(user, now=NOW)
    claims = validator.validate(xml, now=NOW)
    check(claims["tenant"] == "acme", "tenant")
    check(claims["roles"] == ["analyst"], "roles")
    expired = idp.mint_assertion(user, valid_seconds=300, now=NOW)
    expect_code(lambda: validator.validate(expired, now=NOW + 301),
                "assertion_expired")
    wrong_aud = idp.mint_assertion(user, audience="https://other.example",
                                   now=NOW)
    expect_code(lambda: validator.validate(wrong_aud, now=NOW),
                "bad_audience")
    tampered = xml.replace("acme", "globex", 1)
    check(tampered != xml, "tamper did not change the document")
    expect_code(lambda: validator.validate(tampered, now=NOW),
                "bad_signature")


def d12_audit_hash_chain():
    log = AuditLog()
    log.record("token_minted", "alice", {"jti": "abc"})
    log.record("tool_denied", "alice", {"tool": "records_write"})
    log.record("token_revoked", "alice", {"jti": "abc"})
    ok, broken = log.verify()
    check(ok and broken is None, "chain does not verify")
    check([e["seq"] for e in log.entries] == [1, 2, 3], "seq")
    log.entries[0]["detail"] = {"jti": "forged"}
    ok, broken = log.verify()
    check(not ok and broken == 1, "tamper not detected: %s %s" % (ok, broken))


def d13_discovery_document():
    broker = fresh_broker()
    disc = broker.oidc.discovery()
    check(disc["issuer"] == BASE_URL, "issuer")
    for key in ("authorization_endpoint", "token_endpoint",
                "userinfo_endpoint", "jwks_uri", "revocation_endpoint"):
        check(key in disc, "missing %s" % key)
    check(disc["response_types_supported"] == ["code"], "response types")
    check(disc["grant_types_supported"] == ["authorization_code"],
          "grant types")
    for scope in ("openid", "profile", "read", "write", "admin"):
        check(scope in disc["scopes_supported"], "scope %s missing" % scope)


def d14_jwks_over_http():
    with http_broker() as (_broker, base_url):
        client = HttpClient(base_url)
        status, body, _resp = client.request("GET", "/jwks")
        check(status == 200, "jwks status %s" % status)
        keys = json.loads(body)["keys"]
        check(len(keys) == 1, "keys %s" % keys)
        key = keys[0]
        check(key["kty"] == "RSA" and key["kid"] == "broker-1"
              and key["alg"] == "RS256" and key["use"] == "sig",
              "jwk %s" % key)
        check("n" in key and "e" in key, "missing n/e")


def d15_wrong_client_secret():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    code = get_code(broker, user["id"], ["openid", "read"])
    _h, body, status = exchange(broker, code, secret="not-the-secret")
    check(status != 200, "wrong secret accepted")
    check("error" in json.loads(body), "no error in body %s" % body)


def d16_code_cannot_be_reused():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    code = get_code(broker, user["id"], ["openid", "read"])
    _h, _b, status = exchange(broker, code)
    check(status == 200, "first exchange failed %s" % status)
    _h, body, status = exchange(broker, code)
    check(status != 200, "code reused")
    check("error" in json.loads(body), "no error on reuse")


def d17_unknown_client_fails_authorize():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    headers, body, _status = authorize_code(
        broker, user["id"], ["openid", "read"], client="no-such-client")
    location = headers.get("Location", "")
    check("code=" not in location, "code issued to unknown client")
    check("error" in location or (body and "error" in body),
          "no error for unknown client")


def d18_wrong_redirect_at_authorize():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    headers, body, status = authorize_code(
        broker, user["id"], ["openid", "read"],
        redirect="http://127.0.0.1:18796/evil")
    check(status == 400, "status %s" % status)
    check("code=" not in headers.get("Location", ""), "code issued")
    check(json.loads(body)["error"] == "invalid_request",
          "error %s" % body)


def d19_wrong_redirect_at_token():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    code = get_code(broker, user["id"], ["openid", "read"])
    _h, body, status = exchange(
        broker, code, redirect="http://127.0.0.1:18796/evil")
    check(status != 200, "wrong redirect accepted")
    check(json.loads(body)["error"] == "invalid_request",
          "error %s" % body)


def d20_wrong_grant_type():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    code = get_code(broker, user["id"], ["openid", "read"])
    _h, body, status = exchange(broker, code, grant="client_credentials")
    check(status != 200, "wrong grant accepted")
    check(json.loads(body)["error"] == "unsupported_grant_type",
          "error %s" % body)


def d21_refresh_grant_refused():
    broker = fresh_broker()
    body = urllib.parse.urlencode({
        "grant_type": "refresh_token", "refresh_token": "x",
        "client_id": "broker-demo-client",
        "client_secret": "demo-secret"})
    _h, tbody, status = broker.oidc.token(
        BASE_URL + "/token", "POST", body,
        {"Content-Type": "application/x-www-form-urlencoded"})
    check(status != 200, "refresh grant accepted: %s" % tbody)


def d22_implicit_flow_refused():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    headers, _body, _status = authorize_code(
        broker, user["id"], ["openid", "read"], response_type="token")
    location = headers.get("Location", "")
    check("code=" not in location, "code issued for implicit flow")
    check("error=unsupported_response_type" in location,
          "location %s" % location)


def d23_unknown_scope_refused():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    headers, _body, _status = authorize_code(
        broker, user["id"], ["openid", "teleport"])
    location = headers.get("Location", "")
    check("code=" not in location, "code issued for unknown scope")
    check("error=invalid_scope" in location, "location %s" % location)


def d24_no_openid_no_id_token():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    code = get_code(broker, user["id"], ["read"])
    _h, body, status = exchange(broker, code)
    check(status == 200, "token status %s" % status)
    parsed = json.loads(body)
    check("id_token" not in parsed, "id_token minted without openid")
    # Note: oauthlib still puts a refresh_token string in the
    # response. It is never honoured: the refresh grant is refused
    # (see D21). That wart is recorded in the adoption report, not
    # frozen as a pass condition here.


def d25_expired_code_refused():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    code = get_code(broker, user["id"], ["openid", "read"])
    broker.oidc.codes[code]["expires_at"] = int(time.time()) - 1
    _h, body, status = exchange(broker, code)
    check(status != 200, "expired code accepted")
    check(json.loads(body)["error"] == "invalid_grant",
          "error %s" % body)


def d26_authorize_without_session_redirects():
    with http_broker() as (_broker, base_url):
        client = HttpClient(base_url)
        status, _body, resp = client.request(
            "GET", "/authorize?response_type=code"
            "&client_id=broker-demo-client&redirect_uri="
            + urllib.parse.quote(base_url + "/callback")
            + "&scope=openid%20read&state=s")
        check(status == 302, "status %s" % status)
        check(resp.headers.get("Location", "").startswith("/login"),
              "location %s" % resp.headers.get("Location"))


def d27_wrong_password_login_fails():
    with http_broker() as (_broker, base_url):
        client = HttpClient(base_url)
        status, _body, _resp = client.request("POST", "/login", {
            "username": "alice", "password": "wrong-pass",
            "next": "/authorize"})
        check(status == 401, "status %s" % status)


def d28_deactivated_user_cannot_exchange():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    code = get_code(broker, user["id"], ["openid", "read"])
    broker.users.deactivate("u-alice")
    _h, body, status = exchange(broker, code)
    check(status != 200, "deactivated user exchanged a code")
    check("user_inactive" in body or "server_error" in body,
          "body %s" % body)


def d29_state_round_trips():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    uri = ("%s/authorize?response_type=code&client_id=broker-demo-client"
           "&redirect_uri=%s&scope=openid%%20read&state=xyz-state"
           % (BASE_URL, urllib.parse.quote(BASE_URL + "/callback")))
    headers, _body, status = broker.oidc.authorize(uri, user["id"])
    check(status == 302, "status %s" % status)
    query = urllib.parse.parse_qs(
        urllib.parse.urlparse(headers.get("Location", "")).query)
    check(query.get("state", [None])[0] == "xyz-state",
          "state %s" % query)


def d30_basic_auth_at_token():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    code = get_code(broker, user["id"], ["openid", "read"])
    basic = base64.b64encode(
        b"broker-demo-client:demo-secret").decode("ascii")
    body = urllib.parse.urlencode({
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": BASE_URL + "/callback"})
    _h, tbody, status = broker.oidc.token(
        BASE_URL + "/token", "POST", body,
        {"Content-Type": "application/x-www-form-urlencoded",
         "Authorization": "Basic " + basic})
    check(status == 200, "basic auth failed %s %s" % (status, tbody))


def d31_direct_mint_lifetime():
    broker = fresh_broker()
    user = broker.users.get_by_username("alice")
    _token, claims = broker.jwt.mint(user, ["read"])
    check(claims["exp"] - claims["iat"] == 300, "lifetime %s"
          % (claims["exp"] - claims["iat"]))


def d32_id_token_claims():
    broker = fresh_broker()
    user = broker.users.get_by_username("alice")
    token = broker.jwt.mint_id_token(user, "broker-demo-client")
    claims = pyjwt.decode(token, broker.jwt.public_key_pem,
                          algorithms=["RS256"], issuer=BASE_URL,
                          audience="broker-demo-client")
    check(claims["sub"] == "u-alice", "sub")
    check(claims["aud"] == "broker-demo-client", "aud")
    check(claims["email"] == "alice@acme.example", "email")
    check(claims["exp"] - claims["iat"] == 300, "lifetime")


def d33_wrong_audience_rejected():
    broker = fresh_broker()
    token = mint_for(broker, "alice", ["read"])
    other = broker.jwt
    saved = other.audience
    other.audience = "someone-else"
    try:
        expect_code(lambda: other.verify(token), "bad_audience")
    finally:
        other.audience = saved


def d34_wrong_issuer_rejected():
    from broker.jwt_service import JwtService
    broker = fresh_broker()
    token = mint_for(broker, "alice", ["read"])
    # Same signing key, different issuer: the signature verifies, so
    # the issuer check is the one that fires. (A different key fails
    # on the signature first; see D38.)
    other = JwtService(broker.jwt.private_key, broker.jwt.public_key_pem,
                       issuer="http://127.0.0.1:18797")
    expect_code(lambda: other.verify(token), "bad_issuer")


def d35_garbage_token_rejected():
    broker = fresh_broker()
    expect_code(lambda: broker.jwt.verify("not-a-token"), "malformed_token")


def d36_tampered_signature_rejected():
    broker = fresh_broker()
    token = mint_for(broker, "alice", ["read"])
    head, payload, sig = token.split(".")
    tampered = sig[:-2] + ("AA" if sig[-2:] != "AA" else "BB")
    expect_code(lambda: broker.jwt.verify(head + "." + payload + "." + tampered),
                "bad_signature")


def d37_unknown_scope_in_token():
    broker = fresh_broker()
    user = broker.users.get_by_username("alice")
    token, _ = broker.jwt.mint(user, ["read", "teleport"])
    expect_code(lambda: broker.jwt.verify(token), "bad_scope")


def d38_cross_broker_token_rejected():
    broker_a = fresh_broker()
    broker_b = fresh_broker()
    token = mint_for(broker_b, "alice", ["read"])
    expect_code(lambda: broker_a.jwt.verify(token), "bad_signature")


def d39_revoke_unknown_jti_noop():
    broker = fresh_broker()
    token = mint_for(broker, "alice", ["read"])
    broker.jwt.revoke_token("no-such-jti")
    claims = broker.jwt.verify(token)
    check(claims["sub"] == "u-alice", "live token broke")


def d40_user_revocation_is_scoped():
    broker = fresh_broker()
    token_alice = mint_for(broker, "alice", ["read"])
    token_bob = mint_for(broker, "bob", ["read", "write"])
    broker.jwt.revoke_user("u-alice")
    expect_code(lambda: broker.jwt.verify(token_alice), "token_revoked")
    check(broker.jwt.verify(token_bob)["sub"] == "u-bob",
          "bob token broke")


def d41_mint_after_revocation_verifies():
    broker = fresh_broker()
    broker.jwt.revoke_user("u-alice", now=int(time.time()) - 10)
    token, _ = broker.jwt.mint(broker.users.get_by_username("alice"),
                               ["read"])
    claims = broker.jwt.verify(token)
    check(claims["sub"] == "u-alice", "fresh mint rejected")


def d42_duplicate_scopes_dedupe():
    broker = fresh_broker()
    user = broker.users.get_by_username("alice")
    _token, claims = broker.jwt.mint(user, ["read", "read", "write"])
    check(claims["scope"] == "read write", "scope %r" % claims["scope"])


def d43_empty_scopes_mint_verifies():
    broker = fresh_broker()
    user = broker.users.get_by_username("alice")
    token, _claims = broker.jwt.mint(user, [])
    back = broker.jwt.verify(token)
    check(back["scope"] == "", "scope %r" % back["scope"])


def d44_tools_claim_preserved():
    broker = fresh_broker()
    user = broker.users.get_by_username("bob")
    token, _ = broker.jwt.mint(user, ["read", "write"],
                               tools=["records_write", "records_read"])
    claims = broker.jwt.verify(token)
    check(claims["tools"] == ["records_read", "records_write"],
          "tools %s" % claims.get("tools"))


def d45_token_carries_tenant_and_roles():
    broker = fresh_broker()
    user = broker.users.get_by_username("alice")
    token, claims = broker.jwt.mint(user, ["read"])
    check(claims["tenant"] == "acme", "tenant")
    check(claims["roles"] == ["analyst"], "roles")
    check(claims["sub"] == "u-alice", "sub")
    check(claims["username"] == "alice", "username")
    back = broker.jwt.verify(token)
    check(back["tenant"] == "acme" and back["roles"] == ["analyst"],
          "verified claims lost tenant/roles")


def d46_role_scope_table():
    check(scopes_for_roles(["analyst"]) == frozenset(["read"]), "analyst")
    check(scopes_for_roles(["operator"]) == frozenset(["read", "write"]),
          "operator")
    check(scopes_for_roles(["admin"])
          == frozenset(["read", "write", "admin"]), "admin")


def d47_unknown_and_empty_roles():
    check(scopes_for_roles(["superuser"]) == frozenset(), "superuser")
    check(scopes_for_roles([]) == frozenset(), "empty list")
    check(scopes_for_roles(None) == frozenset(), "None")


def d48_admin_implies():
    check(scope_implies({"admin"}, "read"), "admin->read")
    check(scope_implies({"admin"}, "write"), "admin->write")
    check(scope_implies({"admin"}, "admin"), "admin->admin")
    check(not scope_implies({"read"}, "write"), "read->write")
    check(not scope_implies({"read", "write"}, "admin"), "read+write->admin")


def d49_can_call_matrix():
    check(can_call(["read"], "records_read"), "read->read")
    check(not can_call(["read"], "records_write"), "read->write")
    check(can_call(["admin"], "users_admin"), "admin->admin tool")
    check(can_call(["admin"], "records_write"), "admin->write")
    check(not can_call(["admin"], "drop_database"), "admin->unknown tool")
    check(not can_call(["read"], "drop_database"), "read->unknown tool")


def d50_scope_downgrade_table():
    check(intersect_requested(["analyst"], ["admin"]) == frozenset(),
          "analyst+admin")
    check(intersect_requested(["admin"], ["read"]) == frozenset(["read"]),
          "admin+read")
    check(intersect_requested(["operator"], ["admin"]) == frozenset(),
          "operator asking only for admin gets nothing")
    check(intersect_requested(["operator"], ["read", "write", "admin"])
          == frozenset(["read", "write"]),
          "operator+read+write+admin drops admin, keeps read+write")
    check(intersect_requested(["admin"], ["read", "write", "admin"])
          == frozenset(["read", "write", "admin"]), "admin+all")
    check(intersect_requested(["analyst"], ["read", "write"])
          == frozenset(["read"]), "analyst+read+write")


def d51_carol_downgrade_globex():
    broker = fresh_broker()
    result = mint_via_oidc(broker, "carol", "carol-pass",
                           ["openid", "profile", "read", "write", "admin"])
    claims = decode_access(broker, result["access_token"])
    check(claims["scope"] == "read", "carol scope %r" % claims["scope"])
    check(claims["tenant"] == "globex", "carol tenant")


def d52_operator_writes_and_reads_back():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    token = mint_for(broker, "bob", ["read", "write"])
    ok, payload = gateway.call("records_write", token,
                               {"content": "Bob note"})
    check(ok, "write failed: %s" % payload)
    ok, payload = gateway.call("records_read", token)
    check(ok and len(payload["rows"]) == 4, "rows %s" % payload)


def d53_admin_token_reaches_admin_tool():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    token = mint_for(broker, "dave", ["read", "write", "admin"])
    ok, payload = gateway.call("users_admin", token)
    check(ok, "admin tool failed: %s" % payload)


def d54_operator_cannot_reach_admin_tool():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    token = mint_for(broker, "bob", ["read", "write"])
    ok, payload = gateway.call("users_admin", token)
    check(not ok and payload["code"] == -32001,
          "operator reached admin tool: %s" % payload)


def d55_no_token_refused():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    ok, payload = gateway.call("records_read", "garbage")
    check(not ok and payload["code"] == -32003, "garbage passed: %s" % payload)
    ok, payload = gateway.call("records_read", None)
    check(not ok and payload["code"] == -32003, "None passed: %s" % payload)


def d56_tools_claim_blocks_unlisted():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    user = broker.users.get_by_username("bob")
    token, _ = broker.jwt.mint(user, ["read", "write"],
                               tools=["records_read"])
    ok, payload = gateway.call("records_write", token,
                               {"content": "blocked by claim"})
    check(not ok and payload["code"] == -32001,
          "unlisted tool passed: %s" % payload)


def d57_revoked_token_refused_at_gateway():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    user = broker.users.get_by_username("alice")
    token, claims = broker.jwt.mint(user, ["read"])
    broker.jwt.revoke_token(claims["jti"])
    ok, payload = gateway.call("records_read", token)
    check(not ok, "revoked token passed: %s" % payload)


def d58_denials_are_audited():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    token = mint_for(broker, "alice", ["read"])
    gateway.call("records_write", token, {"content": "x"})
    events = [e["event"] for e in broker.audit.entries]
    check("tool_denied" in events, "no tool_denied event: %s" % events)


def d59_globex_token_sees_only_globex():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    token = mint_for(broker, "carol", ["read"])
    ok, payload = gateway.call("records_read", token)
    check(ok and len(payload["rows"]) == 2, "rows %s" % payload)
    check(all(r["tenant"] == "globex" for r in payload["rows"]),
          "acme leak")


def d60_admin_tools_claim_blocks_admin_tool():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    user = broker.users.get_by_username("dave")
    token, _ = broker.jwt.mint(user, ["read", "write", "admin"],
                               tools=["records_read"])
    ok, payload = gateway.call("users_admin", token)
    check(not ok and payload["code"] == -32001,
          "admin tool passed on read-only claim: %s" % payload)


def d61_write_with_matching_tenant_arg():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    token = mint_for(broker, "bob", ["read", "write"])
    ok, payload = gateway.call("records_write", token,
                               {"content": "x", "tenant": "acme"})
    check(ok and payload["tenant"] == "acme",
          "matching tenant write failed: %s" % payload)


def d62_read_without_tenant_arg():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    token = mint_for(broker, "alice", ["read"])
    ok, payload = gateway.call("records_read", token, {})
    check(ok and len(payload["rows"]) == 3, "rows %s" % payload)
    check(payload["tenant"] == "acme", "tenant %s" % payload)


def d63_sqlite_globex():
    store = SqliteRlsStore()
    rows = store.query("globex")
    check(len(rows) == 2, "rows %d" % len(rows))
    check(all(r["tenant"] == "globex" for r in rows), "acme leak")


def d64_sqlite_insert_lands_in_caller_tenant():
    store = SqliteRlsStore()
    row_id = store.insert("acme", "alice", "Acme new note")
    check(isinstance(row_id, int), "row id %r" % row_id)
    check(len(store.query("acme")) == 4, "acme rows")
    check(len(store.query("globex")) == 2, "globex rows changed")


def d65_sqlite_unknown_tenant_refused():
    store = SqliteRlsStore()
    try:
        store.query("no-such-tenant")
    except ValueError:
        return
    raise AssertionError("unknown tenant query passed")


def d66_sqlite_bad_tenant_name_refused():
    store = SqliteRlsStore()
    for bad in ("acme'; DROP TABLE records;--", "acme globex", "acme/*"):
        try:
            store.query(bad)
        except ValueError:
            continue
        raise AssertionError("bad tenant %r passed" % bad)


def d67_sqlite_seed_counts():
    store = SqliteRlsStore()
    check(store.count_all() == 5, "count %d" % store.count_all())


def d68_postgres_globex():
    pg_setup()
    rows = pg.query_as("globex")
    check(len(rows) == 2, "rows %d" % len(rows))
    check(all(r["tenant"] == "globex" for r in rows), "acme leak")


def d69_postgres_no_tenant_sees_zero():
    pg_setup()
    result = pg.psql_app("SELECT COUNT(*) FROM records;")
    check(result.returncode == 0, "count failed: %s" % result.stderr)
    count = None
    for line in result.stdout.splitlines():
        if line.strip().isdigit():
            count = int(line.strip())
    check(count == 0, "no-tenant count %s" % count)


def d70_postgres_same_tenant_insert():
    pg_setup()
    ok, stderr = pg.insert_as("acme", "alice", "Acme extra row")
    check(ok, "same-tenant insert failed: %s" % stderr)
    check(len(pg.query_as("acme")) == 4, "acme rows after insert")
    pg.psql("SET app.tenant = 'acme'; "
            "DELETE FROM records WHERE content = 'Acme extra row';")
    check(len(pg.query_as("acme")) == 3, "cleanup failed")


# =====================================================================
# Holdout cases H1-H30 (written for v2, never used to tune the code)
# =====================================================================

def h01_bob_oidc_flow():
    broker = fresh_broker()
    result = mint_via_oidc(broker, "bob", "bob-pass",
                           ["openid", "profile", "read", "write"])
    check(result["token_type"] == "Bearer", "token_type")
    check(result["expires_in"] == 300, "expires_in")
    claims = decode_access(broker, result["access_token"])
    check(claims["sub"] == "u-bob", "sub")
    check(set(claims["scope"].split()) == {"read", "write"}, "scope")
    id_token = pyjwt.decode(result["id_token"], broker.jwt.public_key_pem,
                            algorithms=["RS256"], issuer=BASE_URL,
                            audience="broker-demo-client")
    check(id_token["sub"] == "u-bob", "id sub")


def h02_carol_oidc_flow():
    broker = fresh_broker()
    result = mint_via_oidc(broker, "carol", "carol-pass",
                           ["openid", "profile", "read"])
    claims = decode_access(broker, result["access_token"])
    check(claims["tenant"] == "globex", "tenant")
    check(claims["scope"] == "read", "scope")
    profile = broker.oidc.userinfo(result["access_token"])
    check(profile["preferred_username"] == "carol", "userinfo")


def h03_dave_oidc_admin_flow():
    broker = fresh_broker()
    result = mint_via_oidc(broker, "dave", "dave-pass",
                           ["openid", "profile", "read", "write", "admin"])
    claims = decode_access(broker, result["access_token"])
    check(set(claims["scope"].split()) == {"read", "write", "admin"},
          "scope %r" % claims["scope"])
    check(claims["tools"] == ["records_read", "records_write",
                              "users_admin"], "tools %s" % claims.get("tools"))


def h04_openid_profile_only_empty_scope():
    broker = fresh_broker()
    result = mint_via_oidc(broker, "alice", "alice-pass",
                           ["openid", "profile"])
    check(result.get("scope", None) == "", "scope %r" % result.get("scope"))
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    ok, payload = gateway.call("records_read", result["access_token"])
    check(not ok and payload["code"] == -32001,
          "empty-scope token read: %s" % payload)


def h05_token_exchange_missing_code():
    broker = fresh_broker()
    body = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "redirect_uri": BASE_URL + "/callback",
        "client_id": "broker-demo-client",
        "client_secret": "demo-secret"})
    _h, tbody, status = broker.oidc.token(
        BASE_URL + "/token", "POST", body,
        {"Content-Type": "application/x-www-form-urlencoded"})
    check(status != 200, "missing code accepted")
    check(json.loads(tbody)["error"] == "invalid_request",
          "error %s" % tbody)


def h06_token_exchange_missing_secret():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    code = get_code(broker, user["id"], ["openid", "read"])
    body = urllib.parse.urlencode({
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": BASE_URL + "/callback",
        "client_id": "broker-demo-client"})
    _h, tbody, status = broker.oidc.token(
        BASE_URL + "/token", "POST", body,
        {"Content-Type": "application/x-www-form-urlencoded"})
    check(status != 200, "missing secret accepted")
    check(json.loads(tbody)["error"] == "invalid_client",
          "error %s" % tbody)


def h07_authorize_missing_client_id():
    broker = fresh_broker()
    user = broker.users.authenticate("alice", "alice-pass")
    uri = ("%s/authorize?response_type=code&redirect_uri=%s"
           "&scope=openid%%20read&state=s"
           % (BASE_URL, urllib.parse.quote(BASE_URL + "/callback")))
    headers, body, _status = broker.oidc.authorize(uri, user["id"])
    check("code=" not in headers.get("Location", ""),
          "code issued without client_id")
    check(body and "invalid_request" in body, "body %s" % body)


def h08_userinfo_expired_token():
    broker = fresh_broker()
    user = broker.users.get_by_username("alice")
    token, _ = broker.jwt.mint(user, ["read"], now=1000000)
    expect_code(lambda: broker.oidc.userinfo(token), "token_expired")


def h09_userinfo_revoked_token():
    broker = fresh_broker()
    user = broker.users.get_by_username("alice")
    token, claims = broker.jwt.mint(user, ["read"])
    broker.jwt.revoke_token(claims["jti"])
    expect_code(lambda: broker.oidc.userinfo(token), "token_revoked")


def h10_revoke_endpoint_over_http():
    with http_broker() as (_broker, base_url):
        client = HttpClient(base_url)
        check(client.login("alice", "alice-pass") == 302, "login failed")
        token = client.oidc_token(["openid", "profile", "read"])
        status, body, _resp = client.request(
            "POST", "/revoke", None,
            {"Authorization": "Bearer " + token["access_token"]})
        check(status == 200, "revoke status %s body %s" % (status, body))
        check(json.loads(body).get("revoked") is True, "body %s" % body)
        expect_code(lambda: _broker.jwt.verify(token["access_token"]),
                    "token_revoked")


def h11_scim_create_globex_login_works():
    broker = fresh_broker()
    created = broker.scim.create({
        "userName": "hank2", "password": "hank2-pass",
        "name": {"formatted": "Hank Two"},
        "emails": [{"value": "hank2@globex.example"}],
        "tenant": "globex", "roles": ["operator"]}, is_admin=True)
    check(created["tenant"] == "globex", "tenant")
    user = broker.users.authenticate("hank2", "hank2-pass")
    check(user is not None, "new user cannot log in")
    result = mint_via_oidc(broker, "hank2", "hank2-pass",
                           ["openid", "profile", "read", "write"])
    claims = decode_access(broker, result["access_token"])
    check(claims["tenant"] == "globex", "token tenant")
    check(set(claims["scope"].split()) == {"read", "write"}, "scope")


def h12_scim_create_missing_email():
    broker = fresh_broker()
    expect_code(lambda: broker.scim.create({
        "userName": "noemail", "password": "x-pass",
        "name": {"formatted": "No Email"},
        "tenant": "acme", "roles": ["analyst"]}, is_admin=True),
        "invalid_scim")


def h13_scim_patch_roles_changes_mint():
    broker = fresh_broker()
    created = broker.scim.create({
        "userName": "probe1", "password": "probe1-pass",
        "name": {"formatted": "Probe One"},
        "emails": [{"value": "probe1@acme.example"}],
        "tenant": "acme", "roles": ["analyst"]}, is_admin=True)
    broker.scim.patch(created["id"], [
        {"op": "replace", "path": "roles", "value": ["admin"]}],
        is_admin=True)
    result = mint_via_oidc(broker, "probe1", "probe1-pass",
                           ["openid", "profile", "read", "write", "admin"])
    claims = decode_access(broker, result["access_token"])
    check(set(claims["scope"].split()) == {"read", "write", "admin"},
          "scope %r" % claims["scope"])


def h14_scim_patch_tenant_changes_token():
    broker = fresh_broker()
    created = broker.scim.create({
        "userName": "probe2", "password": "probe2-pass",
        "name": {"formatted": "Probe Two"},
        "emails": [{"value": "probe2@acme.example"}],
        "tenant": "acme", "roles": ["analyst"]}, is_admin=True)
    broker.scim.patch(created["id"], [
        {"op": "replace", "path": "tenant", "value": "globex"}],
        is_admin=True)
    result = mint_via_oidc(broker, "probe2", "probe2-pass",
                           ["openid", "profile", "read"])
    claims = decode_access(broker, result["access_token"])
    check(claims["tenant"] == "globex", "tenant %s" % claims["tenant"])


def h15_scim_patch_non_replace_ignored():
    broker = fresh_broker()
    created = broker.scim.create({
        "userName": "probe3", "password": "probe3-pass",
        "name": {"formatted": "Probe Three"},
        "emails": [{"value": "probe3@acme.example"}],
        "tenant": "acme", "roles": ["analyst"]}, is_admin=True)
    updated = broker.scim.patch(created["id"], [
        {"op": "add", "path": "name.formatted", "value": "Should Not Apply"}],
        is_admin=True)
    check(updated["name"]["formatted"] == "Probe Three",
          "add op applied: %s" % updated["name"])


def h16_scim_get_unknown_user():
    broker = fresh_broker()
    expect_code(lambda: broker.scim.get("u-nope", is_admin=True),
                "not_found")


def h17_scim_list_filter_unknown():
    broker = fresh_broker()
    result = broker.scim.list_users(is_admin=True,
                                    filter_username="nobody-here")
    check(result["totalResults"] == 0, "total %s" % result)
    check(result["Resources"] == [], "resources %s" % result["Resources"])


def h18_scim_non_admin_list_refused():
    broker = fresh_broker()
    expect_code(lambda: broker.scim.list_users(is_admin=False), "forbidden")


def h19_saml_for_bob():
    private, public_pem, _jwk = generate_keypair()
    idp = FixtureIdP(private)
    validator = SamlValidator(public_pem)
    user = {"id": "u-bob", "email": "bob@acme.example",
            "tenant": "acme", "roles": ["operator"],
            "display_name": "Bob Operator"}
    claims = validator.validate(idp.mint_assertion(user, now=NOW), now=NOW)
    check(claims["email"] == "bob@acme.example", "email")
    check(claims["tenant"] == "acme", "tenant")
    check(claims["roles"] == ["operator"], "roles")


def h20_saml_not_yet_valid():
    idp, validator, user = saml_setup()
    xml = idp.mint_assertion(user, now=NOW)
    expect_code(lambda: validator.validate(xml, now=NOW - 10),
                "not_yet_valid")


def h21_saml_signed_by_other_key():
    _idp, validator, user = saml_setup()
    other_private, _pub, _jwk = generate_keypair()
    other_idp = FixtureIdP(other_private)
    xml = other_idp.mint_assertion(user, now=NOW)
    expect_code(lambda: validator.validate(xml, now=NOW), "bad_signature")


def h22_saml_malformed_xml():
    _idp, validator, _user = saml_setup()
    expect_code(lambda: validator.validate("<not-xml", now=NOW),
                "malformed_assertion")


def h23_saml_wrong_issuer():
    _idp, validator, user = saml_setup()
    other_private, _pub, _jwk = generate_keypair()
    other_idp = FixtureIdP(other_private,
                           entity_id="https://idp.other.example")
    xml = other_idp.mint_assertion(user, now=NOW)
    expect_code(lambda: validator.validate(xml, now=NOW), "bad_issuer")


def h24_audit_five_events_chain():
    log = AuditLog()
    for event in ("token_minted", "tool_denied", "token_revoked",
                  "scim_create", "scim_deactivate"):
        log.record(event, "alice", {"n": event})
    ok, broken = log.verify()
    check(ok and broken is None, "chain broken")
    check([e["seq"] for e in log.entries] == [1, 2, 3, 4, 5], "seq")
    for prev_entry, entry in zip(log.entries, log.entries[1:]):
        check(entry["prev"] == prev_entry["hash"], "link broken")


def h25_audit_dropped_entry_breaks_chain():
    log = AuditLog()
    log.record("token_minted", "alice", {"jti": "abc"})
    log.record("tool_denied", "alice", {"tool": "records_write"})
    log.record("token_revoked", "alice", {"jti": "abc"})
    del log.entries[1]
    ok, broken = log.verify()
    check(not ok, "dropped entry not detected")
    check(broken is not None, "no broken seq reported")


def h26_audit_file_round_trip():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "audit.jsonl")
        log = AuditLog(path)
        log.record("token_minted", "alice", {"jti": "abc"})
        log.record("tool_denied", "alice", {"tool": "records_write"})
        log.record("token_revoked", "alice", {"jti": "abc"})
        reloaded = AuditLog(path)
        check(len(reloaded.entries) == 3, "entries %d"
              % len(reloaded.entries))
        ok, broken = reloaded.verify()
        check(ok and broken is None, "reloaded chain broken: %s" % broken)


def h27_gateway_globex_write_lands_in_globex():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    token = mint_for(broker, "carol", ["read", "write"])
    ok, payload = gateway.call("records_write", token,
                               {"content": "Globex note"})
    check(ok, "globex write failed: %s" % payload)
    ok, payload = gateway.call("records_read", token)
    check(ok and len(payload["rows"]) == 3, "globex rows %s" % payload)
    alice = mint_for(broker, "alice", ["read"])
    ok, payload = gateway.call("records_read", alice)
    check(ok and len(payload["rows"]) == 3, "acme rows changed")


def h28_gateway_admin_implies_write():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    token = mint_for(broker, "dave", ["read", "write", "admin"])
    ok, payload = gateway.call("records_write", token,
                               {"content": "Admin note"})
    check(ok, "admin write failed: %s" % payload)


def h29_gateway_mint_without_tools_claim():
    broker = fresh_broker()
    gateway = ToolGateway(broker.jwt, audit=broker.audit)
    user = broker.users.get_by_username("bob")
    token, claims = broker.jwt.mint(user, ["read", "write"])
    check("tools" not in claims, "tools claim present")
    ok, payload = gateway.call("records_write", token,
                               {"content": "H29 note"})
    check(ok, "write failed without tools claim: %s" % payload)


def h30_http_surface():
    with http_broker() as (_broker, base_url):
        client = HttpClient(base_url)
        status, body, _resp = client.request("GET", "/health")
        check(status == 200 and json.loads(body)["status"] == "ok",
              "health %s %s" % (status, body))
        status, body, _resp = client.request("GET", "/login")
        check(status == 200 and "Broker sign in" in body,
              "login form %s" % status)
        status, body, _resp = client.request("GET", "/no-such-route")
        check(status == 404, "unknown route %s" % status)
        status, body, _resp = client.request("GET", "/userinfo")
        check(status == 401, "userinfo without token %s" % status)


# =====================================================================
# Registry
# =====================================================================

DEV_CASES = [
    ("D1", "OIDC authorization code flow", d01_oidc_code_flow),
    ("D2", "Scope downgrade at mint", d02_scope_downgrade),
    ("D3", "Expired token rejected", d03_expired_token_rejected),
    ("D4", "Tampered token rejected", d04_tampered_token_rejected),
    ("D5", "Revocation", d05_revocation),
    ("D6", "Tool scope refusal", d06_tool_scope_refusal),
    ("D7", "Tenant isolation, SQLite", d07_tenant_isolation_sqlite),
    ("D8", "Tenant isolation, Postgres RLS", d08_tenant_isolation_postgres),
    ("D9", "Deny by default", d09_deny_by_default),
    ("D10", "SCIM lifecycle", d10_scim_lifecycle),
    ("D11", "SAML fixture assertion", d11_saml_assertion),
    ("D12", "Audit hash chain", d12_audit_hash_chain),
    ("D13", "Discovery document complete", d13_discovery_document),
    ("D14", "JWKS over HTTP", d14_jwks_over_http),
    ("D15", "Wrong client secret fails token", d15_wrong_client_secret),
    ("D16", "Code cannot be reused", d16_code_cannot_be_reused),
    ("D17", "Unknown client fails authorize", d17_unknown_client_fails_authorize),
    ("D18", "Wrong redirect URI at authorize", d18_wrong_redirect_at_authorize),
    ("D19", "Wrong redirect URI at token", d19_wrong_redirect_at_token),
    ("D20", "Wrong grant type refused", d20_wrong_grant_type),
    ("D21", "Refresh token grant refused", d21_refresh_grant_refused),
    ("D22", "Implicit flow refused", d22_implicit_flow_refused),
    ("D23", "Unknown scope refused", d23_unknown_scope_refused),
    ("D24", "No openid, no id token", d24_no_openid_no_id_token),
    ("D25", "Expired code refused", d25_expired_code_refused),
    ("D26", "Authorize without session redirects", d26_authorize_without_session_redirects),
    ("D27", "Wrong password login fails", d27_wrong_password_login_fails),
    ("D28", "Deactivated user cannot exchange", d28_deactivated_user_cannot_exchange),
    ("D29", "State round-trips", d29_state_round_trips),
    ("D30", "Basic auth at token endpoint", d30_basic_auth_at_token),
    ("D31", "Direct mint lifetime 300", d31_direct_mint_lifetime),
    ("D32", "Id token claims", d32_id_token_claims),
    ("D33", "Wrong audience rejected", d33_wrong_audience_rejected),
    ("D34", "Wrong issuer rejected", d34_wrong_issuer_rejected),
    ("D35", "Garbage token rejected", d35_garbage_token_rejected),
    ("D36", "Tampered signature rejected", d36_tampered_signature_rejected),
    ("D37", "Unknown scope in token", d37_unknown_scope_in_token),
    ("D38", "Cross-broker token rejected", d38_cross_broker_token_rejected),
    ("D39", "Revoking unknown jti is a no-op", d39_revoke_unknown_jti_noop),
    ("D40", "User revocation is scoped", d40_user_revocation_is_scoped),
    ("D41", "Mint after revocation verifies", d41_mint_after_revocation_verifies),
    ("D42", "Duplicate scopes dedupe", d42_duplicate_scopes_dedupe),
    ("D43", "Empty scopes mint verifies", d43_empty_scopes_mint_verifies),
    ("D44", "Tools claim preserved", d44_tools_claim_preserved),
    ("D45", "Token carries tenant and roles", d45_token_carries_tenant_and_roles),
    ("D46", "Role scope table", d46_role_scope_table),
    ("D47", "Unknown and empty roles", d47_unknown_and_empty_roles),
    ("D48", "Admin implies read and write", d48_admin_implies),
    ("D49", "can_call matrix", d49_can_call_matrix),
    ("D50", "Scope downgrade table", d50_scope_downgrade_table),
    ("D51", "Carol downgrade, globex", d51_carol_downgrade_globex),
    ("D52", "Operator writes and reads back", d52_operator_writes_and_reads_back),
    ("D53", "Admin token reaches admin tool", d53_admin_token_reaches_admin_tool),
    ("D54", "Operator cannot reach admin tool", d54_operator_cannot_reach_admin_tool),
    ("D55", "No token refused", d55_no_token_refused),
    ("D56", "Tools claim blocks unlisted tool", d56_tools_claim_blocks_unlisted),
    ("D57", "Revoked token refused at gateway", d57_revoked_token_refused_at_gateway),
    ("D58", "Denials are audited", d58_denials_are_audited),
    ("D59", "Globex token sees only globex", d59_globex_token_sees_only_globex),
    ("D60", "Admin tools claim blocks admin tool", d60_admin_tools_claim_blocks_admin_tool),
    ("D61", "Write with matching tenant arg", d61_write_with_matching_tenant_arg),
    ("D62", "Read without tenant arg", d62_read_without_tenant_arg),
    ("D63", "SQLite globex rows", d63_sqlite_globex),
    ("D64", "SQLite insert lands in caller tenant", d64_sqlite_insert_lands_in_caller_tenant),
    ("D65", "SQLite unknown tenant refused", d65_sqlite_unknown_tenant_refused),
    ("D66", "SQLite bad tenant name refused", d66_sqlite_bad_tenant_name_refused),
    ("D67", "SQLite seed counts", d67_sqlite_seed_counts),
    ("D68", "Postgres globex rows", d68_postgres_globex),
    ("D69", "Postgres no-tenant sees zero", d69_postgres_no_tenant_sees_zero),
    ("D70", "Postgres same-tenant insert", d70_postgres_same_tenant_insert),
]

HOLDOUT_CASES = [
    ("H1", "Bob OIDC full flow", h01_bob_oidc_flow),
    ("H2", "Carol OIDC flow", h02_carol_oidc_flow),
    ("H3", "Dave OIDC admin flow", h03_dave_oidc_admin_flow),
    ("H4", "Openid+profile only, empty scope", h04_openid_profile_only_empty_scope),
    ("H5", "Token exchange missing code", h05_token_exchange_missing_code),
    ("H6", "Token exchange missing secret", h06_token_exchange_missing_secret),
    ("H7", "Authorize missing client_id", h07_authorize_missing_client_id),
    ("H8", "Userinfo with expired token", h08_userinfo_expired_token),
    ("H9", "Userinfo with revoked token", h09_userinfo_revoked_token),
    ("H10", "Revoke endpoint over HTTP", h10_revoke_endpoint_over_http),
    ("H11", "SCIM create globex, login works", h11_scim_create_globex_login_works),
    ("H12", "SCIM create missing email", h12_scim_create_missing_email),
    ("H13", "SCIM patch roles changes mint", h13_scim_patch_roles_changes_mint),
    ("H14", "SCIM patch tenant changes token", h14_scim_patch_tenant_changes_token),
    ("H15", "SCIM patch non-replace ignored", h15_scim_patch_non_replace_ignored),
    ("H16", "SCIM get unknown user", h16_scim_get_unknown_user),
    ("H17", "SCIM list filter unknown", h17_scim_list_filter_unknown),
    ("H18", "SCIM non-admin list refused", h18_scim_non_admin_list_refused),
    ("H19", "SAML for bob", h19_saml_for_bob),
    ("H20", "SAML not yet valid", h20_saml_not_yet_valid),
    ("H21", "SAML signed by other key", h21_saml_signed_by_other_key),
    ("H22", "SAML malformed XML", h22_saml_malformed_xml),
    ("H23", "SAML wrong issuer", h23_saml_wrong_issuer),
    ("H24", "Audit five events chain", h24_audit_five_events_chain),
    ("H25", "Audit dropped entry breaks chain", h25_audit_dropped_entry_breaks_chain),
    ("H26", "Audit file round-trip", h26_audit_file_round_trip),
    ("H27", "Gateway globex write lands in globex", h27_gateway_globex_write_lands_in_globex),
    ("H28", "Gateway admin implies write", h28_gateway_admin_implies_write),
    ("H29", "Gateway mint without tools claim", h29_gateway_mint_without_tools_claim),
    ("H30", "HTTP surface", h30_http_surface),
]
