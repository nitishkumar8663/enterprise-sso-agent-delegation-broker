"""End-to-end demo: the broker over real HTTP on loopback.

Runs the server in a thread on port 18796 (or BROKER_DEMO_PORT when
set: port 18796 is held on this box by the live p4-memory service,
so the adoption run uses 18798), then walks the whole
story as a client would: OIDC login for alice and bob, a refused
write, a permitted write, Postgres row security, SCIM provisioning,
fixture SAML validation, and the audit chain. Every step prints a
pass line or stops with an error. Run from the project root:

    python -m demo.demo
"""

import http.cookiejar
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, __file__.rsplit("/", 2)[0])

from broker import pg
from broker.audit import AuditLog
from broker.keys import generate_keypair
from broker.saml import FixtureIdP, SamlValidator
from broker.server import Broker, make_handler
from broker.sqlite_rls import SqliteRlsStore
from broker.tools import ToolGateway

PORT = int(os.environ.get("BROKER_DEMO_PORT", "18796"))
BASE = "http://127.0.0.1:%d" % PORT
PASSED = []


def check(step, condition, detail=""):
    if not condition:
        raise SystemExit("DEMO FAIL: %s %s" % (step, detail))
    line = "PASS: %s" % step
    if detail:
        line += " (%s)" % detail
    print(line, flush=True)
    PASSED.append(step)


class Client:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers,
                                 newurl):
                return None

        self.opener = urllib.request.build_opener(
            NoRedirect(), urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, method, path, body=None, headers=None):
        url = BASE + path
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
        if status != 302:
            raise SystemExit("DEMO FAIL: login %s status %s"
                             % (username, status))

    def oidc_token(self, scopes):
        scope = urllib.parse.quote(" ".join(scopes))
        redirect = urllib.parse.quote(BASE + "/callback")
        path = ("/authorize?response_type=code"
                "&client_id=broker-demo-client"
                "&redirect_uri=%s&scope=%s&state=demo"
                % (redirect, scope))
        status, _body, resp = self.request("GET", path)
        if status != 302:
            raise SystemExit("DEMO FAIL: authorize status %s" % status)
        location = resp.headers.get("Location", "")
        code = urllib.parse.parse_qs(
            urllib.parse.urlparse(location).query)["code"][0]
        status, body, _resp = self.request("POST", "/token", {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": BASE + "/callback",
            "client_id": "broker-demo-client",
            "client_secret": "demo-secret",
        })
        if status != 200:
            raise SystemExit("DEMO FAIL: token status %s body %s"
                             % (status, body))
        return json.loads(body)


def main():
    broker = Broker(base_url=BASE)
    server = ThreadingHTTPServer(("127.0.0.1", PORT),
                                 make_handler(broker))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = Client()
    try:
        status, body, _ = client.request("GET", "/health")
        check("1 health endpoint answers", status == 200, body.strip())
        status, body, _ = client.request(
            "GET", "/.well-known/openid-configuration")
        disc = json.loads(body)
        check("2 discovery lists authorize and token endpoints",
              "authorization_endpoint" in disc
              and "token_endpoint" in disc)

        t0 = time.time()
        client.login("alice", "alice-pass")
        alice = client.oidc_token(
            ["openid", "profile", "read", "write"])
        mint_ms = (time.time() - t0) * 1000
        check("3 alice logs in through OIDC and gets a token",
              alice["token_type"] == "Bearer"
              and alice["expires_in"] == 300,
              "scope granted: %s" % alice["scope"])
        check("4 alice asked for write, token carries read only",
              alice["scope"] == "read")
        status, body, _ = client.request(
            "GET", "/userinfo",
            headers={"Authorization":
                     "Bearer " + alice["access_token"]})
        profile = json.loads(body)
        check("5 userinfo returns alice profile",
              profile["preferred_username"] == "alice"
              and profile["tenant"] == "acme")

        gateway = ToolGateway(broker.jwt, store=SqliteRlsStore(),
                              audit=broker.audit)
        ok, payload = gateway.call("records_read",
                                   alice["access_token"])
        check("6 alice reads 3 acme rows, 0 globex rows",
              ok and len(payload["rows"]) == 3
              and all(r["tenant"] == "acme"
                      for r in payload["rows"]))
        ok, payload = gateway.call(
            "records_write", alice["access_token"],
            {"content": "should not land"})
        check("7 alice write refused with insufficient scope",
              not ok and payload["code"] == -32001)

        client.login("bob", "bob-pass")
        bob = client.oidc_token(["openid", "profile", "read", "write"])
        check("8 bob keeps read and write",
              set(bob["scope"].split()) == {"read", "write"})
        ok, payload = gateway.call(
            "records_write", bob["access_token"],
            {"content": "Bob demo note"})
        check("9 bob writes a row",
              ok and payload["tenant"] == "acme")
        ok, payload = gateway.call("records_read", bob["access_token"])
        check("10 bob reads back 4 acme rows",
              ok and len(payload["rows"]) == 4)

        if not pg.docker_available() or not pg.ensure_container():
            raise SystemExit("DEMO FAIL: Postgres container unavailable")
        pg.setup_schema()
        rows = pg.query_as("acme")
        check("11 Postgres RLS: acme sees 3 rows, 0 globex rows",
              len(rows) == 3
              and all(r["tenant"] == "acme" for r in rows))
        ok_insert, stderr = pg.insert_as_other_tenant(
            "acme", "globex", "alice", "planted row")
        check("12 Postgres RLS refuses a cross-tenant insert",
              not ok_insert
              and "row-level security" in stderr)
        rows = pg.query_as("globex")
        check("13 Postgres RLS: globex still sees its own 2 rows",
              len(rows) == 2)

        client.login("dave", "dave-pass")
        dave = client.oidc_token(
            ["openid", "profile", "read", "write", "admin"])
        auth = {"Authorization": "Bearer " + dave["access_token"]}
        status, body, _ = client.request("POST", "/scim/v2/Users", json.dumps({
            "userName": "hank",
            "password": "hank-pass",
            "name": {"formatted": "Hank Demo"},
            "emails": [{"value": "hank@acme.example"}],
            "tenant": "acme",
            "roles": ["analyst"],
        }), headers=auth)
        created = json.loads(body)
        check("14 SCIM creates hank", status == 201
              and created["userName"] == "hank")
        status, body, _ = client.request(
            "PATCH", "/scim/v2/Users/" + created["id"],
            json.dumps({"Operations": [
                {"op": "replace", "path": "name.formatted",
                 "value": "Hank Renamed"}]}),
            headers=auth)
        check("15 SCIM renames hank",
              json.loads(body)["name"]["formatted"] == "Hank Renamed")
        status, body, _ = client.request(
            "DELETE", "/scim/v2/Users/" + created["id"], headers=auth)
        check("16 SCIM deactivates hank",
              status == 200 and not json.loads(body)["active"])
        check("17 deactivated hank cannot log in",
              broker.users.authenticate("hank", "hank-pass") is None)

        private, public_pem, _jwk = generate_keypair()
        idp = FixtureIdP(private)
        validator = SamlValidator(public_pem)
        user = broker.users.get_by_username("alice")
        assertion = idp.mint_assertion(user, now=1700000000)
        claims = validator.validate(assertion, now=1700000000)
        check("18 fixture SAML assertion validates",
              claims["tenant"] == "acme"
              and claims["roles"] == ["analyst"])
        try:
            validator.validate(assertion.replace("acme", "globex", 1),
                               now=1700000000)
            check("19 tampered SAML assertion rejected", False)
        except Exception as exc:
            check("19 tampered SAML assertion rejected",
                  getattr(exc, "code", "") == "bad_signature")

        audit = AuditLog()
        for entry in broker.audit.entries:
            audit.entries.append(entry)
        audit._last_hash = broker.audit._last_hash
        ok_chain, _broken = audit.verify()
        check("20 audit hash chain verifies",
              ok_chain and len(broker.audit.entries) >= 5,
              "%d events" % len(broker.audit.entries))
        print("token mint wall time for the demo login: %.1f ms"
              % mint_ms)
        print("DEMO DONE: %d steps passed" % len(PASSED))
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
