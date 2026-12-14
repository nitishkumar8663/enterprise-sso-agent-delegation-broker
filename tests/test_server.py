"""End-to-end HTTP tests: the real server on loopback, exercised
with a cookie jar like a browser would: login, authorize, token,
userinfo, SCIM create and deactivate."""

import http.cookiejar
import json
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

from broker.server import Broker, make_handler


class TestHttpServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0),
                                         None)
        cls.port = cls.server.server_address[1]
        cls.base = "http://127.0.0.1:%d" % cls.port
        cls.broker = Broker(base_url=cls.base)
        cls.server.RequestHandlerClass = make_handler(cls.broker)
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()
        cls.jar = http.cookiejar.CookieJar()

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers,
                                 newurl):
                return None

        cls.opener = urllib.request.build_opener(
            NoRedirect(), urllib.request.HTTPCookieProcessor(cls.jar))

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _request(self, method, path, body=None, headers=None,
                 data_type=None):
        url = self.base + path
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

    def test_health_and_discovery(self):
        status, body, _ = self._request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")
        status, body, _ = self._request(
            "GET", "/.well-known/openid-configuration")
        self.assertEqual(status, 200)
        disc = json.loads(body)
        self.assertEqual(disc["issuer"], self.base)
        status, body, _ = self._request("GET", "/jwks")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["keys"][0]["kty"], "RSA")

    def test_full_http_flow(self):
        status, _body, _ = self._request("POST", "/login", {
            "username": "alice", "password": "alice-pass",
            "next": "/authorize",
        })
        self.assertIn(status, (200, 302))
        scope = urllib.parse.quote("openid profile read write")
        redirect = urllib.parse.quote(self.base + "/callback")
        auth_path = ("/authorize?response_type=code"
                     "&client_id=broker-demo-client"
                     "&redirect_uri=%s&scope=%s&state=s1"
                     % (redirect, scope))
        status, _body, resp = self._request("GET", auth_path)
        self.assertEqual(status, 302, "authorize must redirect")
        location = resp.headers.get("Location", "")
        query = urllib.parse.parse_qs(
            urllib.parse.urlparse(location).query)
        code = query["code"][0]
        self.assertEqual(query["state"][0], "s1")
        status, body, _ = self._request("POST", "/token", {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.base + "/callback",
            "client_id": "broker-demo-client",
            "client_secret": "demo-secret",
        })
        self.assertEqual(status, 200, body)
        token = json.loads(body)
        self.assertEqual(token["scope"], "read")
        status, body, _ = self._request(
            "GET", "/userinfo",
            headers={"Authorization": "Bearer " + token["access_token"]})
        self.assertEqual(status, 200, body)
        profile = json.loads(body)
        self.assertEqual(profile["preferred_username"], "alice")

    def test_scim_over_http_with_admin_token(self):
        status, _body, _ = self._request("POST", "/login", {
            "username": "dave", "password": "dave-pass",
            "next": "/authorize",
        })
        self.assertIn(status, (200, 302))
        scope = urllib.parse.quote("openid profile read write admin")
        redirect = urllib.parse.quote(self.base + "/callback")
        auth_path = ("/authorize?response_type=code"
                     "&client_id=broker-demo-client"
                     "&redirect_uri=%s&scope=%s&state=s2"
                     % (redirect, scope))
        _status, _body, resp = self._request("GET", auth_path)
        location = resp.headers.get("Location", "")
        code = urllib.parse.parse_qs(
            urllib.parse.urlparse(location).query)["code"][0]
        status, body, _ = self._request("POST", "/token", {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.base + "/callback",
            "client_id": "broker-demo-client",
            "client_secret": "demo-secret",
        })
        self.assertEqual(status, 200, body)
        admin_token = json.loads(body)["access_token"]
        status, body, _ = self._request(
            "POST", "/scim/v2/Users",
            json.dumps({"userName": "gina",
                        "password": "gina-pass",
                        "name": {"formatted": "Gina New"},
                        "emails": [{"value": "gina@acme.example"}],
                        "tenant": "acme",
                        "roles": ["analyst"]}),
            headers={"Authorization": "Bearer " + admin_token,
                     "Content-Type": "application/json"})
        self.assertEqual(status, 201, body)
        created = json.loads(body)
        status, body, _ = self._request(
            "DELETE", "/scim/v2/Users/" + created["id"],
            headers={"Authorization": "Bearer " + admin_token})
        self.assertEqual(status, 200, body)
        self.assertFalse(json.loads(body)["active"])

    def test_userinfo_without_token_refused(self):
        status, _body, _ = self._request("GET", "/userinfo")
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
