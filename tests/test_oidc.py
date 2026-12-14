"""OIDC authorization code flow tests, through the real oauthlib
provider: login, code, token, id token, userinfo, and failures."""

import json
import unittest
import urllib.parse

import jwt as pyjwt

from helpers import BASE_URL, make_broker, mint_via_oidc


class TestOidcFlow(unittest.TestCase):
    def setUp(self):
        self.broker = make_broker()

    def test_full_flow_alice(self):
        result = mint_via_oidc(
            self.broker, "alice", "alice-pass",
            ["openid", "profile", "read"])
        self.assertEqual(result["token_type"], "Bearer")
        self.assertEqual(result["expires_in"], 300)
        self.assertIn("access_token", result)
        self.assertIn("id_token", result)
        access = pyjwt.decode(
            result["access_token"], self.broker.jwt.public_key_pem,
            algorithms=["RS256"], issuer=BASE_URL,
            audience="broker-tools")
        self.assertEqual(access["sub"], "u-alice")
        self.assertEqual(access["tenant"], "acme")
        self.assertEqual(access["exp"] - access["iat"], 300)
        id_token = pyjwt.decode(
            result["id_token"], self.broker.jwt.public_key_pem,
            algorithms=["RS256"], issuer=BASE_URL,
            audience="broker-demo-client")
        self.assertEqual(id_token["sub"], "u-alice")
        self.assertEqual(id_token["email"], "alice@acme.example")
        profile = self.broker.oidc.userinfo(result["access_token"])
        self.assertEqual(profile["preferred_username"], "alice")
        self.assertEqual(profile["tenant"], "acme")
        self.assertEqual(profile["roles"], ["analyst"])

    def test_scope_downgrade_alice_write_request(self):
        result = mint_via_oidc(
            self.broker, "alice", "alice-pass",
            ["openid", "profile", "read", "write"])
        access = pyjwt.decode(
            result["access_token"], self.broker.jwt.public_key_pem,
            algorithms=["RS256"], issuer=BASE_URL,
            audience="broker-tools")
        self.assertEqual(access["scope"], "read")
        self.assertEqual(access["tools"], ["records_read"])

    def test_operator_keeps_write(self):
        result = mint_via_oidc(
            self.broker, "bob", "bob-pass",
            ["openid", "profile", "read", "write"])
        access = pyjwt.decode(
            result["access_token"], self.broker.jwt.public_key_pem,
            algorithms=["RS256"], issuer=BASE_URL,
            audience="broker-tools")
        self.assertEqual(set(access["scope"].split()),
                         {"read", "write"})

    def test_wrong_password_cannot_log_in(self):
        self.assertIsNone(
            self.broker.users.authenticate("alice", "wrong-pass"))

    def test_wrong_client_secret_fails_token(self):
        user = self.broker.users.authenticate("alice", "alice-pass")
        uri = ("%s/authorize?response_type=code&client_id=broker-demo-client"
               "&redirect_uri=%s&scope=openid%%20read&state=s"
               % (BASE_URL, urllib.parse.quote(BASE_URL + "/callback")))
        headers, _body, status = self.broker.oidc.authorize(
            uri, user["id"])
        location = headers.get("Location", "")
        code = urllib.parse.parse_qs(
            urllib.parse.urlparse(location).query)["code"][0]
        body = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": BASE_URL + "/callback",
            "client_id": "broker-demo-client",
            "client_secret": "not-the-secret",
        })
        _h, token_body, status = self.broker.oidc.token(
            BASE_URL + "/token", "POST", body,
            {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertNotEqual(status, 200)
        self.assertIn("error", json.loads(token_body))

    def test_code_cannot_be_reused(self):
        user = self.broker.users.authenticate("alice", "alice-pass")
        uri = ("%s/authorize?response_type=code&client_id=broker-demo-client"
               "&redirect_uri=%s&scope=openid%%20read&state=s"
               % (BASE_URL, urllib.parse.quote(BASE_URL + "/callback")))
        headers, _body, _status = self.broker.oidc.authorize(
            uri, user["id"])
        location = headers.get("Location", "")
        code = urllib.parse.parse_qs(
            urllib.parse.urlparse(location).query)["code"][0]
        body = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": BASE_URL + "/callback",
            "client_id": "broker-demo-client",
            "client_secret": "demo-secret",
        })
        _h, _b, status = self.broker.oidc.token(
            BASE_URL + "/token", "POST", body,
            {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 200)
        _h, token_body, status = self.broker.oidc.token(
            BASE_URL + "/token", "POST", body,
            {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertNotEqual(status, 200)
        self.assertIn("error", json.loads(token_body))

    def test_unknown_client_fails_authorize(self):
        user = self.broker.users.authenticate("alice", "alice-pass")
        uri = ("%s/authorize?response_type=code&client_id=no-such-client"
               "&redirect_uri=%s&scope=openid%%20read&state=s"
               % (BASE_URL, urllib.parse.quote(BASE_URL + "/callback")))
        _headers, body, _status = self.broker.oidc.authorize(
            uri, user["id"])
        self.assertIn("error", body)

    def test_discovery_document(self):
        disc = self.broker.oidc.discovery()
        self.assertEqual(disc["issuer"], BASE_URL)
        self.assertIn("authorization_endpoint", disc)
        self.assertIn("token_endpoint", disc)
        self.assertIn("userinfo_endpoint", disc)
        self.assertIn("jwks_uri", disc)
        self.assertEqual(disc["response_types_supported"], ["code"])


if __name__ == "__main__":
    unittest.main()
