"""JWT mint and verify tests: lifetime, expiry, tamper, revocation."""

import time
import unittest

from helpers import make_broker, mint_for


class TestMintAndVerify(unittest.TestCase):
    def setUp(self):
        self.broker = make_broker()

    def test_round_trip_carries_claims(self):
        user = self.broker.users.get_by_username("alice")
        token, claims = self.broker.jwt.mint(user, ["read"])
        self.assertEqual(claims["sub"], "u-alice")
        self.assertEqual(claims["tenant"], "acme")
        self.assertEqual(claims["scope"], "read")
        self.assertEqual(claims["exp"] - claims["iat"], 300)
        back = self.broker.jwt.verify(token)
        self.assertEqual(back["sub"], "u-alice")
        self.assertEqual(back["tenant"], "acme")

    def test_tools_claim_lists_scoped_tools(self):
        user = self.broker.users.get_by_username("bob")
        token, _ = self.broker.jwt.mint(
            user, ["read", "write"],
            tools=["records_read", "records_write"])
        claims = self.broker.jwt.verify(token)
        self.assertEqual(claims["tools"],
                         ["records_read", "records_write"])

    def test_expired_token_rejected(self):
        user = self.broker.users.get_by_username("alice")
        token, _ = self.broker.jwt.mint(user, ["read"], now=1000000)
        with self.assertRaises(Exception) as ctx:
            self.broker.jwt.verify(token)
        self.assertEqual(ctx.exception.code, "token_expired")

    def test_tampered_payload_rejected(self):
        token = mint_for(self.broker, "alice", ["read"])
        head, payload, sig = token.split(".")
        tampered = payload[:-2] + ("AA" if payload[-2:] != "AA" else "BB")
        with self.assertRaises(Exception) as ctx:
            self.broker.jwt.verify(head + "." + tampered + "." + sig)
        self.assertEqual(ctx.exception.code, "bad_signature")

    def test_wrong_audience_rejected(self):
        user = self.broker.users.get_by_username("alice")
        token, _ = self.broker.jwt.mint(user, ["read"])
        other = self.broker.jwt
        other.audience = "someone-else"
        try:
            with self.assertRaises(Exception) as ctx:
                other.verify(token)
            self.assertEqual(ctx.exception.code, "bad_audience")
        finally:
            other.audience = "broker-tools"

    def test_revoke_by_jti(self):
        user = self.broker.users.get_by_username("alice")
        token, claims = self.broker.jwt.mint(user, ["read"])
        self.broker.jwt.verify(token)
        self.broker.jwt.revoke_token(claims["jti"])
        with self.assertRaises(Exception) as ctx:
            self.broker.jwt.verify(token)
        self.assertEqual(ctx.exception.code, "token_revoked")

    def test_revoke_user_kills_all_tokens(self):
        token_alice = mint_for(self.broker, "alice", ["read"])
        token_bob = mint_for(self.broker, "bob", ["read", "write"])
        self.broker.jwt.revoke_user("u-alice")
        with self.assertRaises(Exception) as ctx:
            self.broker.jwt.verify(token_alice)
        self.assertEqual(ctx.exception.code, "token_revoked")
        self.assertEqual(
            self.broker.jwt.verify(token_bob)["sub"], "u-bob")

    def test_unknown_scope_in_token_rejected(self):
        user = self.broker.users.get_by_username("alice")
        token, _ = self.broker.jwt.mint(user, ["read", "teleport"])
        with self.assertRaises(Exception) as ctx:
            self.broker.jwt.verify(token)
        self.assertEqual(ctx.exception.code, "bad_scope")

    def test_garbage_token_rejected(self):
        with self.assertRaises(Exception) as ctx:
            self.broker.jwt.verify("not-a-token")
        self.assertEqual(ctx.exception.code, "malformed_token")


if __name__ == "__main__":
    unittest.main()
