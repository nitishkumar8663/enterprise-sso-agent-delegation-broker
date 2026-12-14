"""Tool gateway tests: scope refusal, tenant enforcement, and the
per-tool claim, all through tokens minted by the JWT service."""

import unittest

from helpers import make_broker, mint_for
from broker.tools import ToolGateway


class TestToolGateway(unittest.TestCase):
    def setUp(self):
        self.broker = make_broker()
        self.gateway = ToolGateway(self.broker.jwt, audit=self.broker.audit)

    def test_read_only_token_reads(self):
        token = mint_for(self.broker, "alice", ["read"])
        ok, payload = self.gateway.call("records_read", token)
        self.assertTrue(ok, payload)
        self.assertEqual(len(payload["rows"]), 3)
        self.assertTrue(all(r["tenant"] == "acme"
                            for r in payload["rows"]))

    def test_read_only_token_cannot_write(self):
        token = mint_for(self.broker, "alice", ["read"])
        ok, payload = self.gateway.call(
            "records_write", token, {"content": "should not land"})
        self.assertFalse(ok)
        self.assertEqual(payload["code"], -32001)
        ok, payload = self.gateway.call("records_read", token)
        self.assertEqual(len(payload["rows"]), 3)

    def test_operator_can_write_and_read_back(self):
        token = mint_for(self.broker, "bob", ["read", "write"])
        ok, payload = self.gateway.call(
            "records_write", token, {"content": "Bob note"})
        self.assertTrue(ok, payload)
        ok, payload = self.gateway.call("records_read", token)
        self.assertEqual(len(payload["rows"]), 4)

    def test_admin_token_reaches_admin_tool(self):
        token = mint_for(self.broker, "dave",
                         ["read", "write", "admin"])
        ok, payload = self.gateway.call("users_admin", token)
        self.assertTrue(ok, payload)

    def test_operator_cannot_reach_admin_tool(self):
        token = mint_for(self.broker, "bob", ["read", "write"])
        ok, payload = self.gateway.call("users_admin", token)
        self.assertFalse(ok)
        self.assertEqual(payload["code"], -32001)

    def test_no_token_refused(self):
        ok, payload = self.gateway.call("records_read", "garbage")
        self.assertFalse(ok)
        self.assertEqual(payload["code"], -32003)

    def test_unknown_tool_refused(self):
        token = mint_for(self.broker, "dave",
                         ["read", "write", "admin"])
        ok, payload = self.gateway.call("drop_database", token)
        self.assertFalse(ok)

    def test_tenant_mismatch_refused(self):
        token = mint_for(self.broker, "alice", ["read"])
        ok, payload = self.gateway.call(
            "records_read", token, {"tenant": "globex"})
        self.assertFalse(ok)
        self.assertEqual(payload["code"], -32003)

    def test_globex_token_sees_only_globex_rows(self):
        token = mint_for(self.broker, "carol", ["read"])
        ok, payload = self.gateway.call("records_read", token)
        self.assertTrue(ok, payload)
        self.assertEqual(len(payload["rows"]), 2)
        self.assertTrue(all(r["tenant"] == "globex"
                            for r in payload["rows"]))

    def test_tools_claim_blocks_unlisted_tool(self):
        user = self.broker.users.get_by_username("bob")
        token, _ = self.broker.jwt.mint(
            user, ["read", "write"], tools=["records_read"])
        ok, payload = self.gateway.call(
            "records_write", token, {"content": "blocked by claim"})
        self.assertFalse(ok)
        self.assertEqual(payload["code"], -32001)

    def test_revoked_token_refused(self):
        user = self.broker.users.get_by_username("alice")
        token, claims = self.broker.jwt.mint(user, ["read"])
        self.broker.jwt.revoke_token(claims["jti"])
        ok, payload = self.gateway.call("records_read", token)
        self.assertFalse(ok)

    def test_denials_are_audited(self):
        token = mint_for(self.broker, "alice", ["read"])
        self.gateway.call("records_write", token, {"content": "x"})
        events = [e["event"] for e in self.broker.audit.entries]
        self.assertIn("tool_denied", events)


if __name__ == "__main__":
    unittest.main()
