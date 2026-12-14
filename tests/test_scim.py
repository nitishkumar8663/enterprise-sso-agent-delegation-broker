"""SCIM provisioning tests: create, list, read, patch, deactivate,
and the revocation that deactivation triggers."""

import unittest

from helpers import make_broker, mint_for


class TestScim(unittest.TestCase):
    def setUp(self):
        self.broker = make_broker()

    def test_create_and_read_back(self):
        created = self.broker.scim.create({
            "userName": "erin",
            "password": "erin-pass",
            "name": {"formatted": "Erin New"},
            "emails": [{"value": "erin@acme.example"}],
            "tenant": "acme",
            "roles": ["analyst"],
        }, is_admin=True)
        self.assertEqual(created["userName"], "erin")
        self.assertTrue(created["active"])
        fetched = self.broker.scim.get(created["id"], is_admin=True)
        self.assertEqual(fetched["emails"][0]["value"],
                         "erin@acme.example")

    def test_list_and_filter(self):
        result = self.broker.scim.list_users(is_admin=True)
        self.assertEqual(result["totalResults"], 4)
        filtered = self.broker.scim.list_users(
            is_admin=True, filter_username="carol")
        self.assertEqual(filtered["totalResults"], 1)
        self.assertEqual(filtered["Resources"][0]["tenant"], "globex")

    def test_non_admin_refused(self):
        with self.assertRaises(Exception) as ctx:
            self.broker.scim.create({"userName": "x"}, is_admin=False)
        self.assertEqual(ctx.exception.code, "forbidden")
        with self.assertRaises(Exception):
            self.broker.scim.list_users(is_admin=False)

    def test_patch_name_and_roles(self):
        created = self.broker.scim.create({
            "userName": "fran",
            "password": "fran-pass",
            "name": {"formatted": "Fran Old"},
            "emails": [{"value": "fran@acme.example"}],
            "tenant": "acme",
            "roles": ["analyst"],
        }, is_admin=True)
        updated = self.broker.scim.patch(created["id"], [
            {"op": "replace", "path": "name.formatted",
             "value": "Fran New"},
            {"op": "replace", "path": "roles",
             "value": ["operator"]},
        ], is_admin=True)
        self.assertEqual(updated["name"]["formatted"], "Fran New")
        self.assertEqual(updated["roles"], ["operator"])

    def test_deactivate_revokes_tokens_and_blocks_login(self):
        user = self.broker.users.get_by_username("alice")
        token = mint_for(self.broker, "alice", ["read"])
        self.assertEqual(
            self.broker.jwt.verify(token)["sub"], "u-alice")
        self.broker.scim.deactivate(user["id"], is_admin=True)
        with self.assertRaises(Exception) as ctx:
            self.broker.jwt.verify(token)
        self.assertEqual(ctx.exception.code, "token_revoked")
        self.assertIsNone(
            self.broker.users.authenticate("alice", "alice-pass"))
        fetched = self.broker.scim.get(user["id"], is_admin=True)
        self.assertFalse(fetched["active"])

    def test_patch_deactivate_also_revokes(self):
        user = self.broker.users.get_by_username("bob")
        token = mint_for(self.broker, "bob", ["read", "write"])
        self.broker.scim.patch(user["id"], [
            {"op": "replace", "path": "active", "value": False},
        ], is_admin=True)
        with self.assertRaises(Exception):
            self.broker.jwt.verify(token)

    def test_duplicate_username_refused(self):
        with self.assertRaises(Exception) as ctx:
            self.broker.scim.create({
                "userName": "alice",
                "emails": [{"value": "alice2@acme.example"}],
            }, is_admin=True)
        self.assertEqual(ctx.exception.code, "already_exists")

    def test_unknown_user_not_found(self):
        with self.assertRaises(Exception) as ctx:
            self.broker.scim.get("u-nope", is_admin=True)
        self.assertEqual(ctx.exception.code, "not_found")


if __name__ == "__main__":
    unittest.main()
