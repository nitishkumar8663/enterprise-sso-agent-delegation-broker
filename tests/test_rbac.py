"""RBAC policy engine tests: roles, implication, deny by default."""

import unittest

from broker.rbac import can_call, intersect_requested, scope_implies, \
    scopes_for_roles


class TestRoles(unittest.TestCase):
    def test_analyst_is_read_only(self):
        self.assertEqual(scopes_for_roles(["analyst"]), frozenset(["read"]))

    def test_operator_reads_and_writes(self):
        self.assertEqual(scopes_for_roles(["operator"]),
                         frozenset(["read", "write"]))

    def test_admin_has_all_scopes(self):
        self.assertEqual(scopes_for_roles(["admin"]),
                         frozenset(["read", "write", "admin"]))

    def test_unknown_role_grants_nothing(self):
        self.assertEqual(scopes_for_roles(["superuser"]), frozenset())
        self.assertEqual(scopes_for_roles([]), frozenset())
        self.assertEqual(scopes_for_roles(None), frozenset())

    def test_admin_implies_read_and_write(self):
        self.assertTrue(scope_implies({"admin"}, "read"))
        self.assertTrue(scope_implies({"admin"}, "write"))
        self.assertTrue(scope_implies({"admin"}, "admin"))
        self.assertFalse(scope_implies({"read"}, "write"))
        self.assertFalse(scope_implies({"read", "write"}, "admin"))

    def test_can_call_known_tools(self):
        self.assertTrue(can_call(["read"], "records_read"))
        self.assertFalse(can_call(["read"], "records_write"))
        self.assertTrue(can_call(["admin"], "users_admin"))
        self.assertTrue(can_call(["admin"], "records_write"))

    def test_can_call_unknown_tool_denied(self):
        self.assertFalse(can_call(["admin"], "drop_database"))
        self.assertFalse(can_call(["read"], "drop_database"))

    def test_scope_downgrade_at_mint(self):
        granted = intersect_requested(["analyst"], ["read", "write"])
        self.assertEqual(granted, frozenset(["read"]))
        granted = intersect_requested(["operator"], ["read", "write"])
        self.assertEqual(granted, frozenset(["read", "write"]))
        granted = intersect_requested(["analyst"], ["admin"])
        self.assertEqual(granted, frozenset())
        granted = intersect_requested(["admin"], ["read"])
        self.assertEqual(granted, frozenset(["read"]))


if __name__ == "__main__":
    unittest.main()
