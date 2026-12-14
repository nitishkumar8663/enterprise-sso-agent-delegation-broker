"""Audit log tests: the hash chain verifies, and tampering breaks it."""

import unittest

from broker.audit import AuditLog


class TestAuditLog(unittest.TestCase):
    def test_chain_verifies(self):
        log = AuditLog()
        log.record("token_minted", "alice", {"jti": "abc"})
        log.record("tool_denied", "alice", {"tool": "records_write"})
        log.record("token_revoked", "alice", {"jti": "abc"})
        ok, broken = log.verify()
        self.assertTrue(ok)
        self.assertIsNone(broken)
        self.assertEqual([e["seq"] for e in log.entries], [1, 2, 3])

    def test_tampered_entry_breaks_chain(self):
        log = AuditLog()
        log.record("token_minted", "alice", {"jti": "abc"})
        log.record("tool_denied", "alice", {"tool": "records_write"})
        log.entries[0]["detail"] = {"jti": "forged"}
        ok, broken = log.verify()
        self.assertFalse(ok)
        self.assertEqual(broken, 1)

    def test_dropped_entry_breaks_chain(self):
        log = AuditLog()
        log.record("token_minted", "alice", {"jti": "abc"})
        log.record("tool_denied", "alice", {"tool": "records_write"})
        log.record("token_revoked", "alice", {"jti": "abc"})
        del log.entries[1]
        ok, broken = log.verify()
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
