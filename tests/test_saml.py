"""SAML fixture assertion tests: valid passes, expired, wrong
audience, tampered, and wrong issuer all fail distinctly."""

import unittest

from broker.keys import generate_keypair
from broker.saml import FixtureIdP, SamlValidator


class TestSaml(unittest.TestCase):
    def setUp(self):
        self.private, self.public_pem, _jwk = generate_keypair()
        self.idp = FixtureIdP(self.private)
        self.validator = SamlValidator(self.public_pem)
        self.user = {
            "id": "u-alice", "email": "alice@acme.example",
            "tenant": "acme", "roles": ["analyst"],
            "display_name": "Alice Analyst",
        }

    def test_valid_assertion(self):
        xml = self.idp.mint_assertion(self.user, now=1700000000)
        claims = self.validator.validate(xml, now=1700000000)
        self.assertEqual(claims["email"], "alice@acme.example")
        self.assertEqual(claims["tenant"], "acme")
        self.assertEqual(claims["roles"], ["analyst"])

    def test_expired_assertion_rejected(self):
        xml = self.idp.mint_assertion(self.user, valid_seconds=300,
                                      now=1700000000)
        with self.assertRaises(Exception) as ctx:
            self.validator.validate(xml, now=1700000000 + 301)
        self.assertEqual(ctx.exception.code, "assertion_expired")

    def test_wrong_audience_rejected(self):
        xml = self.idp.mint_assertion(self.user, audience="https://other.example",
                                      now=1700000000)
        with self.assertRaises(Exception) as ctx:
            self.validator.validate(xml, now=1700000000)
        self.assertEqual(ctx.exception.code, "bad_audience")

    def test_tampered_attribute_rejected(self):
        xml = self.idp.mint_assertion(self.user, now=1700000000)
        tampered = xml.replace("acme", "globex", 1)
        self.assertNotEqual(xml, tampered)
        with self.assertRaises(Exception) as ctx:
            self.validator.validate(tampered, now=1700000000)
        self.assertEqual(ctx.exception.code, "bad_signature")

    def test_wrong_issuer_rejected(self):
        other_private, _pub, _jwk = generate_keypair()
        other_idp = FixtureIdP(other_private,
                               entity_id="https://idp.other.example")
        xml = other_idp.mint_assertion(self.user, now=1700000000)
        with self.assertRaises(Exception) as ctx:
            self.validator.validate(xml, now=1700000000)
        self.assertEqual(ctx.exception.code, "bad_issuer")

    def test_malformed_xml_rejected(self):
        with self.assertRaises(Exception) as ctx:
            self.validator.validate("<not-xml", now=1700000000)
        self.assertEqual(ctx.exception.code, "malformed_assertion")

    def test_unsigned_assertion_rejected(self):
        xml = self.idp.mint_assertion(self.user, now=1700000000)
        start = xml.find("<ds:Signature")
        end = xml.find("</ds:Signature>") + len("</ds:Signature>")
        unsigned = xml[:start] + xml[end:]
        with self.assertRaises(Exception) as ctx:
            self.validator.validate(unsigned, now=1700000000)
        self.assertEqual(ctx.exception.code, "missing_signature")


if __name__ == "__main__":
    unittest.main()
