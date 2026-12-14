"""SAML assertion validation against a fixture identity provider.

There is no real SAML identity provider on this box, so this leg is
honest about its limits: a fixture IdP (in this module) mints signed
assertions for synthetic users, and the validator checks them. The
signature is fixture grade, not full XML-DSig: the IdP signs the
assertion bytes with RSA-SHA256 and embeds the base64 signature in a
SignatureValue element. The validator recomputes the signature over
the same bytes, and checks issuer, audience, and the time window.
A tampered attribute, an expired assertion, or a wrong audience all
fail with a distinct reason. Nothing here proves an integration with
a real SAML IdP.
"""

import base64
import time
import xml.etree.ElementTree as ET

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from .errors import SamlError

NS = {
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
}

ET.register_namespace("saml", NS["saml"])
ET.register_namespace("ds", NS["ds"])

FIXTURE_IDP_ENTITY_ID = "https://idp.fixture.example"
FIXTURE_SP_ENTITY_ID = "https://broker.local"


def _tag(prefix, local):
    return "{%s}%s" % (NS[prefix], local)


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _canonical_bytes(assertion_el):
    """Bytes the signature covers: the assertion serialised without
    its Signature element."""
    clone = ET.fromstring(ET.tostring(assertion_el, encoding="unicode"))
    sig = clone.find(_tag("ds", "Signature"))
    if sig is not None:
        clone.remove(sig)
    return ET.tostring(clone, encoding="utf-8")


class FixtureIdP:
    """Mints signed assertions for synthetic users."""

    def __init__(self, private_key, entity_id=FIXTURE_IDP_ENTITY_ID):
        self.private_key = private_key
        self.entity_id = entity_id

    def mint_assertion(self, user, audience=FIXTURE_SP_ENTITY_ID,
                       valid_seconds=300, now=None):
        now = int(now if now is not None else time.time())
        assertion = ET.Element(_tag("saml", "Assertion"), {
            "ID": "_fixture-" + user["id"],
            "IssueInstant": _iso(now),
            "Version": "2.0",
        })
        issuer = ET.SubElement(assertion, _tag("saml", "Issuer"))
        issuer.text = self.entity_id
        subject = ET.SubElement(assertion, _tag("saml", "Subject"))
        name_id = ET.SubElement(subject, _tag("saml", "NameID"), {
            "Format": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        })
        name_id.text = user["email"]
        conditions = ET.SubElement(assertion, _tag("saml", "Conditions"), {
            "NotBefore": _iso(now - 5),
            "NotOnOrAfter": _iso(now + valid_seconds),
        })
        audience_restriction = ET.SubElement(
            conditions, _tag("saml", "AudienceRestriction"))
        audience_el = ET.SubElement(
            audience_restriction, _tag("saml", "Audience"))
        audience_el.text = audience
        authn = ET.SubElement(assertion, _tag("saml", "AuthnStatement"), {
            "AuthnInstant": _iso(now),
        })
        ET.SubElement(authn, _tag("saml", "AuthnContext"))
        attr_stmt = ET.SubElement(
            assertion, _tag("saml", "AttributeStatement"))
        for name, value in (("tenant", user["tenant"]),
                            ("roles", ",".join(user["roles"])),
                            ("display_name", user["display_name"])):
            attr = ET.SubElement(attr_stmt, _tag("saml", "Attribute"), {
                "Name": name,
            })
            value_el = ET.SubElement(attr, _tag("saml", "AttributeValue"))
            value_el.text = value
        signed = _canonical_bytes(assertion)
        signature = self.private_key.sign(
            signed, padding.PKCS1v15(), hashes.SHA256())
        sig_el = ET.Element(_tag("ds", "Signature"))
        value_el = ET.SubElement(sig_el, _tag("ds", "SignatureValue"))
        value_el.text = _b64(signature)
        assertion.append(sig_el)
        return ET.tostring(assertion, encoding="unicode")


def _iso(epoch):
    import datetime
    return datetime.datetime.fromtimestamp(
        epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_time(text):
    import datetime
    return int(datetime.datetime.strptime(
        text, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc).timestamp())


class SamlValidator:
    """Validates assertions minted by the fixture IdP."""

    def __init__(self, idp_public_key_pem,
                 expected_issuer=FIXTURE_IDP_ENTITY_ID,
                 expected_audience=FIXTURE_SP_ENTITY_ID):
        from cryptography.hazmat.primitives.serialization import (
            load_pem_public_key)
        self.public_key = load_pem_public_key(idp_public_key_pem)
        self.expected_issuer = expected_issuer
        self.expected_audience = expected_audience

    def validate(self, assertion_xml, now=None):
        """Return the asserted claims dict, or raise SamlError."""
        now = int(now if now is not None else time.time())
        try:
            root = ET.fromstring(assertion_xml)
        except ET.ParseError:
            raise SamlError("malformed_assertion",
                            "assertion is not valid XML")
        if root.tag != _tag("saml", "Assertion"):
            raise SamlError("malformed_assertion",
                            "root element is not a SAML Assertion")
        issuer_el = root.find(_tag("saml", "Issuer"))
        if issuer_el is None or issuer_el.text != self.expected_issuer:
            raise SamlError("bad_issuer",
                            "assertion issuer is not the fixture IdP")
        conditions = root.find(_tag("saml", "Conditions"))
        if conditions is None:
            raise SamlError("missing_conditions",
                            "assertion has no Conditions")
        not_before = _parse_time(conditions.get("NotBefore"))
        not_after = _parse_time(conditions.get("NotOnOrAfter"))
        if now < not_before:
            raise SamlError("not_yet_valid",
                            "assertion is not yet valid")
        if now >= not_after:
            raise SamlError("assertion_expired",
                            "assertion has expired")
        audience_el = root.find(
            ".//" + _tag("saml", "Audience"))
        if audience_el is None or \
                audience_el.text != self.expected_audience:
            raise SamlError("bad_audience",
                            "assertion audience is not this broker")
        sig_el = root.find(_tag("ds", "Signature"))
        if sig_el is None:
            raise SamlError("missing_signature",
                            "assertion carries no signature")
        value_el = sig_el.find(_tag("ds", "SignatureValue"))
        if value_el is None or not value_el.text:
            raise SamlError("missing_signature",
                            "assertion signature value is empty")
        try:
            signature = base64.b64decode(value_el.text)
        except Exception:
            raise SamlError("bad_signature",
                            "signature value is not base64")
        signed = _canonical_bytes(root)
        try:
            self.public_key.verify(signature, signed,
                                   padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            raise SamlError("bad_signature",
                            "assertion signature does not verify")
        subject = root.find(_tag("saml", "Subject"))
        name_id = subject.find(_tag("saml", "NameID")) \
            if subject is not None else None
        attributes = {}
        for attr in root.findall(
                ".//" + _tag("saml", "Attribute")):
            value_el = attr.find(_tag("saml", "AttributeValue"))
            if value_el is not None:
                attributes[attr.get("Name")] = value_el.text
        return {
            "email": name_id.text if name_id is not None else None,
            "tenant": attributes.get("tenant"),
            "roles": attributes.get("roles", "").split(",")
            if attributes.get("roles") else [],
            "display_name": attributes.get("display_name"),
            "issuer": issuer_el.text,
        }
