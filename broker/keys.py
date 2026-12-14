"""RSA signing keys for the broker.

Keys are generated fresh per process with the cryptography library.
Nothing is written to disk: a broker restart mints new keys, and old
tokens stop verifying. That is acceptable for a local demo broker and
it keeps private keys out of the repository. Key rotation is a design
note in the README, not a feature here.
"""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KID = "broker-1"


def generate_keypair(key_size=2048):
    """Return (private_key, public_key_pem, jwk_dict)."""
    private = rsa.generate_private_key(public_exponent=65537,
                                       key_size=key_size)
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    numbers = private.public_key().public_numbers()
    n_bytes = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    e_bytes = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    jwk = {
        "kty": "RSA",
        "kid": KID,
        "use": "sig",
        "alg": "RS256",
        "n": _b64url(n_bytes),
        "e": _b64url(e_bytes),
    }
    return private, public_pem, jwk


def _b64url(raw):
    import base64
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def private_pem(private_key):
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
