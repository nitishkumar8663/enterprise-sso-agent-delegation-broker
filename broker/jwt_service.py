"""Scoped JWT mint and verify service.

Tokens are RS256 JWTs, minted for five minutes, carrying the claims a
tool call needs to decide: subject, tenant, roles, scopes, and the
tool names the token may call. Verification checks the signature, the
issuer, the audience, the expiry, and the revocation list.

Revocation is automatic as well as manual: revoking a single token
marks its id, and deactivating a user marks the user, after which
every token minted for that user before the mark is refused.
"""

import time
import uuid

import jwt

from .errors import TokenError
from .rbac import SCOPES

TOKEN_TTL_SECONDS = 300
ISSUER = "broker.local"
AUDIENCE = "broker-tools"


class JwtService:
    def __init__(self, private_key, public_key_pem, issuer=ISSUER,
                 audience=AUDIENCE, ttl=TOKEN_TTL_SECONDS):
        self.private_key = private_key
        self.public_key_pem = public_key_pem
        self.issuer = issuer
        self.audience = audience
        self.ttl = ttl
        self.revoked_jtis = set()
        self.revoked_users = {}

    def mint(self, user, scopes, tools=None, now=None):
        """Mint a scoped token for a user dict. `scopes` is an iterable
        of scope names; `tools` is an iterable of tool names the token
        may call, or None for every tool the scopes allow."""
        now = int(now if now is not None else time.time())
        jti = uuid.uuid4().hex
        claims = {
            "iss": self.issuer,
            "aud": self.audience,
            "sub": user["id"],
            "username": user["username"],
            "tenant": user["tenant"],
            "roles": list(user["roles"]),
            "scope": " ".join(sorted(set(scopes))),
            "iat": now,
            "exp": now + self.ttl,
            "jti": jti,
        }
        if tools is not None:
            claims["tools"] = sorted(set(tools))
        token = jwt.encode(claims, self.private_key,
                           algorithm="RS256",
                           headers={"kid": "broker-1"})
        return token, claims

    def mint_id_token(self, user, client_id, now=None):
        """An OpenID id token: subject, issuer, audience, expiry,
        plus profile claims. Same five minute lifetime."""
        now = int(now if now is not None else time.time())
        claims = {
            "iss": self.issuer,
            "aud": client_id,
            "sub": user["id"],
            "name": user["display_name"],
            "email": user["email"],
            "preferred_username": user["username"],
            "tenant": user["tenant"],
            "iat": now,
            "exp": now + self.ttl,
        }
        return jwt.encode(claims, self.private_key, algorithm="RS256",
                          headers={"kid": "broker-1"})

    def verify(self, token, now=None):
        """Verify a token and return its claims. Raises TokenError
        with a distinct code for each failure kind."""
        try:
            claims = jwt.decode(
                token, self.public_key_pem,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.audience,
                options={"require": ["exp", "iat", "iss", "aud", "sub",
                                     "jti"]})
        except jwt.ExpiredSignatureError:
            raise TokenError("token_expired", "token has expired")
        except jwt.InvalidSignatureError:
            raise TokenError("bad_signature", "token signature is invalid")
        except jwt.InvalidIssuerError:
            raise TokenError("bad_issuer", "token issuer is not trusted")
        except jwt.InvalidAudienceError:
            raise TokenError("bad_audience", "token audience is not this broker")
        except jwt.InvalidTokenError as exc:
            raise TokenError("malformed_token", "token is malformed: %s" % exc)
        if claims.get("jti") in self.revoked_jtis:
            raise TokenError("token_revoked", "token was revoked")
        revoked_at = self.revoked_users.get(claims.get("sub"))
        if revoked_at is not None and claims.get("iat", 0) <= revoked_at:
            raise TokenError("token_revoked",
                             "token was revoked when its user was deactivated")
        for scope in claims.get("scope", "").split():
            if scope not in SCOPES:
                raise TokenError("bad_scope",
                                 "token carries unknown scope %r" % scope)
        return claims

    def revoke_token(self, jti):
        self.revoked_jtis.add(jti)

    def revoke_user(self, user_id, now=None):
        """Revoke every token minted for a user up to now. Tokens
        minted after this call (for example, if the user is
        reactivated) are unaffected."""
        self.revoked_users[user_id] = int(
            now if now is not None else time.time())

    def scope_set(self, claims):
        return set(claims.get("scope", "").split())
