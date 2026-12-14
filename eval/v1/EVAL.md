# Eval case: Enterprise SSO and Agent Delegation Broker

Frozen 24 Nov 2026, before any implementation code was written. This file
is the pass bar. Code was built to it, not the other way round.

## Fixture set

All users, tenants, clients and the identity provider below are synthetic
fixtures. There is no real directory behind them.

- Tenants: `acme` and `globex`.
- Users: alice (acme, analyst), bob (acme, operator), carol (globex,
  analyst), dave (acme, admin).
- Client: `broker-demo-client`, redirect to the local callback.
- Tools (reused scope names from the raw MCP tool server): `records_read`
  (read), `records_write` (write), `users_admin` (admin).
- Records: three rows owned by acme, two rows owned by globex, in both the
  SQLite store and the Postgres store.

## Eval cases

| ID | Case | Pass condition |
|----|------|----------------|
| E1 | OIDC authorization code flow | alice logs in through the local authorize and token endpoints, receives an RS256 access token and an id token. Access token lifetime is exactly 300 seconds. The id token subject matches alice. Userinfo returns her profile. |
| E2 | Scope downgrade at mint | alice (analyst) requests read and write. The minted token carries read only. bob (operator) requesting read and write keeps both. |
| E3 | Expired token rejected | A token whose expiry is in the past is rejected with an expiry reason. |
| E4 | Tampered token rejected | A token with one altered payload character is rejected with a signature reason. |
| E5 | Revocation | Revoking a token by its id makes later verification fail. Deactivating a user through SCIM revokes every token minted for that user. |
| E6 | Tool scope refusal | A read-only token calling `records_write` is refused with an insufficient-scope error and the write does not happen. An admin token calling `records_read` succeeds. |
| E7 | Tenant isolation, SQLite | A query as acme returns the three acme rows and zero globex rows. A write that names globex while holding an acme token is refused. |
| E8 | Tenant isolation, Postgres RLS | With the Postgres row security policies on, a query as acme returns zero globex rows, and a cross-tenant insert is refused by the database policy. |
| E9 | Deny by default | A role with no permissions maps to no scopes. A call with no token is refused. A call naming an unknown tool is refused. |
| E10 | SCIM lifecycle | SCIM creates a user, reads it back, updates its name, then deactivates it. A deactivated user cannot log in through OIDC. |
| E11 | SAML fixture assertion | A valid assertion from the fixture identity provider validates and yields tenant and roles. An expired assertion, a wrong-audience assertion, and a tampered assertion are each rejected with a distinct reason. |
| E12 | Audit hash chain | Mint, deny and revoke events are recorded. The chain verifies. Changing one recorded entry breaks verification. |

## Pass thresholds

- All 12 eval cases pass. No partial credit: a case passes only when every
  check inside it passes.
- The unit test suite reports its own passed and total counts. Every unit
  test must pass. A Postgres test that cannot reach Docker is a failure on
  this box, not a skip, because the container starts cleanly here.
- The end-to-end demo runs over real HTTP on loopback and prints a pass
  line for each step it exercises.
- The README passes the unslop review with zero findings.

## What this eval does not cover

- No real federation. The OIDC provider is local and the SAML identity
  provider is a fixture. Nothing here proves an integration with Entra ID,
  Google Workspace, or Keycloak.
- No load or latency claim. Token minting and verification are measured in
  the demo output as wall time on this box, not as a service level.
- No key rotation. Keys are generated per process. Rotation is a design
  note in the README, not a tested behaviour.
