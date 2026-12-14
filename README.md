# Enterprise SSO and Agent Delegation Broker

A local identity broker that lets agents act on a user's behalf with
short-lived, tightly scoped tokens, and refuses everything else.

## What it does

- A local OIDC provider (authorize, token, userinfo, discovery, JWKS)
  that runs the authorization code flow with oauthlib and mints RS256
  JWTs with pyjwt.
- Scoped JWTs that live for 300 seconds and carry the subject, the
  tenant, the roles, the scopes, and the tool names the token may call.
- An RBAC policy engine with three roles (analyst, operator, admin)
  and deny by default. A role nobody defined grants nothing. A tool
  nobody registered cannot be called.
- Row level security in two legs: real Postgres RLS policies on the
  pgvector pg17 image, and per-tenant views in SQLite as the fallback.
- A SCIM 2.0 provisioning endpoint (create, list, read, patch,
  deactivate) against the fixture user store.
- Fixture SAML assertion validation: a fixture identity provider
  signs assertions, the validator checks issuer, audience, time
  window, and signature.
- A tool gateway that plugs the tokens into the scoped permission
  shape of the raw MCP tool server: read, write, admin, admin implies
  read and write.
- An append-only audit log with a hash chain. Tampering breaks
  verification.

## What is new, what is reused

New here: the OIDC provider, the JWT mint and verify service, the
RBAC engine, the SCIM endpoint, the SAML fixture validation, the
Postgres and SQLite RLS legs, the tool gateway, and the audit log.

Reused, not rebuilt: the scope names and the permission shape
(read, write, admin) come from the raw MCP tool server. The tool
gateway checks tokens against that shape instead of inventing a new
one.

## What is a fixture

- The users are synthetic: alice, bob, carol, dave, in tenants acme
  and globex. There is no real directory behind them. No Entra ID,
  no Google Workspace, no Keycloak. Nothing here proves a federation
  with a real identity provider.
- The SAML identity provider is a fixture. It mints and signs
  assertions for synthetic users, and the signature is fixture grade
  (RSA-SHA256 over the assertion bytes), not full XML-DSig.
- The OIDC client (`broker-demo-client`) and its secret are fixture
  values for the demo. Change them before any real use.
- Signing keys are generated fresh per process and never written to
  disk. A restart mints new keys and old tokens stop verifying. Key
  rotation is a design note, not a tested behaviour.
- The Postgres container runs on loopback only, for the RLS demo.

## Run it

```bash
python3 -m unittest discover -s tests
python3 -m demo.demo
python3 -m broker --port 18796
```

The demo binds port 18796 by default. That port is held on this box
by the live p4-memory service, so the demo honours `BROKER_DEMO_PORT`
to run on another loopback port instead; the adoption run used 18798.

The server listens on 127.0.0.1:18796. Endpoints:

| Route | Method | Notes |
|---|---|---|
| `/.well-known/openid-configuration` | GET | Discovery document |
| `/jwks` | GET | Public key as JWK |
| `/authorize` | GET | Needs a session cookie, else a login form |
| `/login` | GET, POST | Fixture credentials, alice and bob and carol and dave, password is the username plus `-pass` |
| `/token` | POST | Authorization code exchange, client secret in body or basic auth |
| `/userinfo` | GET | Bearer token |
| `/revoke` | POST | Bearer token, revokes that token |
| `/scim/v2/Users` | GET, POST | Bearer token with admin scope |
| `/scim/v2/Users/<id>` | GET, PATCH, DELETE | Delete deactivates, it does not erase |
| `/health` | GET | Liveness check |

The Postgres RLS leg needs Docker on the box. The helpers in
`broker/pg.py` start the container, build the schema, and stop it
again. The SQLite leg needs nothing.

## Results

- 70 unit and end-to-end tests, all passing. See `EVAL.md` for the
  frozen eval: 100 cases (70 dev / 30 holdout), all passing,
  including the Postgres RLS cases. The runner is `eval/run_eval.py`;
  the freeze record is `eval/FROZEN.md`.
- Demo: 20 steps, all passing. Output is in `demo/evidence.txt`.
- The demo login round trip (sign in, authorize, token exchange over
  loopback) measured 6.4 ms wall time in the recorded run.

## Behaviour worth knowing

- Scope downgrade at mint: alice is an analyst. She asks for read
  and write. Her token carries read only. The token response shows
  the granted scopes, so the caller can see the result.
- Revocation is automatic as well as manual. Revoking a token by its
  id kills that token. Deactivating a user through SCIM revokes every
  token minted for that user.
- Postgres RLS runs as an ordinary role. The user the container
  image creates is a superuser, and superusers bypass row security,
  so all data access runs as `broker_app`, which has no bypass
  privilege. A session that never sets its tenant sees zero rows.
- The tool gateway checks three things in order: the token verifies,
  the scope covers the tool, and the token tenant matches the rows.
  A read-only token calling a write tool gets an insufficient scope
  error and the write does not happen.
- The audit log records token mints, denials, revocations, and SCIM
  changes. Each entry links to the previous entry by hash.

## Files

- `EVAL.md` - the frozen eval case and pass thresholds.
- `eval/` - the frozen eval runner (`run_eval.py`), the case
  definitions (`cases.py`), the freeze record (`FROZEN.md`), and
  the v1 archive (`v1/`). Run results live under `eval/runs/`.
- `broker/` - the broker package: OIDC, JWT, RBAC, SCIM, SAML, RLS,
  tool gateway, audit, HTTP server.
- `tests/` - the test suite, standard library unittest.
- `demo/` - the end-to-end demo and its recorded output.
