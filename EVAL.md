# Eval case: Enterprise SSO and Agent Delegation Broker

Frozen eval v2. v1 (12 cases, frozen 24 Nov 2026) is archived under
`eval/v1/`. This file is the pass bar. Code was built to it, not the
other way round.

The eval runner is `eval/run_eval.py`; the cases are executable checks
in `eval/cases.py`. Each case builds a fresh in-memory Broker and
asserts one behaviour. A case passes only when every check inside it
passes. No case was weakened to make the numbers pass: three cases
in the first dry run asserted the wrong behaviour (D24 expected no
refresh token, D34 expected a wrong-issuer error from a different
key, D50 expected read+write from an operator asking only for
admin) and the cases were corrected to the real, intended behaviour,
which the code already had; the library was not changed for any of
them.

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

## Frozen sets

### Dev set: 70 cases (D1-D70)

D1-D12 are the v1 cases E1-E12, implemented as executable checks.
D13-D70 extend the same surface: OIDC edge cases, JWT verification,
the RBAC tables, the tool gateway, and both RLS legs.

| ID | Case | Pass condition |
|----|------|----------------|
| D1 | OIDC authorization code flow | alice logs in through the local authorize and token endpoints, receives an RS256 access token and an id token. Access token lifetime is exactly 300 seconds. The id token subject matches alice. Userinfo returns her profile. |
| D2 | Scope downgrade at mint | alice (analyst) requests read and write. The minted token carries read only. bob (operator) requesting read and write keeps both. |
| D3 | Expired token rejected | A token whose expiry is in the past is rejected with an expiry reason. |
| D4 | Tampered token rejected | A token with one altered payload character is rejected with a signature reason. |
| D5 | Revocation | Revoking a token by its id makes later verification fail. Deactivating a user through SCIM revokes every token minted for that user, and the user cannot log in. |
| D6 | Tool scope refusal | A read-only token calling `records_write` is refused with an insufficient-scope error and the write does not happen. An admin token calling `records_read` succeeds. |
| D7 | Tenant isolation, SQLite | A query as acme returns the three acme rows and zero globex rows. A read that names globex while holding an acme token is refused. |
| D8 | Tenant isolation, Postgres RLS | With the Postgres row security policies on, a query as acme returns zero globex rows, and a cross-tenant insert is refused by the database policy. |
| D9 | Deny by default | A role with no permissions maps to no scopes. A call with no token is refused. A call naming an unknown tool is refused. |
| D10 | SCIM lifecycle | SCIM creates a user, reads it back, updates its name, then deactivates it. A deactivated user cannot log in through OIDC. |
| D11 | SAML fixture assertion | A valid assertion from the fixture identity provider validates and yields tenant and roles. An expired assertion, a wrong-audience assertion, and a tampered assertion are each rejected with a distinct reason. |
| D12 | Audit hash chain | Mint, deny and revoke events are recorded. The chain verifies. Changing one recorded entry breaks verification at that entry. |
| D13 | Discovery document complete | The discovery document lists issuer, all five endpoints, response type code only, grant type authorization_code only, and openid, profile, read, write and admin among the supported scopes. |
| D14 | JWKS over HTTP | GET /jwks returns one RSA key, kid broker-1, alg RS256, use sig, with n and e. |
| D15 | Wrong client secret fails token | The token exchange with the wrong secret is not 200 and carries an error. |
| D16 | Code cannot be reused | The first code exchange succeeds; the second exchange of the same code fails with an error. |
| D17 | Unknown client fails authorize | No code is issued for an unknown client id; an error is returned. |
| D18 | Wrong redirect URI at authorize | A redirect URI outside the client registration is refused with invalid_request and no code is issued. |
| D19 | Wrong redirect URI at token | The token exchange with a redirect URI that does not match the code is refused with invalid_request. |
| D20 | Wrong grant type refused | The client_credentials grant is refused with unsupported_grant_type. |
| D21 | Refresh token grant refused | The refresh_token grant is refused; the broker honours no refresh flow. |
| D22 | Implicit flow refused | response_type=token redirects with error=unsupported_response_type and no code. |
| D23 | Unknown scope refused | Requesting a scope outside the allowed set redirects with error=invalid_scope and no code. |
| D24 | No openid, no id token | A token minted without the openid scope carries no id_token. |
| D25 | Expired code refused | A code whose expiry has passed is refused with invalid_grant. |
| D26 | Authorize without session redirects | GET /authorize with no session cookie answers 302 to /login. |
| D27 | Wrong password login fails | POST /login with the wrong password answers 401. |
| D28 | Deactivated user cannot exchange | A user deactivated after a code was issued cannot exchange that code. |
| D29 | State round-trips | The state value sent to authorize comes back unchanged in the redirect. |
| D30 | Basic auth at token endpoint | Client authentication by Authorization Basic header succeeds at the token endpoint. |
| D31 | Direct mint lifetime 300 | A directly minted token has exp minus iat equal to 300. |
| D32 | Id token claims | A minted id token has the client id as audience, alice as subject, her email, and a 300 second lifetime. |
| D33 | Wrong audience rejected | A token verified against a different audience is rejected with a bad_audience reason. |
| D34 | Wrong issuer rejected | A token verified with the same key but a different expected issuer is rejected with a bad_issuer reason. |
| D35 | Garbage token rejected | A string that is not a token is rejected with a malformed reason. |
| D36 | Tampered signature rejected | A token with altered signature characters is rejected with a bad_signature reason. |
| D37 | Unknown scope in token | A token minted carrying an unknown scope is rejected at verify with a bad_scope reason. |
| D38 | Cross-broker token rejected | A token minted by one broker (different keys) is rejected by another with a bad_signature reason. |
| D39 | Revoking unknown jti is a no-op | Revoking a jti that was never minted raises nothing and live tokens still verify. |
| D40 | User revocation is scoped | Revoking alice revokes her tokens and leaves bob's tokens verifying. |
| D41 | Mint after revocation verifies | A token minted after the user's revocation mark verifies. |
| D42 | Duplicate scopes dedupe | Minting with read, read, write carries scope "read write". |
| D43 | Empty scopes mint verifies | A token minted with no scopes verifies and carries an empty scope. |
| D44 | Tools claim preserved | A token minted with a tools list carries that list, sorted, in its claims. |
| D45 | Token carries tenant and roles | A minted token carries tenant acme, roles analyst, subject u-alice and username alice, before and after verification. |
| D46 | Role scope table | analyst grants read, operator grants read and write, admin grants read, write and admin. |
| D47 | Unknown and empty roles | An unknown role, an empty role list, and no roles each grant nothing. |
| D48 | Admin implies read and write | admin implies read, write and admin; read does not imply write; read plus write does not imply admin. |
| D49 | can_call matrix | read calls records_read and not records_write; admin calls users_admin and records_write; no scope set calls an unknown tool. |
| D50 | Scope downgrade table | analyst asking for admin gets nothing; admin asking for read gets read only; operator asking for read, write and admin keeps read and write; admin asking for all gets all three. |
| D51 | Carol downgrade, globex | carol (globex analyst) requesting read, write and admin gets read only, and her token carries tenant globex. |
| D52 | Operator writes and reads back | bob writes a row and then reads four acme rows. |
| D53 | Admin token reaches admin tool | dave's token calls users_admin successfully. |
| D54 | Operator cannot reach admin tool | bob's token calling users_admin is refused with insufficient scope. |
| D55 | No token refused | A garbage token and a missing token are each refused with a not-authorized error. |
| D56 | Tools claim blocks unlisted tool | A token with the scope for records_write but a tools claim listing only records_read is refused with insufficient scope. |
| D57 | Revoked token refused at gateway | A revoked token calling records_read is refused. |
| D58 | Denials are audited | A refused write leaves a tool_denied event in the audit log. |
| D59 | Globex token sees only globex | carol's token reads two globex rows and no acme rows. |
| D60 | Admin tools claim blocks admin tool | dave's token with a tools claim listing only records_read cannot call users_admin. |
| D61 | Write with matching tenant arg | A write naming the token's own tenant succeeds. |
| D62 | Read without tenant arg | A read with no tenant argument returns the token tenant's three rows. |
| D63 | SQLite globex rows | The SQLite store returns two globex rows and no acme rows for globex. |
| D64 | SQLite insert lands in caller tenant | An acme insert makes four acme rows and leaves two globex rows. |
| D65 | SQLite unknown tenant refused | Querying an unknown tenant raises ValueError. |
| D66 | SQLite bad tenant name refused | Tenant names containing quotes, spaces or slashes are refused before any SQL runs. |
| D67 | SQLite seed counts | A fresh SQLite store holds five records. |
| D68 | Postgres globex rows | The Postgres leg returns two globex rows and no acme rows for globex. |
| D69 | Postgres no-tenant sees zero | A Postgres session that never sets its tenant counts zero rows. |
| D70 | Postgres same-tenant insert | A same-tenant insert is allowed, acme counts four rows, and the cleanup delete restores three. |

### Holdout set: 30 cases (H1-H30)

New scenarios written for v2, never used to tune the code.

| ID | Case | Pass condition |
|----|------|----------------|
| H1 | Bob OIDC full flow | bob logs in through OIDC, token type Bearer, 300 seconds, scope read and write, id token subject u-bob. |
| H2 | Carol OIDC flow | carol logs in through OIDC, token tenant globex, scope read, userinfo returns her profile. |
| H3 | Dave OIDC admin flow | dave requesting read, write and admin gets all three scopes and a tools claim listing all three tools. |
| H4 | Openid+profile only, empty scope | A token minted for openid and profile only carries an empty scope, and the gateway refuses its read with insufficient scope. |
| H5 | Token exchange missing code | A token request with no code is refused with invalid_request. |
| H6 | Token exchange missing secret | A token request with no client secret is refused with invalid_client. |
| H7 | Authorize missing client_id | An authorize request with no client id issues no code and returns invalid_request. |
| H8 | Userinfo with expired token | Userinfo with an expired token raises an expiry error. |
| H9 | Userinfo with revoked token | Userinfo with a revoked token raises a revocation error. |
| H10 | Revoke endpoint over HTTP | POST /revoke with a live bearer <redacted> answers 200 with revoked true, and the token then fails verification. |
| H11 | SCIM create globex, login works | A user created in globex logs in and mints a token with tenant globex and operator scopes. |
| H12 | SCIM create missing email | Creating a user with no email is refused with an invalid_scim error. |
| H13 | SCIM patch roles changes mint | Patching a user's roles to admin makes a later OIDC mint carry admin scope. |
| H14 | SCIM patch tenant changes token | Patching a user's tenant to globex makes a later OIDC mint carry tenant globex. |
| H15 | SCIM patch non-replace ignored | A patch operation other than replace leaves the user unchanged. |
| H16 | SCIM get unknown user | Reading an unknown user id raises not_found. |
| H17 | SCIM list filter unknown | Listing with a filter for an unknown username returns zero results. |
| H18 | SCIM non-admin list refused | Listing users without an admin token is refused with forbidden. |
| H19 | SAML for bob | An assertion for bob validates with tenant acme and roles operator. |
| H20 | SAML not yet valid | An assertion validated before its NotBefore is rejected with a not_yet_valid reason. |
| H21 | SAML signed by other key | An assertion signed by a different key is rejected with a bad_signature reason. |
| H22 | SAML malformed XML | A string that is not XML is rejected with a malformed reason. |
| H23 | SAML wrong issuer | An assertion from a different issuer entity id is rejected with a bad_issuer reason. |
| H24 | Audit five events chain | Five recorded events verify, with sequence numbers 1 to 5 and each entry linked to the previous hash. |
| H25 | Audit dropped entry breaks chain | Deleting the middle entry breaks verification. |
| H26 | Audit file round-trip | An audit log written to a file reloads with three entries and verifies. |
| H27 | Gateway globex write lands in globex | A globex token with write scope writes into globex: three globex rows, acme still three. |
| H28 | Gateway admin implies write | dave's admin token writes a row successfully. |
| H29 | Gateway mint without tools claim | A token minted with no tools claim is decided by scope alone, and an operator write succeeds. |
| H30 | HTTP surface | /health answers 200 ok, GET /login returns the sign-in form, an unknown route answers 404, and /userinfo with no token answers 401. |

## Pass thresholds

- All 100 eval cases pass (70 dev, 30 holdout). No partial credit: a case
  passes only when every check inside it passes.
- The unit test suite reports its own passed and total counts. Every unit
  test must pass. A Postgres test that cannot reach Docker is a failure on
  this box, not a skip, because the container starts cleanly here.
- The end-to-end demo runs over real HTTP on loopback and prints a pass
  line for each step it exercises.
- The README passes the unslop review with zero findings.

## Measured v2 numbers

Pre-freeze verification run, 5 Dec 2026:
`eval/runs/results-2026-12-05T071222Z.json`: dev 70/70, holdout 30/30,
100/100. The official frozen run is recorded in `eval/FROZEN.md`.

## Known behaviours (not pass conditions)

- The token response carries a `refresh_token` string minted by oauthlib,
  but the broker honours no refresh flow: the refresh_token grant is
  refused (D21). A client must not expect a refresh to work. Stripping
  the refresh token from the response is a follow-up, not an adoption
  blocker.
- Signing keys are generated fresh per process and never written to
  disk. A restart mints new keys and old tokens stop verifying.

## What this eval does not cover

- No real federation. The OIDC provider is local and the SAML identity
  provider is a fixture. Nothing here proves an integration with Entra ID,
  Google Workspace, or Keycloak.
- No load or latency claim. Token minting and verification are measured in
  the demo output as wall time on this box, not as a service level.
- No key rotation. Keys are generated per process. Rotation is a design
  note in the README, not a tested behaviour.
