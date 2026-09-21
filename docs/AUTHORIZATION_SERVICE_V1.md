# EffectBind Authorization Service V1

## Scope and trust boundary

This is a local, pre-production authorization infrastructure reference. It adds
PostgreSQL-backed issuance, replay reservations, key lifecycle and reconciliation
to the existing independently verified official Safe flow. It does not expand
protocol semantics, modify the Guard, deploy publicly or replace Safe owner
signatures. A database PASS flag is not a semantic authority.

The only executable profile remains
`ETHEREUM_UNISWAP_V3_EXACT_INPUT_SINGLE_V1`: official Safe v1.5.0, 2/2 local test
owners, zero modules, classic Uniswap V3 exactInputSingle, WETH to USDC, the pinned
Ethereum block 20000000. Service state is PostgreSQL; execution truth is the
controlled chain. Neither an authenticated caller nor a signed service envelope
can manufacture a valid proof.

## Components

| Component | Responsibility |
| --- | --- |
| Native Node HTTP | Loopback API, hashed bearer credential, caller isolation, strict intake |
| Existing official Safe verifier | Re-simulation, proof authentication, pinned Manifest/registry/code identity, reconstructed effects and PASS containment |
| AuthorizationService | Atomic issuance, deterministic binding, durable idempotency and eligibility |
| LocalFileSigner | Domain-separated Ed25519 service-envelope signing from an external file |
| PostgreSQL 16 | Canonical replay reservations, lifecycle, append-only audit |
| Reconciler | Local registration, actual receipt/event validation, durable recovery |
| Privileged CLI | Migration, issuer lifecycle, runtime metadata sync and audit verification |

The service signer and original proof issuer may be distinct. Both dependencies
must remain trusted. The EVM runtime authorizer is a third, explicitly separate
trust boundary. The Guard still trusts that EVM authorizer; it does not verify
the PostgreSQL record or Ed25519 service envelope on chain.

## Wire formats

Four standalone Draft 2020-12 schemas live under `schemas/`:

- `service-request-v1.schema.json`
- `service-credential-v1.schema.json`
- `service-key-metadata-v1.schema.json`
- `service-audit-event-v1.schema.json`

Each format has explicit `version: 1`; incompatible versions and unknown outer
fields are rejected. Schema acceptance alone is not authorization. Nested
existing official-Safe proof material is independently authenticated, rebuilt
and compared by the existing verifier. Integer quantities use canonical decimal
strings (uint256 range additionally checked at runtime); addresses are lowercase.
V1 preserves the existing on-chain credential tuple and proof format rather than
silently replacing either with a new version.

The new signed service envelope binds credential/request identity, caller/scope,
chain/Safe/nonce/hash, exact transaction, Manifest/proof/evidence/profile/effect
fingerprints, signatures via the request fingerprint, issuer key/epoch, runtime
epoch, requested expiry and the exact Guard registration tuple. Domain:
`EFFECTBIND_DURABLE_CREDENTIAL_V1`. Canonical serialization is the existing
repository serializer, not arbitrary JSON insertion order.

## API

| Method / path | Behavior |
| --- | --- |
| `GET /health` | Process alive, not an authorization readiness claim |
| `GET /ready` | DB/schema, active signer/key, runtime epoch/address, quarantine check |
| `POST /v1/authorizations` | Requires bearer credential and `Idempotency-Key`; independently verifies and issues |
| `GET /v1/authorizations/:requestId` | Caller-owned durable result |
| `GET /v1/credentials/:credentialId` | Caller-owned result with fresh executable eligibility |
| `POST /v1/credentials/:credentialId/revoke` | Caller-owned revocation, body `{ "reason": "OPERATOR_REVOKED" }` |

`ISSUED` is **not** `executable: true`. Only a live REGISTERED record with valid
trust, signature, bindings, validity, current nonce and Guard ACTIVE state may
return that indication. It is a point-in-time observation, never an execution
guarantee. Uncertain/terminal records cannot return executable true. Historical
results remain available when signing capability is down; readiness and new
issuance do not optimistically succeed.

Intake caps bodies at 512 KiB, limits JSON nesting, closes transaction and outer
request fields, disallows private-material fields/PEM values, and requires JSON
content type. Errors carry stable codes/correlation IDs without exception stacks,
database URLs or raw proof payloads. Logs whitelist IDs, Safe/nonce/hash, state
and result. Reasons are bounded codes, not arbitrary secret-bearing notes.
All request-controlled SQL values are parameters.

HTTP response timeout is 40 seconds, header timeout 10 seconds. A timeout is
not evidence of rollback: a transaction may commit after the connection/response
is lost. Retry the **same** idempotency key and request. Unique constraints and
durable recovery, not HTTP delivery, establish one logical issuance.

## Configuration and local operation

Use Node 24, existing Foundry/cast/Anvil and compiled official-Safe artifacts,
PostgreSQL 16.15, and pinned `pg` 8.16.3. No ORM is used. The implementation
expects an isolated local simulation node with unlocked **test** accounts. The
existing provider rejects non-loopback RPC endpoints for service execution.

External environment settings (do not place actual values in Git):

| Setting | Value source |
| --- | --- |
| `EFFECTBIND_DATABASE_URL` | External PostgreSQL connection string, application role for server |
| `EFFECTBIND_SERVICE_CONFIG` | External JSON configuration file |
| `EFFECTBIND_SIGNER_FILE` | External generated test-key provider file; no raw-key CLI arguments |
| `PORT` | Optional loopback HTTP port; default ephemeral |

Configuration has `callers: [{ id, tokenHash, scopes }]` and `scopes: { name:
{ rpcUrl, actor, guard, identity, trustedSafeIdentity, manifestFingerprint,
registryFingerprint } }`. `tokenHash` is SHA-256 of a randomly generated bearer
credential; only its verifier is in configuration. Each scope pins exact Manifest,
registry, protocol and Safe identity, following the existing official Safe
verifier options. `actor` is a local test account. The acceptance fixture constructs
these values from real local deployment and pinned fork identity, not placeholders.

Generate test signer keys outside the checkout with the platform cryptographic
generator and restrictive OS permissions. The local provider file maps key IDs to
Ed25519 PKCS8 PEMs; only the external file may contain them. Submit the corresponding
**public** V1 metadata file to the privileged CLI. Production HSM/KMS is not
implemented and this file-provider layout is not a production custody recommendation.

Commands:

```text
npm run service:migrate
npm run service:admin -- key-add <scope> <public-metadata-file>
npm run service:admin -- key-activate <scope> <key-id>
npm run service:admin -- runtime-sync <scope>
npm run service:start
npm run service:admin -- register <credential-id>
npm run service:admin -- reconcile
npm run service:admin -- audit-verify
```

Migration/key/runtime operations require a separate database owner connection.
The HTTP process uses `effectbind_service`, with no key-lifecycle writes, deletes,
DDL, or audit UPDATE/DELETE grants. Migration is an explicit atomic SQL V1
bootstrap; rerunning against V1 is a no-op, unknown migration versions fail closed.
Do not use it against an unrelated database or run parallel migration bootstraps.

`authorization-service/compose.yaml` pins `postgres:16.15-bookworm`, loopback-only
port 55439, an external password file and named volume. This supplied Docker
recipe was not the acceptance backend. Provision a separate application-role
password externally when using password-authenticated PostgreSQL; the migration
does not invent or embed one.

Actual acceptance uses the existing WSL Ubuntu PostgreSQL 16.15 binaries and
an isolated `/tmp/effectbind-postgres.*` cluster with dynamic loopback port.
It never controls another installed cluster. Test-only trust authentication is
limited to this disposable local environment, not appropriate for shared hosts
or production. Stopped temporary clusters/configs remain outside the checkout;
they contain test-only state and are not committed.

## Verification commands

```text
npm run service:test
npm run service:acceptance
```

`service:test` is offline: model mutations and genuine Draft 2020-12 validation
using existing Python/jsonschema (on Windows, WSL Ubuntu-24.04). No dependency
download is performed. `service:acceptance` explicitly opts into fresh isolated
PostgreSQL, two independent HTTP OS processes and local fork execution. It also
requires `EFFECTBIND_ETHEREUM_RPC_URL` / `EFFECTBIND_RPC_URL`, or explicit
`EFFECTBIND_ALLOW_PUBLIC_RPC=1` for read-only public archive fallback. It fails,
rather than counts a skip as acceptance, when prerequisites are unavailable.

The fork upstream is read-only. State-changing RPC goes only to local Anvil.
Default direct invocation of the acceptance test without its opt-in is skipped;
that skip is not a pass. See the bounded acceptance record in
[authorization-service/acceptance.json](../authorization-service/acceptance.json).

## Shutdown, reconciliation and limits

SIGINT/SIGTERM/IPC shutdown stops intake, waits for bounded in-flight work and
the current reconciliation tick, then closes the pool. A hard process kill is
covered separately by transaction rollback/restart tests. The worker processes
bounded batches, persists `last_checked_at`, and visits least-recently-checked
rows rather than forever selecting the oldest 100 records. Failed work remains
durable and cannot be interpreted as success. It is not a distributed job platform.

See [Durable Replay Model](DURABLE_REPLAY_MODEL.md) and
[Trust / Key Lifecycle](TRUST_KEY_LIFECYCLE_V1.md) for state transitions,
locking and revocation semantics.

Production limitations include local file custody, trusted upstream RPC and
simulation, no consensus verification, quarantine rather than full reorg repair,
single-database operation, unoptimized long critical transactions, no production
identity/TLS/mTLS, rate limiting, abuse budgets, production monitoring, incident
response, backup/restore drills, deployment or external audit. No Module Guard
or protocol coverage expansion occurred. Maturity ceiling:
**Pre-production Authorization Infrastructure**.
