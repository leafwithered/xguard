# Durable Replay Model V1

## Canonical PostgreSQL state

Migration `authorization-service/migrations/001_service.sql`, version 1, defines:

| Table | Purpose |
| --- | --- |
| schema_migrations | Explicit incompatible-version readiness gate |
| issuer_keys | Public issuer metadata and lifecycle |
| runtime_authorizer_epochs | Separate EVM registration authority |
| scope_holds | Fail-closed quarantine for canonicality conflicts |
| authorization_requests | Canonical request, caller/idempotency and rejection result |
| authorization_credentials | Signed envelope, permanent replay reservation, lifecycle |
| credential_events | Append-only state transitions, actor, reason and time |
| chain_registrations | Submission/receipt identity and durable uncertainty |
| chain_execution_events | Chain ID, tx/block/hash/log identity and result |
| audit_head | Serialized hash-chain head |
| audit_events | Append-only versioned security events |

There is no process-local map/JSON/SQLite replay authority. Permanent unique
constraints cover credential ID, request credential, caller/idempotency key,
`(chain_id, safe, safe_nonce)` and `(chain_id, safe, safe_tx_hash)`. An expired or
revoked credential does **not** release its nonce for another authorization. There
is no implicit superseding path. Safe owner recovery may be needed to advance
a reserved nonce; this deliberately trades availability for replay safety.

## States and transitions

```text
Request:
RECEIVED -> VERIFYING -> VERIFIED_PASS -> ISSUED
RECEIVED / VERIFYING / VERIFIED_PASS -> REJECTED

Credential:
ISSUED -> REGISTERING -> REGISTERED -> CONSUMED
                                      -> FINALIZED_SUCCESS / FINALIZED_FAILURE
ISSUED / REGISTERING / REGISTERED -> REVOKED / EXPIRED

Registration tracking:
REQUESTED -> UNCERTAIN -> SUBMITTED -> CONFIRMED
                           \-> FAILED (mined reverted submission)
UNCERTAIN -> CONFIRMED (recovered exact canonical chain identity)
```

Credential SQL triggers reject illegal transitions and immutable binding changes.
Terminal records cannot reopen. CONSUMED and final state commit together after
observing actual Guard/Safe logs. Their separate append-only transition events
preserve the lifecycle. A finalized history remains finalized when time passes;
chain canonicality loss creates a hold, not replay eligibility.

The local historical fork has a different clock from the host. The signed
`validUntil` is absolute fork-chain time; `expires_at` also persists a conservative
wall-clock deadline from the remaining chain validity at issuance. Both are checked.
This prevents pausing Anvil from extending service eligibility forever; it is not
a clock-synchronization design for a production distributed system.

## Issuance and concurrency

Isolation is explicitly READ COMMITTED plus transaction advisory locks and unique
constraints, not an unexamined isolation default. Lock order is:

```text
scope -> local simulation-node identity -> audit head row
```

All trust lifecycle writers follow the scope lock. Node locks are required because
the retained official Safe verifier temporarily snapshots/overrides/reverts the
local Anvil state. Both processes must serialize those operations on one node;
an in-process mutex is insufficient. The audit head serializes the canonical
append-only chain. Pool size is bounded at 8 per process; acquisition timeout
30 seconds, statement timeout 45 seconds, lock timeout 40 seconds and idle-in-
transaction timeout 45 seconds. Foreign-key/query indexes bound common lookups.

Within issuance: recompute the request identity, acquire scope/node locks, check
schema and durable idempotency, reserve/verify nonce uniqueness, independently
verify the proof, re-derive registration, select a timely ACTIVE key, sign the
exact bounded envelope, recheck trust/validity, insert credential and audit,
then COMMIT before returning. A failure rolls the whole issuance transaction back.
Invalid proof/conflict paths can commit a durable REJECTED result without a
credential. A lost HTTP response can conceal a successful commit; retrying the
same caller/key/request returns that one durable result.

Proof verification and the final registration preparation currently verify twice
inside the critical transaction. This is intentionally conservative but expensive:
it is not the short-transaction design recommended for a mature service. Moving
verification outside the lock requires an isolated simulation worker and a sound
freshness/revalidation protocol, not simply removing the lock. DB constraints,
lock ordering, pool bounds and least-privilege grants were reviewed using the
Postgres best-practices guidance; long verification transactions are an explicit
documented exception for this local snapshot-based reference.

Acceptance sends 50 identical HTTP requests across two OS processes to one DB:
one credential, all successful results identify it. It also sends 50 equivalent
Safe transactions under distinct idempotency keys: one winner, 49 deterministic
conflicts, one permanent Safe-nonce reservation. Direct SQL collisions prove the
database constraint rather than only the application branch.

## Network side effects and restart

PostgreSQL and Ethereum do not share a transaction. Before broadcast the service
commits UNCERTAIN. A subsequent send transaction rechecks lifecycle and holds
the scope/node lock. After a mined receipt it records SUBMITTED/FAILED. A crash
after broadcast but before saving its hash leaves UNCERTAIN, not permission to
send again. Recovery searches the exact Guard/Safe-hash/credential identity,
validates canonical receipt, sender, calldata and event, then reconciles once.

If no evidence exists, UNCERTAIN remains blocked. This deliberately sacrifices
liveness when it cannot distinguish no-send from delayed-send; V1 has no automatic
operator override or blind retry. It is **not** an exactly-once network side-effect
claim. The database does guarantee one durable logical issuance within its retained
state, backed by unique constraints. Restoring an old database backup needs a
separate chain-aware recovery ceremony and is not proved by a normal restart test.

Reconciliation consumes actual canonical Guard Registered/Admitted/Finalized
events plus the corresponding Safe ExecutionSuccess/ExecutionFailure, Safe hash
and pre/post nonce relation. Client-reported success is never accepted. Duplicate
event identities are no-ops; execution before registration confirmation is
rejected/audited as OUT_OF_ORDER and can be retried after registration is recovered.
The loop persists last-check ordering and needs no in-memory cursor to resume.

PostgreSQL restart, two HTTP process restarts, post-finalization restart and an
actual crash before commit are exercised. The suite also resumes REGISTERING
from chain evidence in restarted worker processes. Guard replay and Safe nonce
binding remain independent defense layers; database replay does not replace them.

## Canonicality and audit

Receipt state stores chain, transaction, block number/hash and log index. The
worker rechecks registration and execution block hashes. A local snapshot
rollback/replacement test causes persistent scope quarantine. Issuance/readiness
fail closed without reopening terminal credentials. This is **not full reorg
repair, confirmation-depth policy or Ethereum consensus verification**.

Audit rows contain V1 event ID, timestamp, type, stable IDs, reason/results;
SHA-256 over canonical sequence/previous hash/body chains each row. Append-only
triggers and application privileges reject update/delete. Independent verification
uses a consistent read snapshot and checks both history and head. A controlled
DB-owner mutation demonstrates detection. An attacker controlling the database
owner and recomputing every hash can forge an unanchored chain; external anchoring,
remote append-only export and backup integrity are not implemented.

Uncontrolled writers to the local node do not honor the DB snapshot lock and
can invalidate this reference's simulation assumptions. Do not connect it to
shared production nodes. Hard termination inside the retained verifier's temporary
Guard-code override is not the tested pre-commit crash point: it may leave the
simulation node dirty and require rebuilding that isolated node. Process cleanup
is not an on-chain security boundary. Do not give external actors access to this
test node or equate snapshot serialization with production execution isolation.
Local RPC trust, key custody, failover, DoS/rate controls,
production authentication, incident response and external audit remain material
limits. No global exactly-once or production-ready claim follows from these tests.
