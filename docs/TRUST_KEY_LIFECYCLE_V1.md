# Trust and Key Lifecycle V1

## Three distinct planes

1. The original proof issuer authenticates the official Safe prediction/proof.
2. The active service issuer signs a durable credential envelope after independent
   verification. Its key may differ from the proof issuer's retiring key.
3. The EVM runtime authorizer registers/revokes Guard credentials on the local
   fork. Safe owners, not the HTTP caller, control Guard recovery/authorizer rotation.

No private key material is stored in PostgreSQL or accepted by the API/admin
command line. `LocalFileSigner.getPublicMetadata(keyId)` and `sign(keyId, body)`
are the provider seam for later KMS/HSM integration. The current implementation
reads external test keys and is explicitly not KMS. Key public metadata includes
version, issuer/key ID, scope, algorithm, public key, epoch, validity, status,
creation/revocation evidence in audit history and revocation reason.

## Issuer lifecycle

```text
PENDING -> ACTIVE -> RETIRING
    \         \          \
     +---------+-----------> REVOKED
Validity bounds -> ineligible after expiry (EXPIRED may also be recorded)
```

Only a timely ACTIVE key signs new credentials. A partial unique index prevents
two ACTIVE keys for a scope; the selector also requires exactly one timely active
key. Activation uses a strictly increasing epoch and the common scope lock.
It retires the prior active key atomically. A REVOKED/RETIRING/EXPIRED key cannot
be activated by this CLI; activation requires PENDING. Expiry is checked on each
operation, not entrusted to a timer or a background status-label update.

Commands using the external owner-role database connection:

```text
npm run service:admin -- key-add <scope> <V1-public-metadata-file>
npm run service:admin -- key-rotate <scope> <pending-key-id>
npm run service:admin -- key-revoke <scope> <key-id> <REASON_CODE>
```

Rotation A/1 -> B/2 means new service signatures use B/2. A remains acceptable
for unexpired previously issued credentials/proofs while RETIRING, provided the
rest of the trust context still holds. Acceptance actually registers an outstanding
A-signed credential after A retires; it also issues a B-signed credential whose
proof depends on retiring A. This avoids confusing historical verification with
permission to issue new credentials under A.

Emergency revocation is different: the same transaction marks the key REVOKED
and revokes all unconsumed dependent credentials, whether the key signed the
service envelope or the original proof. New trust fails closed. Finalized history
is not rewritten or claimed undone. After restart, revocation is still in the DB.

## Credential revocation and its unavoidable boundary

Before registration, revocation blocks submission. During registration, the
same database scope lock serializes the send decision with lifecycle writers.
If submission wins, the chain may already hold an active registration; if
revocation wins, the send is blocked. This is a linearizable **service decision**,
not simultaneous atomicity between PostgreSQL and Ethereum.

After registration and before execution, the worker calls the existing Guard
`revoke(safeTxHash)` through the current local authorizer and confirms REVOKED.
The acceptance test performs this and proves Safe execution reverts. Database
revocation alone is **not immediate on-chain invalidation**. There is a propagation
window until a revocation transaction is observed; external execution can win
that race. An already consumed transaction cannot be undone by revoking its
database record. If chain use is observed after database revocation, the worker
records a reconciliation conflict and does not manufacture FINALIZED_SUCCESS.
Operator incident resolution remains necessary for such a conflict.

API revocation reports on-chain pending where relevant. `credential-revoke
<credential-id> <caller-id> <REASON_CODE>` performs the local CLI path. The
application's authority is narrower than the database owner/operator's.

## Runtime authorizer rotation

No new Guard bypass or Module Guard was added. The existing official Safe path
is used:

```text
2/2 Safe owners execute exact setGuard(address(0)) recovery
-> Safe owners call Guard.replaceAuthorizer(B)
-> Guard epoch increments
-> Safe owners reinstall the Guard
-> runtime-sync reads actual epoch/address and records them
```

`runtime-sync <scope>` only synchronizes verified local chain metadata; it does
not rotate the on-chain authorizer by itself. Repeating the same sync is
idempotent; epoch rollback or conflicting reuse is rejected. Existing credentials
at older runtime epochs are revoked in the service. Epoch/address are reread from
the Guard before critical operations. The acceptance flow verifies epoch 1 -> 2,
old A registration rejection, new B registration acceptance and unchanged exact
owner-controlled recovery behavior.

This reference uses unlocked ephemeral Anvil accounts for runtime registration,
not a production relayer signer. Safe owners intentionally retain the ability
to remove enforcement. Production authorization/KMS for runtime operations,
secure ceremony, compromise response and availability engineering remain open.

## Race and tamper guarantees

Issuance, rotation, revocation and reconciliation use the same transaction-level
scope advisory lock. Hard unique constraints and immutable credential bindings
remain the backstop. Separate OS processes race issuance against the privileged
revocation CLI. At completion there is at most one credential, and any credential
whose dependency was revoked is terminal REVOKED, never half-valid.

Critical transitions revalidate the signed envelope, stored request fingerprints,
key trust and validity, runtime epoch/address, and (before registration) independently
re-run proof verification. Stored derived booleans are not authority. Tests mutate
stored proof material, signatures, IDs, epochs and expiry, and prove rejection.
Privileged DB owners can still rewrite or disable triggers; they are not cryptographically
excluded operators. Signing-key compromise remains a serious trust failure.
