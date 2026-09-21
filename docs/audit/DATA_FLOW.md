# Data flow

`Manifest → proof → service → PostgreSQL → credential → runtime registration → Guard → Safe → protocol → chain event → reconciliation → final state`.

Manifest/registry/evidence/effects are canonical-JSON fingerprinted. The proof is independently reconstructed and issuer-authenticated. The service binds caller, request, Safe transaction and fingerprints into a domain-separated Ed25519 credential. PostgreSQL persists the request/credential under scope and node locks with unique Safe-nonce constraints. Registration converts the authenticated body to fixed ABI fields. The Guard verifies chain/Safe/hash/nonce/epochs/time/state. Safe verifies owner threshold and its full transaction hash. Protocol effects are observed through pinned evidence. Reconciliation verifies receipt/block identity before a durable terminal transition and append-only audit event.
