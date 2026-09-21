# Security checklist mapping

OWASP SCSVS and ASVS 5.x concepts are review checklists only; no certification or compliance is claimed.

| Category | Applicability/evidence | Gap |
|---|---|---|
| SCSVS architecture/access/business logic | Guard trust boundaries, Safe caller/owner/authorizer controls, invariant/fuzz tests | no formal verification |
| SCSVS communication/arithmetic/DoS | exact ABI/hash binding, uint256 string bounds, rollback/reentrancy tests | gas grief bounded only for supported path |
| SCSVS blockchain/time | chain ID, nonce, expiry, block identity and reorg quarantine | timestamp latitude; partial repair |
| ASVS validation/API | exact schemas, bounded body/depth, strict UTF-8/content type/method, stable codes | no production proxy validation |
| ASVS authentication/crypto | token hashes, fixed caller scope, Ed25519 domains, lifecycle | bearer is reference-only; no mTLS/OIDC/HSM |
| ASVS data/logging | parameterized SQL, least privilege, no raw credentials/private keys in logs | DB-owner audit rewrite remains |
| ASVS configuration/supply chain | explicit unsafe mode, lockfile, audit, SBOM, pinned Safe/Slither/compiler | no deployed platform assessment |
