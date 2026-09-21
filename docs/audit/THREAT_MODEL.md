# Threat model

| Actor | Capability / target | Defense | Residual risk |
|---|---|---|---|
| Malicious API caller or stolen bearer | malformed/replayed requests, scope escalation | strict schemas, fixed caller identity, scoped token hash, idempotency and nonce uniqueness | production identity/DoS controls absent |
| Buggy/compromised service instance | races, fabricated transitions | DB constraints, scope locks, signatures, Guard verification | host compromise can deny service |
| Compromised/retired issuer key | credential forgery | epochs, status/time checks, rotation/revocation | propagation window; no HSM |
| Compromised runtime authorizer | unauthorized registration | on-chain authorizer/epoch binding and Safe-controlled rotation | active authorizer compromise is high impact |
| Malicious DB client | row/audit tampering | least-privilege role, triggers, constraints, SECURITY DEFINER append | DB owner can rewrite unanchored history |
| Malicious/inconsistent RPC or simulation node | substituted state/evidence | envelope/identity checks, pinned blocks, differential verification, quarantine | a fully consistent compromised node can deceive |
| Malicious protocol/token | reentrancy or unexpected effects | narrow identity/profile and observed effects | non-modeled token behavior is unsupported |
| Safe owner minority | invalid signatures | Safe threshold | cannot execute alone |
| Compromised owner threshold | valid arbitrary Safe actions/Guard removal | exact native recovery only while Guard active | explicitly outside protection |
| MEV/network attacker | ordering, delay, stale delivery | nonce/hash/expiry binding and reconciliation | revocation is not instantaneous |
| Crash/stale/duplicate worker | duplicate actions or partial state | transactions, uniqueness, idempotent events | availability degradation |
| Insider/supply-chain attacker | tools/dependencies/configuration | lockfile, hashes, SBOM, provenance, explicit unsafe mode | build-host trust remains |
