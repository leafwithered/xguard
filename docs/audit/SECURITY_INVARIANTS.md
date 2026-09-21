# Security invariants

| ID | Invariant | Evidence/status |
|---|---|---|
| EB-INV-001 | No executable credential without independent `VALID/PASS`. | Tests, mutations |
| EB-INV-002 | VIOLATION, UNDETERMINED, INVALID, MISMATCH and INCOMPLETE never issue executable credentials. | Tests |
| EB-INV-003 | Credential binds one chain, Safe, nonce and Safe tx hash. | Guard/fuzz/tests |
| EB-INV-004 | Every material Safe-hash mutation changes the hash or is rejected. | 2,048-run fuzz |
| EB-INV-005 | At most one executable credential exists per protected Safe nonce. | DB uniqueness/concurrency |
| EB-INV-006 | Terminal credentials cannot become executable again. | State model/invariant |
| EB-INV-007 | Revoked issuer keys cannot establish new trust. | Acceptance tests |
| EB-INV-008 | Retiring keys retain only historical verification authority. | Acceptance tests |
| EB-INV-009 | Runtime-authorizer epochs never move backwards. | SQL/acceptance tests |
| EB-INV-010 | No protected inner execution occurs without an exact credential. | Stateful invariant |
| EB-INV-011 | Guard rejection restores Safe nonce. | Stateful invariant |
| EB-INV-012 | Recovery allows only exact `setGuard(address(0))` under native Safe authorization. | Fuzz/tests |
| EB-INV-013 | Concurrent instances cannot double-issue a Safe nonce. | 50-way two-process races |
| EB-INV-014 | Restart does not reopen replay. | Crash/restart acceptance |
| EB-INV-015 | HTTP/client claims cannot finalize execution. | Reconciler tests |
| EB-INV-016 | `FINALIZED_SUCCESS` needs independently checked chain evidence. | Fork acceptance |
| EB-INV-017 | Normal application paths cannot silently rewrite audit history or head. | Role/chain tests |

These are test-supported properties, not mathematical proofs. Fully privileged DB owners and consistently malicious infrastructure remain assumptions documented elsewhere.
