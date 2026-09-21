# Known issues

Severity uses impact on unauthorized execution, forgery, replay, Safe lock, integrity, availability, and auditability: CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL.

| ID | Severity | Issue / preconditions / mitigation / remediation |
|---|---|---|
| EB-KNOWN-001 | MEDIUM | A fully privileged PostgreSQL owner can rewrite and recompute the unanchored audit chain. Application-role writes are blocked. Future: external anchoring/WORM export. |
| EB-KNOWN-002 | MEDIUM | A fully compromised, internally consistent RPC/simulation node can fabricate the observed world. Endpoints are configured, loopback-only in this reference implementation, and inconsistencies fail closed. Future: independent providers/consensus evidence. |
| EB-KNOWN-003 | MEDIUM | LocalFileSigner is local-test-only and lacks HSM/KMS isolation. Startup requires explicit `LOCAL_CONTROLLED_TEST`. Future: remote signer boundary. |
| EB-KNOWN-004 | MEDIUM | Revocation has a DB-to-chain propagation window; an already registered credential may execute before Guard revocation lands. Ordering is documented and reconciliation observes the result. |
| EB-KNOWN-005 | LOW | Reorg handling quarantines contradictions but does not automatically repair all states. |
| EB-KNOWN-006 | LOW | Timestamp validity relies on chain block time within normal consensus latitude. |
| EB-KNOWN-007 | INFORMATIONAL | Exact recovery does not constrain `safeTxGas`; the Safe transaction hash and owner signatures still bind it. This is not an arbitrary recovery bypass. |

There are zero unresolved confirmed Critical or High implementation findings under the stated audit scope and trust assumptions.
