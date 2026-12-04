# Known limitations and review blockers

This is a pre-production, unaudited reference project. Do not use real funds.

- Supported semantics are bounded profiles, not arbitrary EVM execution. Reference ABI decoders are not equivalent to production protocol coverage. The real fork profile is classic Uniswap V3 `exactInputSingle` on Ethereum.
- Proof reconstruction reuses compiler/adapter/containment code. It is independent of submitted derived artifacts, not an independent implementation or formal proof.
- RPC and simulation remain trusted inputs. Reorg contradictions are quarantined; repair is incomplete.
- The official Guard trusts its issuer's off-chain semantic verification. It binds and consumes credentials, not an on-chain consequence graph.
- Safe modules are excluded. Delegatecall and general Safe authority changes are excluded. Native threshold owners retain an intentional exact Guard-removal escape hatch.
- Recovery intentionally permits `safeTxGas` variation; native Safe signatures bind that value. It is not an arbitrary management bypass.
- LocalFileSigner, local caller configuration and HTTP service are not production IAM/TLS/KMS, high availability or internet DoS validation.
- Revocation has a DB/chain propagation window. No exactly-once network effects are claimed.
- Database owners can rewrite the unanchored audit chain. App-role restrictions do not constrain the owner.
- Stored `451` unique tests and historical fork acceptance counts are historical records. Fresh execution and skips are listed separately in the recruitment evidence report.
- `audit:static` checks stored Slither report shape; it does not rerun Slither. `audit:manifest` regenerates artifacts; it is not a read-only integrity verifier.
- Independent hash checking found 14 audit-document entries inconsistent with the historical manifest. [Investigation](docs/audit/HASH_DISCREPANCY_INVESTIGATION.md) proves each amend removed exactly one terminal blank line without changing the manifest. The original record is preserved; the separate publication manifest verifies current candidate content under an explicit normalization policy.
- Current README corrections are documentation only. No security behavior was changed for recruitment.
- The owner selected technical-review-only terms for original source; this is not an open-source license. Safe vendor code retains LGPL obligations. Public availability of the older MIT repository does not license this newer repository automatically.

See [internal fixed findings](docs/audit/INTERNAL_SECURITY_REVIEW.md) and [residual issues](docs/audit/KNOWN_ISSUES.md). Prior internal review is not an external audit. Public visibility must remain unchanged until owner approval and publication blockers are resolved.
