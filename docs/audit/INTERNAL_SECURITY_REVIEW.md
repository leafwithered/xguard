# Internal security review

| ID | Severity | Attack/root cause | Fix and regression | Status |
|---|---|---|---|---|
| EB-FIND-001 | MEDIUM | Application DB role could update `audit_head`, forking normal appends. | SECURITY DEFINER predecessor-checked append; revoke direct head/event writes; acceptance attacks. | FIXED |
| EB-FIND-002 | LOW | Signed service issuer epoch was stored but not explicitly compared to key epoch. | Explicit equality in `validRow`; lifecycle regression. | FIXED |
| EB-FIND-003 | MEDIUM | RPC responses did not bind request IDs or strictly validate envelopes/blocks. | Strict JSON-RPC ID/version/result-error/block validation; malicious server tests. | FIXED |
| EB-FIND-004 | LOW | HTTP decoding could replace invalid UTF-8. | Fatal UTF-8 decoder and raw-socket regression. | FIXED |
| EB-FIND-005 | MEDIUM | Local signer accepted weak path/file/key assumptions. | regular-file/symlink/permission/map/Ed25519 validation; adversarial file tests. | FIXED |
| EB-FIND-006 | MEDIUM | Reference service could start without acknowledging local-test signer/runtime assumptions. | mandatory `EFFECTBIND_RUNTIME_MODE=LOCAL_CONTROLLED_TEST`; process regression. | FIXED |
| EB-FIND-007 | LOW | Windows 8.3 path and `realpath` mismatch rejected a legitimate key file. | platform-correct path handling while retaining `lstat` symlink rejection. | FIXED |

Manual review followed request → validation/scope → independent proof → scope/node locks → nonce reservation → key/signature → persistence → registration → Guard/Safe → reconciliation/finalization. Administrative paths use the same scope-lock order. Uncertainty rejects authorization; no fallback PASS was found.

## Slither triage

| Target/finding | Classification | Justification |
|---|---|---|
| EffectBindGuard: 2 timestamp findings | ACCEPTED_LIMITATION | `validAfter`/`validUntil` intentionally use Safe execution block time; bounded consensus timestamp latitude is disclosed. |
| Experimental Guard: timestamp | ACCEPTED_LIMITATION | Same expiry design; experimental, not candidate enforcement. |
| Experimental Guard: assembly | FALSE_POSITIVE_WITH_JUSTIFICATION | Assembly reads the exact 36-byte recovery address argument after strict length/selector checks. |
| Experimental Guard: 2 redundant statements | FALSE_POSITIVE_WITH_JUSTIFICATION | Explicitly ignored Safe callback inputs preserve the upstream interface signature. |
| LocalV3Fixture: 2 zero-address checks | OUT_OF_SCOPE_UPSTREAM | Deterministic local test fixture configuration, not deployed candidate code. |
| LocalV3Fixture: timestamp | ACCEPTED_LIMITATION | Test-only deadline behavior. |
| LocalV3Fixture: missing inheritance | OUT_OF_SCOPE_UPSTREAM | Minimal local fixture ABI, not a production interface claim. |

Slither 0.11.3 reported no Critical, High, Medium, reentrancy, or arbitrary-call finding in EffectBindGuard.
