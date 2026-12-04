# EffectBind audit quickstart

EffectBind is narrowly scoped pre-production authorization infrastructure. It independently reconstructs a supported execution, issues a one-time Safe-bound credential only after `VALID/PASS`, and enforces that credential with `EffectBindGuard` on a module-free Safe v1.5.0.

The frozen baseline is `333880294ce3317198f6bec8db455729dd96483b`; the candidate identity is recorded in `AUDIT_TARGET.md` and `audit/MANIFEST.json`. The five highest-priority invariants are EB-INV-001 (PASS-only issuance), 003 (exact Safe binding), 005 (nonce replay exclusion), 010 (no unauthorized inner execution), and 013 (no concurrent double issuance).

Start with `SECURITY_CLAIMS.md`, `THREAT_MODEL.md`, `SECURITY_INVARIANTS.md`, `CODE_MAP.md`, and `INTERNAL_SECURITY_REVIEW.md`. Run `npm run audit:verify`; external PostgreSQL/fork checks are deliberately separate under `npm run audit:fork`. This package is not an external audit and does not claim production readiness.

For the current recruitment review, also read [publication status](PUBLICATION_REVIEW.md) and the [historical manifest investigation](HASH_DISCREPANCY_INVESTIGATION.md). The original manifest has diagnosed byte discrepancies and is preserved as historical evidence. `audit:manifest` generates files; it is not a read-only integrity check. Use `node audit/scripts/verify-historical-manifest.mjs` for the investigation and `node audit/scripts/publication-manifest.mjs --check` for the separate current candidate.
