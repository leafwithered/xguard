# Public repository validation

Run the deterministic, offline, read-only checks from the repository root:

```text
npm run validate
```

For machine-readable output:

```text
node scripts/validation/validate-public-repository.mjs --json
```

The validator uses only Node.js built-in modules. It parses every JSON file and the JSON-compatible OpenAPI document, resolves internal OpenAPI references, checks schema references, validates the indexed outcome fixtures, resolves relative Markdown links, confirms excluded paths are absent, and scans for publication-boundary, wallet-provenance, privacy, and secret-shaped patterns.

A passing result establishes consistency only within those checks. It is not a security audit, formal verification, cryptographic verification, semantic conformance proof, or production-readiness finding.
