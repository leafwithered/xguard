# Attack surface

| Surface | Owner/validation |
|---|---|
| HTTP method, headers, body, bearer, idempotency key | untrusted; bounded server, token hash, scope, exact schemas |
| Manifest/proof/package | untrusted; canonical fingerprints, issuer signature, independent reconstruction |
| Safe transaction fields/signatures/calldata | external authority; Safe hash/signatures plus Guard exact binding |
| RPC responses/block/code/receipt | partially trusted; JSON-RPC envelope, chain/block/code/effect checks, quarantine |
| DB rows/migrations | trusted durable boundary; parameterized SQL, constraints, locks, immutable transitions |
| Issuer/signer/runtime metadata | administrator controlled; key type, epoch/status/time and public-key equality |
| Guard callbacks/storage/recovery | Safe-controlled; caller, hash, nonce, state, epoch and exact recovery checks |
| Environment/filesystem/CLI | operator controlled; explicit URLs/paths and local-test mode; not request selectable |

No API field selects an RPC URL, database endpoint, signer path, or filesystem location. Reverse-proxy request-smuggling and production perimeter controls are not claimed.
