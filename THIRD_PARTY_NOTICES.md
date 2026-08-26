# Third-party notices and provenance

This repository does not vendor third-party source code, contract source, ABI files, or binary dependencies.

The optional development dependencies declared in `package.json` are not included in this repository:

| Package | Version | Declared upstream license | Purpose |
| --- | --- | --- | --- |
| TypeScript | 5.7.2 | Apache-2.0 | Reference-client type checking |
| ts-node | 10.9.2 | MIT | Reference-client tests and examples |
| `@types/node` | 22.10.2 | MIT | Node.js type declarations |

Installers and distributors are responsible for obtaining these packages from reviewed sources and retaining their upstream license notices.

Protocol terms and identifiers—including EVM, ERC-20, EIP-712, Safe, X Layer network labels, the `transfer(address,uint256)` signature, and selector `0xa9059cbb`—appear only as interoperability references. No third-party implementation is copied or claimed as XGuard code. Product names and trademarks remain the property of their respective owners.

This notice documents third-party provenance; it does not grant a license to XGuard repository content. XGuard's license strategy remains under review before public release.
