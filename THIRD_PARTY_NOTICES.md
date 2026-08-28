# Third-party notices and provenance

This repository does not vendor third-party source code, contract source, ABI files, or binary dependencies.

The optional development dependencies declared in `package.json` are not included in this repository:

| Package | Version | Declared upstream license | Purpose |
| --- | --- | --- | --- |
| TypeScript | 5.7.2 | Apache-2.0 | Reference-client type checking |
| ts-node | 10.9.2 | MIT | Reference-client tests and examples |
| `@types/node` | 22.10.2 | MIT | Node.js type declarations |

Installers and distributors are responsible for obtaining these packages from reviewed sources and retaining their upstream license notices.

Protocol terms and identifiers—including EVM, ERC-20, Permit2, V2/V3 router labels, EIP-712, Safe, X Layer network labels, selected function signatures, and their standard selectors—appear only as interoperability references. The experimental Guard records Safe transaction-guard callback signatures, the official `ITransactionGuard` interface ID `0xe6d7a83a`, and IERC-165 ID `0x01ffc9a7` for interoperability with the official [Safe GuardManager source](https://github.com/safe-fndn/safe-smart-account/blob/v1.5.0/contracts/base/GuardManager.sol) and [Safe Guard documentation](https://docs.safe.global/advanced/smart-account-guards/smart-account-guard-tutorial). Safe v1.5.0 provenance is limited to the official [release record](https://github.com/safe-fndn/safe-smart-account/releases/tag/v1.5.0); no v1.5.0 end-to-end compatibility claim is made. The included interfaces are minimal original declarations; no Safe implementation, upstream ABI file, contract source, or deployed bytecode is copied or vendored. The dependency-free decoders, offline fixtures, Guard experiment, and compatibility harness are original reference code. Product names and trademarks remain the property of their respective owners.

This notice documents third-party provenance; it does not grant a license to XGuard repository content. XGuard's license strategy remains under review before public release.
