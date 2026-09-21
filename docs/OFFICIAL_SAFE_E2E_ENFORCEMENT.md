# Official Safe v1.5.0 enforcement

## Scope and provenance

This is a narrow, local enforcement reference implementation. Official Safe
v1.5.0 code is locally deployed into Anvil forked from Ethereum Mainnet block
20,000,000. This does **not** mean v1.5.0 existed at that historical block.
All mutable transactions go to a newly started loopback Anvil. Upstream Mainnet
RPC is read-only. No production wallet, funding, deployment or broadcast is used.

The official `safe-global/safe-smart-account` tag `v1.5.0` resolves to
`dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be`. The transitive source closure of
`Safe.sol` and `SafeProxyFactory.sol` is retained unchanged in
`official-safe/vendor`, including upstream LGPL-3.0 license and source headers.
`provenance.json` records SHA-256 of every upstream file. An offline test checks
every hash. No package dependency was installed. Safe is not forked or patched.

Upstream `ModuleManager.sol` and `IModuleManager.sol` contain four trailing-space
lines. The two exact paths have a documented `blank-at-eol` Git attribute exception
to preserve upstream bytes; all source files remain hash-checked. Vendor files
are forced to LF on checkout. Whitespace checking remains enabled elsewhere.

Build: existing Solc 0.8.24, optimizer 200, via-IR, EVM Paris. These are local
builds of official source, **not** a claim that bytecode matches an upstream
deployment artifact built with different compiler settings. Runtime identities
are measured after deployment and compared with the locally compiled artifacts.

## Configuration and identity

Official Safe singleton, official SafeProxyFactory and official SafeProxy are
used. Proxy creation calls `setup` with two deterministic Anvil owners, threshold
2, no setup delegatecall, no fallback handler, no payment and no enabled modules.
The test checks `VERSION()`, threshold, proxy `masterCopy()`, runtime bytecode,
Guard storage slot, module enumeration and fallback slot. Identity is externally
pinned by the caller of the pre-execution verifier; it is not trusted from a proof.

Safe is funded locally. Owners sign real EIP-712 Safe transactions through local
Anvil signing: WETH `deposit`, exact finite router `approve`, then Safe self-call
`setGuard`. No direct modification of the Safe Guard storage slot is used.

## Module-free enforcement boundary

**Enforcement acceptance applies only to an official Safe v1.5.0 with no enabled
modules and no fallback handler. A Module Guard is not implemented or installed.**

Zero modules are checked in the Guard constructor, in the ERC-165 interface check
called by official `setGuard` during installation, and at each pre-hook. This
closes the deploy-to-install module activation gap. Every Safe self-call except
exact recovery is rejected, even if an issuer mistakenly registers a credential.
Thus `enableModule`, `disableModule`, `setModuleGuard`, owner changes, threshold
changes and fallback/Guard changes cannot ride an ordinary swap credential.
CALL-only enforcement rejects delegatecall. Existing module-enabled accounts are
out of scope, not purported to be protected.

## Pre-execution prediction, independent proof and registration

`official-safe/js/authorization.mjs` accepts an exact future Safe transaction,
owner signatures, externally pinned Manifest/registry and Safe/protocol identity.
It requires zero value, CALL, no gas refund, the pinned classic SwapRouter and
the supported WETH/USDC fee-500 tuple. It re-observes current protocol identities.

Prediction uses a disposable snapshot of the prepared, Guard-installed Safe:

1. Record block, assets, exact transaction hash and Guard runtime identity.
2. Temporarily replace **only the Guard runtime** with `ShadowGuard`, a no-op
   used exclusively inside that snapshot. Safe storage, nonce, owner validation,
   proxy code and protocol contracts are not bypassed or impersonated.
3. Execute the exact signed official Safe transaction. Collect actual router
   subtree, pool/token calls, returned output and Safe/recipient balances.
4. Revert the snapshot in `finally`. Assert original Guard code, block, balances
   and Safe nonce are restored, including on simulation failure.

This is explicitly counterfactual prediction, not an enforcement test. No ordinary
credential is issued for the shadow operation. The separately executed canonical
transaction uses the real Guard. The verifier repeats the prediction from the
externally selected current state, reconstructs the existing consequence graph
and containment, regenerates the deterministic proof, and verifies it. It rejects
stale anchors, substituted inputs, incomplete observations and invalid proof.
The old direct-EOA raw-evidence format is not relabeled as Safe evidence.

The envelope is domain-separated Ed25519 signed. Verification requires an
externally supplied, non-revoked issuer key scoped to the exact on-chain authorizer
and protocol profile. Even an authentic signature over fabricated observations
cannot bypass independent snapshot replay and proof reconstruction. Tests use
ephemeral local keys generated in memory and never persisted.

Only independently VALID plus PASS can produce registration calldata. The
credential commits to proof, Manifest, raw prediction/evidence, combined Safe and
Uniswap identity, predicted effects, exact Safe hash/nonce, unique ID, issuer epoch
and freshness. Expiry is bounded by 60 seconds, Manifest validity and swap
deadline, whichever ends first. On-chain registration is restricted to the
configured runtime authorizer and requires the PASS discriminator and nonzero
fingerprints. The contract does **not** verify the full semantic proof itself.
A compromised authorized issuer remains a critical explicit trust boundary.

## Official nonce, signature and one-time lifecycle

Official `Safe.execTransaction` computes the hash with `nonce++`, checks native
owner signatures, then invokes the Guard. The Guard binds `Safe.nonce() - 1`
through official `getTransactionHash`. EIP-712 includes Safe/chain, target, value,
data, operation, Safe gas, base gas, gas price, gas token, refund receiver and nonce.
An `Admitted` event records executing nonce N and callback-visible N+1.

State is NONE → AUTHORIZED → IN_FLIGHT → FINALIZED_SUCCESS/FINALIZED_FAILURE.
Explicit revocation is terminal. IDs cannot be re-registered. Pending transaction
identity rejects reentrant admission, and the post-hook must match the admitted
hash. Successful use cannot be replayed, including identical calldata at N+1.

For a failing inner call with nonzero Safe gas, official Safe may complete with
`success=false`: the credential is finalized as failure, nonce advances and it
cannot be reused. If the entire Safe transaction reverts, EVM atomicity restores
nonce, credential and pending state. Such a transaction did not commit a use;
its authorization remains active until expiry/revocation. This is deliberate,
not an off-chain durable replay guarantee.

Issuer rotation is owner-controlled through the Safe. While guarded, pending
state prevents rotating the authorizer during a normal execution. Owners first
perform exact recovery, rotate while unguarded, then reinstall after configuration
checks. Rotation increments an epoch; earlier credentials cease to be valid.
This small local mechanism is not a production key-lifecycle service.

## Positive and negative acceptance

The positive fork path executes 0.01 WETH through the real classic SwapRouter,
fee-500 pool, and returns USDC to the same Safe. The test verifies both Guard
callbacks surround the router call, exact nonce transition, terminal credential,
zero pending state, exact allowance consumption, and material prediction versus
actual match. The complete compact router-call subtree is also compared, excluding
gas counters. No universal EVM effect-coverage claim follows from this one profile.

Fork negatives cover missing credential, over-limit and wrong-recipient VIOLATION,
unsupported-registry UNDETERMINED, stale evidence, wrong identity/chain, proof
and observation mutations, all ten Safe transaction fields, expired credential,
unknown issuer, wrong Safe, replay, next-nonce identical calldata, and insufficient,
wrong, corrupt or incorrectly ordered owner signatures. Rejection checks require
outer revert, unchanged Safe nonce and protected assets, and no router entry.

Separate offline tests still use **official Safe**, not the simplified harness:
native-signature reentrancy, inner failure, outer rollback, issuer revocation and
rotation, ID reuse, zero proof binding, module-present activation, deployment/install
race, all authority self-call negatives and recovery field mutations. Lifecycle
fault-injection credentials in these tests are intentionally issuer-registered
synthetic commitments, not claimed economic PASS proofs.

## Recovery

The only ordinary-credential exception is `to=Safe`, value 0, CALL, exactly 36
bytes encoding `setGuard(address(0))`, with zero base gas, gas price, gas token and
refund receiver. Native 2/2 owner signatures remain mandatory. Nonzero guard,
module/owner/threshold management, wrong selector, trailing calldata, wrong target,
value, operation or refund fields do not receive the bypass. The test removes
the Guard through official Safe and then executes a harmless signed transaction.
Recovery is an intentional owner opt-out: enforcement does not continue after
owners remove the Guard. It is not protection against both owners choosing removal.

## Reproduce

Existing local Foundry/Solc and reference-client tooling are required. No install
is performed by these commands.

```powershell
npm run safe:official:test
$env:EFFECTBIND_ENABLE_SAFE_FORK='1'
$env:EFFECTBIND_ALLOW_PUBLIC_RPC='1'
npm run safe:official:fork
```

Alternatively configure a read-only archive RPC with `EFFECTBIND_ETHEREUM_RPC_URL`.
The fork test checks the exact block hash before starting local Anvil. The default
suite skips external fork acceptance unless explicitly enabled; a skip is not a pass.
The runner prints `OFFICIAL_SAFE_ACCEPTANCE_JSON` with identities, bindings and
actual effects. Generated compiler output is ignored. The original experimental
Guard corpus remains a separate regression gate.

The recorded successful run is in [acceptance.json](../official-safe/acceptance.json).
It is a bounded historical test record, not a live network assertion. Ephemeral
proof keys cause proof/credential fingerprints to vary across fresh runs.

Final unique counts: 281 retained kernel/adapter/proof/trust/runtime, 6 reference
client, 47 local evidence/provider, 7 official Uniswap fork, 35 experimental Guard,
28 official Safe Solidity and 31 official Safe source/fork tests: 435 passes,
zero failures. Default `evidence:test` reports two optional skips; the official
Uniswap fork was explicitly run separately. Default `safe:official:test` skips
fork acceptance; the explicit fork command passed all 31 checks.

## Limitations

Upstream archive RPC and local Anvil are trusted, not consensus-authenticated.
Snapshot replay is an isolated acceptance method, not production mempool-state
prediction. Canonical execution here is serial; concurrent state changes between
verification, registration and execution are not solved. The Guard enforces a
trusted bounded commitment, not on-chain economic postconditions or proof validity.
Owner signatures and trusted issuer approval are separate necessary authorities.

No Module Guard, arbitrary fallback support, multicall, Universal Router, Permit2,
arbitrary nested execution, general token semantics, broad protocol coverage,
production credential service, hardened key custody, durable off-chain replay,
external security audit or production deployment is demonstrated. Guard credential
storage grows with authorizations; pruning/operational availability is future work.
No source verification result implies those missing guarantees.
