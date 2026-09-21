# V3 exact-input-single profile boundary

Target interface:

```text
exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))
selector: 0x414bf389
```

The tuple is tokenIn, tokenOut, fee, recipient, deadline, amountIn,
amountOutMinimum and sqrtPriceLimitX96. The existing strict decoder is reused.
Malformed ABI, trailing words and alternate selectors do not gain support.

## Local fixture role

`LOCAL_V3_FIXTURE_V1` is the only executable evidence profile in this slice.
It deploys the repository's LocalToken and LocalV3Router source to Anvil.
Addresses are obtained from deployment receipts. Router and both token runtime
code fingerprints come from the freshly compiled artifacts, not from addresses
or caller-submitted proofs. The registry also pins the observed router Keccak
code hash. Chain, target and token identities are explicit external configuration.

The local fixture moves amountIn from the sender to the router and sends
2 * amountIn to the decoded recipient. It checks the configured pair, deadline,
minimum output and transfer success. Finite allowance decreases by amountIn;
maximum allowance remains unchanged. Tests observe state, not just return values.

This two-for-one output rule is a property of the controlled fixture only.
It is **not Uniswap pricing**, an AMM, a pool, or a prediction of real swap output.
The fixture ignores fee and sqrtPriceLimitX96 beyond ABI decoding; these fields
remain transaction-bound but their real Uniswap semantics are not implemented.
It cannot be used as a semantic profile for an official router merely by changing
the configured address/hash.

## Official fork role

`ETHEREUM_UNISWAP_V3_EXACT_INPUT_SINGLE_V1` is a distinct narrow admission:

```text
chain: Ethereum 1
fork block: 20000000
router: 0xe592427a0aece92de3edee1f18e0157c05861564
factory: 0x1f98431c8ad98523631ae4a59f267346ea31f984
tokenIn: WETH 0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2
tokenOut: USDC 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48
fee: 500
pool: 0x88e6a0c2ddd26feeb64f039a2c41296fcb3f5640
```

Admission rechecks code hashes, router `factory()`/`WETH9()`, Factory `getPool`,
and pool `factory/token0/token1/fee/liquidity`. Fee tiers 500, 3000 and 10000 are
discovered; highest observed liquidity selects 500. USDC's ZeppelinOS proxy
implementation slot and implementation code are also bound.

The semantic side derives the target, token pair, amountIn, recipient, deadline,
minimum, fee and effect structure from verified identity plus calldata. The
execution side separately observes balances, allowance, receipt, call trace and
top-level return. Return amountOut must equal recipient USDC delta; exact
allowance consumption must equal WETH outflow. A successful swap can still be
VIOLATION when amount or recipient is unauthorized.

Official-router tests also prove real reverts and rollback for impossible minOut
and expired deadline. An untrusted EOA can accept identical calldata at the EVM
level but cannot enter the official profile.

## Unsupported

Other Uniswap routes, arbitrary multicalls, Universal Router,
aggregators, arbitrary nested execution, general proxy semantics, upgradeable/token callbacks,
fee-on-transfer tokens, rebasing tokens, unusual return conventions and arbitrary
third-party token code are outside this verified profile. Native-value transfers
are unsupported. Full execution gas/native-balance accounting is not modeled.

The trusted-code admission boundary must reject these cases. Missing or unknown
observations become incomplete coverage and UNDETERMINED; signatures do not expand
semantic coverage. No production deployment or live Mainnet transaction has been
performed. See [evidence and trust model](REAL_EVM_EVIDENCE_V1.md).
