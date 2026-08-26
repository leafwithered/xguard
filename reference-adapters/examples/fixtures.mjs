import { fingerprint } from "../../reference-kernel/src/canonicalize.mjs";
import { normalizeExecution } from "../src/model.mjs";
import { encodeStaticCall, encodeV2SwapExactIn, SELECTORS } from "../src/abi.mjs";
import { ReferenceProfileRegistry } from "../src/registry.mjs";

export const ADDRESSES = Object.freeze({
  treasury: "0x1111111111111111111111111111111111111111",
  usdc: "0x2222222222222222222222222222222222222222",
  dai: "0x3333333333333333333333333333333333333333",
  weth: "0x4444444444444444444444444444444444444444",
  spender: "0x5555555555555555555555555555555555555555",
  routerV2: "0x6666666666666666666666666666666666666666",
  pool: "0x7777777777777777777777777777777777777777",
  unsupported: "0x8888888888888888888888888888888888888888",
  attacker: "0x9999999999999999999999999999999999999999",
  routerV3: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  permit2: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  feeToken: "0xcccccccccccccccccccccccccccccccccccccccc"
});

export const CODE_HASHES = Object.freeze({
  usdc: `0x${"12".repeat(32)}`,
  dai: `0x${"23".repeat(32)}`,
  routerV2: `0x${"34".repeat(32)}`,
  routerV3: `0x${"45".repeat(32)}`,
  permit2: `0x${"56".repeat(32)}`,
  feeToken: `0x${"67".repeat(32)}`
});

const ENTRIES = [
  { chainId: 196, target: ADDRESSES.usdc, runtimeCodeHash: CODE_HASHES.usdc, profile: "TOKEN_AUTHORITY_CHANGE_V01", adapterId: "org.xguard.profile.token-authority", adapterVersion: "0.1.0", assurance: "REFERENCE_PINNED_EXACT", coverage: "COMPLETE" },
  { chainId: 196, target: ADDRESSES.dai, runtimeCodeHash: CODE_HASHES.dai, profile: "ERC20_TRANSFER_V01", adapterId: "org.xguard.profile.erc20-transfer", adapterVersion: "0.1.0", assurance: "REFERENCE_PINNED_EXACT", coverage: "COMPLETE" },
  { chainId: 196, target: ADDRESSES.routerV2, runtimeCodeHash: CODE_HASHES.routerV2, profile: "SWAP_EXACT_IN_V01", adapterId: "org.xguard.profile.swap-exact-in-v2", adapterVersion: "0.1.0", assurance: "REFERENCE_PINNED_EXACT", coverage: "COMPLETE" },
  { chainId: 196, target: ADDRESSES.routerV3, runtimeCodeHash: CODE_HASHES.routerV3, profile: "SWAP_EXACT_IN_V01", adapterId: "org.xguard.profile.swap-exact-in-v3", adapterVersion: "0.1.0", assurance: "REFERENCE_PINNED_EXACT", coverage: "COMPLETE" },
  { chainId: 196, target: ADDRESSES.permit2, runtimeCodeHash: CODE_HASHES.permit2, profile: "TOKEN_AUTHORITY_CHANGE_V01", adapterId: "org.xguard.profile.permit2-authority", adapterVersion: "0.1.0", assurance: "REFERENCE_PINNED_EXACT", coverage: "COMPLETE" },
  { chainId: 196, target: ADDRESSES.feeToken, runtimeCodeHash: CODE_HASHES.feeToken, profile: "ERC20_TRANSFER_V01", adapterId: "org.xguard.profile.fee-token", adapterVersion: "0.1.0", assurance: "ABI_ONLY", coverage: "PARTIAL" }
];

export function registry() { return new ReferenceProfileRegistry(structuredClone(ENTRIES)); }
export function registryEntries() { return structuredClone(ENTRIES); }

const token = (address) => ({ assetType: "TOKEN", address });
const subjectScope = () => ({ type: "AUTHORIZING_SUBJECT" });

export function treasuryManifest() {
  return {
    manifestType: "xguard-authorization-manifest-v0.4", authorizationId: "auth.treasury.reference-profiles", chainScope: { type: "EVM_CHAIN_ID", chainId: 196 },
    subject: ADDRESSES.treasury, action: "SWAP", rootTargetScope: { mode: "ONLY", targets: [ADDRESSES.routerV2, ADDRESSES.routerV3] },
    nestedTargetScope: { mode: "NOT_CONSTRAINED", targets: [] }, recipientScope: { mode: "ONLY", recipients: [ADDRESSES.treasury] },
    assetOutflowScope: { mode: "CLOSED", accountScope: subjectScope(), allowedAssets: [token(ADDRESSES.usdc)] },
    approvalPolicy: { mode: "CLOSED_SET", approvals: [{ owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), spender: ADDRESSES.spender, maxRawAmount: "100" }] },
    operatorPolicy: { mode: "FORBID_ALL" }, authorityChangePolicy: { mode: "FORBID_ALL" },
    allowanceChangePolicy: { rules: [
      { type: "FORBID_INCREASE", owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), spender: ADDRESSES.spender },
      { type: "MAX_FINAL_ALLOWANCE", owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), spender: ADDRESSES.spender, rawAmount: "100" },
      { type: "MAX_ALLOWANCE_INCREASE", owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), spender: ADDRESSES.spender, rawAmount: "100" },
      { type: "REQUIRE_ZERO_POST_ALLOWANCE", owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), spender: ADDRESSES.spender }
    ] },
    validity: { validAfter: "100", validUntil: "500" }, unknownEffectPolicy: "DENY",
    constraints: [
      { type: "MAX_ASSET_OUTFLOW", accountScope: subjectScope(), asset: token(ADDRESSES.usdc), rawAmount: "10000" },
      { type: "MIN_ASSET_INFLOW", accountScope: subjectScope(), asset: token(ADDRESSES.weth), rawAmount: "3" },
      { type: "FORBID_ASSET_OUTFLOW", accountScope: subjectScope(), asset: token(ADDRESSES.dai) }
    ]
  };
}

export function evaluationContext() { return { chainId: 196, subject: ADDRESSES.treasury, evaluatedAtUnixSeconds: "200" }; }

export function v2Calldata(amountIn = "9500", minimum = "3") {
  return encodeV2SwapExactIn({ amountIn, amountOutMinimum: minimum, path: [ADDRESSES.usdc, ADDRESSES.weth], recipient: ADDRESSES.treasury, deadline: "400" });
}

export function v3Calldata(amountIn = "9500", minimum = "3") {
  return encodeStaticCall(SELECTORS.V3_EXACT_INPUT_SINGLE, [ADDRESSES.usdc, ADDRESSES.weth, "3000", ADDRESSES.treasury, "400", amountIn, minimum, "0"], ["address", "address", "uint24", "address", "uint256", "uint256", "uint256", "uint160"]);
}

export function approveCalldata(amount) { return encodeStaticCall(SELECTORS.ERC20_APPROVE, [ADDRESSES.spender, amount], ["address", "uint256"]); }
export function permit2Calldata(amount = "1", expiration = "400") { return encodeStaticCall(SELECTORS.PERMIT2_APPROVE, [ADDRESSES.usdc, ADDRESSES.spender, amount, expiration], ["address", "address", "uint160", "uint48"]); }

function swapCall(route, order = 0, callId = `call-${String(order).padStart(3, "0")}`) {
  return { callId, parentCallId: null, order, to: route === "V3" ? ADDRESSES.routerV3 : ADDRESSES.routerV2, value: "0", data: route === "V3" ? v3Calldata() : v2Calldata(), callType: "CALL" };
}

export function passExecution(route = "V2") {
  return { executionType: "xguard-evm-execution-v0.1", chainId: 196, subject: ADDRESSES.treasury, action: "SWAP", rootCallId: "call-000", calls: [swapCall(route)] };
}

function entryFor(target) { return ENTRIES.find((entry) => entry.target === target); }

function evidenceForCall(call, { outflow = "9500", inflow = "4", allowanceBefore = "0", allowanceAfter = "0", extraDai = false } = {}) {
  const entry = entryFor(call.to);
  const balanceDeltas = [];
  const allowanceObservations = [];
  if (entry?.profile === "SWAP_EXACT_IN_V01") {
    balanceDeltas.push(
      { order: 0, direction: "OUTFLOW", asset: ADDRESSES.usdc, rawAmount: outflow, from: ADDRESSES.treasury, to: ADDRESSES.pool },
      { order: 1, direction: "INFLOW", asset: ADDRESSES.weth, rawAmount: inflow, from: ADDRESSES.pool, to: ADDRESSES.treasury }
    );
    if (extraDai) balanceDeltas.push({ order: 2, direction: "OUTFLOW", asset: ADDRESSES.dai, rawAmount: "1", from: ADDRESSES.treasury, to: ADDRESSES.pool });
    allowanceObservations.push({ order: 0, owner: ADDRESSES.treasury, asset: ADDRESSES.usdc, spender: ADDRESSES.spender, beforeRawAmount: allowanceBefore, afterRawAmount: allowanceAfter });
  } else if (call.to === ADDRESSES.usdc && call.data.startsWith(SELECTORS.ERC20_APPROVE)) {
    allowanceObservations.push({ order: 0, owner: ADDRESSES.treasury, asset: ADDRESSES.usdc, spender: ADDRESSES.spender, beforeRawAmount: allowanceBefore, afterRawAmount: allowanceAfter });
  }
  return { callId: call.callId, runtimeCodeHash: entry?.runtimeCodeHash ?? `0x${"00".repeat(32)}`, adapterId: entry?.adapterId ?? "org.xguard.unknown", adapterVersion: entry?.adapterVersion ?? "0.0.0", coverageStatus: entry?.coverage ?? "UNKNOWN", balanceDeltas, allowanceObservations, permit2Observations: [], provenance: "REFERENCE_OFFLINE_EVIDENCE" };
}

export function evidenceFor(execution, options = {}) {
  const normalized = normalizeExecution(execution);
  return { evidenceType: "xguard-reference-execution-evidence-v0.1", executionFingerprintRef: fingerprint(normalized), calls: normalized.calls.map((call) => evidenceForCall(call, options)) };
}

export function hiddenApprovalScenario() {
  const maximum = ((1n << 256n) - 1n).toString(10);
  const swap = swapCall("V2", 1, "call-001");
  swap.data = v2Calldata("8000");
  const approval = { callId: "call-000", parentCallId: null, order: 0, to: ADDRESSES.usdc, value: "0", data: approveCalldata(maximum), callType: "CALL" };
  const execution = { executionType: "xguard-evm-execution-v0.1", chainId: 196, subject: ADDRESSES.treasury, action: "SWAP", rootCallId: "call-001", calls: [approval, swap] };
  const evidence = evidenceFor(execution, { outflow: "8000", allowanceBefore: maximum, allowanceAfter: maximum });
  evidence.calls.find((item) => item.callId === "call-000").allowanceObservations[0].beforeRawAmount = "0";
  return { execution, evidence };
}

export function unsupportedNestedScenario() {
  const root = swapCall("V2");
  const nested = { callId: "call-001", parentCallId: "call-000", order: 1, to: ADDRESSES.unsupported, value: "0", data: "0xdeadbeef", callType: "CALL" };
  const execution = { ...passExecution(), calls: [root, nested] };
  return { execution, evidence: evidenceFor(execution) };
}
