export const ADDRESSES = Object.freeze({
  treasury: "0x1111111111111111111111111111111111111111",
  usdc: "0x2222222222222222222222222222222222222222",
  dai: "0x3333333333333333333333333333333333333333",
  weth: "0x4444444444444444444444444444444444444444",
  spender: "0x5555555555555555555555555555555555555555",
  router: "0x6666666666666666666666666666666666666666",
  pool: "0x7777777777777777777777777777777777777777",
  novel: "0x8888888888888888888888888888888888888888",
  attacker: "0x9999999999999999999999999999999999999999"
});

const token = (address) => ({ assetType: "TOKEN", address });
const subjectScope = () => ({ type: "AUTHORIZING_SUBJECT" });

export function treasuryManifest(overrides = {}) {
  const base = {
    manifestType: "xguard-authorization-manifest-v0.4",
    authorizationId: "auth.treasury.synthetic",
    chainScope: { type: "EVM_CHAIN_ID", chainId: 196 },
    subject: ADDRESSES.treasury,
    action: "SWAP",
    rootTargetScope: { mode: "ONLY", targets: [ADDRESSES.router] },
    nestedTargetScope: { mode: "ONLY", targets: [ADDRESSES.pool] },
    recipientScope: { mode: "ONLY", recipients: [ADDRESSES.treasury] },
    assetOutflowScope: { mode: "CLOSED", accountScope: subjectScope(), allowedAssets: [token(ADDRESSES.usdc)] },
    approvalPolicy: { mode: "CLOSED_SET", approvals: [{ owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), spender: ADDRESSES.spender, maxRawAmount: "100" }] },
    operatorPolicy: { mode: "FORBID_ALL" },
    authorityChangePolicy: { mode: "FORBID_ALL" },
    allowanceChangePolicy: { rules: [
      { type: "FORBID_INCREASE", owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), spender: ADDRESSES.spender },
      { type: "MAX_FINAL_ALLOWANCE", owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), spender: ADDRESSES.spender, rawAmount: "100" },
      { type: "MAX_ALLOWANCE_INCREASE", owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), spender: ADDRESSES.spender, rawAmount: "100" },
      { type: "REQUIRE_ZERO_POST_ALLOWANCE", owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), spender: ADDRESSES.spender }
    ] },
    validity: { validAfter: "100", validUntil: "500" },
    unknownEffectPolicy: "DENY",
    constraints: [
      { type: "MAX_ASSET_OUTFLOW", accountScope: subjectScope(), asset: token(ADDRESSES.usdc), rawAmount: "10000" },
      { type: "MIN_ASSET_INFLOW", accountScope: subjectScope(), asset: token(ADDRESSES.weth), rawAmount: "3" },
      { type: "FORBID_ASSET_OUTFLOW", accountScope: subjectScope(), asset: token(ADDRESSES.dai) }
    ]
  };
  return structuredClone({ ...base, ...overrides });
}

function baseExecution() {
  return {
    executionType: "xguard-synthetic-execution-v0.1",
    chainId: 196,
    subject: ADDRESSES.treasury,
    action: "SWAP",
    rootTarget: ADDRESSES.router,
    nestedTargets: [ADDRESSES.pool],
    semanticProfile: "SYNTHETIC_REFERENCE_EFFECT_PROFILE_V01",
    coverageComplete: true,
    operations: [
      { type: "ASSET_OUTFLOW", asset: token(ADDRESSES.usdc), rawAmount: "9500", from: ADDRESSES.treasury, to: ADDRESSES.router },
      { type: "ASSET_INFLOW", asset: token(ADDRESSES.weth), rawAmount: "4", from: ADDRESSES.pool, to: ADDRESSES.treasury },
      { type: "ALLOWANCE_CHANGE", owner: ADDRESSES.treasury, asset: token(ADDRESSES.usdc), spender: ADDRESSES.spender, persistence: "PERSISTENT", stateBinding: "allowance-state" }
    ]
  };
}

export function passExecution() {
  return structuredClone(baseExecution());
}

export function violationExecution() {
  const execution = baseExecution();
  execution.operations[0].rawAmount = "8000";
  return structuredClone(execution);
}

export function unknownExecution() {
  const execution = baseExecution();
  execution.operations.push({ type: "UNKNOWN_EFFECT", target: ADDRESSES.novel, callIdentity: "0xdeadbeef", reasonCode: "UNSUPPORTED_PROTOCOL_SEMANTICS", unresolvedEvidence: "unsupported nested protocol semantics" });
  return structuredClone(execution);
}

export function context(overrides = {}) {
  return { chainId: 196, subject: ADDRESSES.treasury, evaluatedAtUnixSeconds: "200", ...overrides };
}

export function syntheticStateContext(overrides = {}) {
  return {
    stateContextType: "xguard-synthetic-state-context-v0.1",
    bindings: [{ bindingType: "SYNTHETIC_SNAPSHOT", reference: "allowance-state", value: { beforeRawAmount: "0", afterRawAmount: "0" } }],
    ...overrides
  };
}

export function violationStateContext() {
  return syntheticStateContext({
    bindings: [{ bindingType: "SYNTHETIC_SNAPSHOT", reference: "allowance-state", value: { beforeRawAmount: "0", afterRawAmount: ((1n << 256n) - 1n).toString(10) } }]
  });
}
