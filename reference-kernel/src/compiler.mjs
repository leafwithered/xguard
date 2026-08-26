import {
  assertArray,
  assertExactKeys,
  assertObject,
  assetKey,
  normalizeAccountScope,
  normalizeAddress,
  normalizeAsset,
  normalizeTokenAsset,
  normalizeUint,
  normalizeUint64,
  uniqueSorted
} from "./values.mjs";

const ACTIONS = new Set(["SWAP", "ASSET_TRANSFER", "APPROVAL", "WRAP", "UNWRAP", "CONTRACT_CALL"]);
const ALLOWANCE_TYPES = new Set(["FORBID_INCREASE", "MAX_FINAL_ALLOWANCE", "MAX_ALLOWANCE_INCREASE", "REQUIRE_ZERO_POST_ALLOWANCE"]);
const STATE_REQUIREMENTS = new Map([
  ["FORBID_APPROVAL_GRANT", "PRE_AND_POST_STATE"],
  ["CLOSED_APPROVAL_SET", "PRE_AND_POST_STATE"],
  ["FORBID_OPERATOR_GRANT", "PRE_AND_POST_STATE"],
  ["CLOSED_OPERATOR_SET", "PRE_AND_POST_STATE"],
  ["FORBID_AUTHORITY_CHANGE", "PRE_AND_POST_STATE"],
  ["FORBID_INCREASE", "PRE_AND_POST_STATE"],
  ["MAX_FINAL_ALLOWANCE", "POST_STATE"],
  ["MAX_ALLOWANCE_INCREASE", "PRE_AND_POST_STATE"],
  ["REQUIRE_ZERO_POST_ALLOWANCE", "POST_STATE"]
]);

function normalizeAddresses(values, label, minimum = 0) {
  const normalized = assertArray(values, label).map((value, index) => normalizeAddress(value, `${label}[${index}]`));
  if (normalized.length < minimum) throw new TypeError(`${label} requires at least ${minimum} item(s)`);
  return uniqueSorted(normalized, (value) => value, label);
}

function normalizeApprovalPolicy(value) {
  const policy = assertObject(value, "manifest.approvalPolicy");
  if (policy.mode === "FORBID_ALL") {
    assertExactKeys(policy, ["mode"], "manifest.approvalPolicy");
    return { mode: "FORBID_ALL" };
  }
  if (policy.mode !== "CLOSED_SET") throw new TypeError("manifest.approvalPolicy.mode is unsupported");
  assertExactKeys(policy, ["mode", "approvals"], "manifest.approvalPolicy");
  const approvals = assertArray(policy.approvals, "manifest.approvalPolicy.approvals").map((entry, index) => {
    const item = assertObject(entry, `manifest.approvalPolicy.approvals[${index}]`);
    assertExactKeys(item, ["owner", "asset", "spender", "maxRawAmount"], `approval[${index}]`);
    return {
      owner: normalizeAddress(item.owner, `approval[${index}].owner`),
      asset: normalizeTokenAsset(item.asset, `approval[${index}].asset`),
      spender: normalizeAddress(item.spender, `approval[${index}].spender`),
      maxRawAmount: normalizeUint(item.maxRawAmount, `approval[${index}].maxRawAmount`)
    };
  });
  return { mode: "CLOSED_SET", approvals: uniqueSorted(approvals, (entry) => `${entry.owner}|${assetKey(entry.asset)}|${entry.spender}`, "approvalPolicy.approvals") };
}

function normalizeOperatorPolicy(value) {
  const policy = assertObject(value, "manifest.operatorPolicy");
  if (policy.mode === "FORBID_ALL") {
    assertExactKeys(policy, ["mode"], "manifest.operatorPolicy");
    return { mode: "FORBID_ALL" };
  }
  if (policy.mode !== "CLOSED_SET") throw new TypeError("manifest.operatorPolicy.mode is unsupported");
  assertExactKeys(policy, ["mode", "operators"], "manifest.operatorPolicy");
  const operators = assertArray(policy.operators, "manifest.operatorPolicy.operators").map((entry, index) => {
    const item = assertObject(entry, `manifest.operatorPolicy.operators[${index}]`);
    assertExactKeys(item, ["owner", "asset", "operator"], `operator[${index}]`);
    return {
      owner: normalizeAddress(item.owner, `operator[${index}].owner`),
      asset: normalizeTokenAsset(item.asset, `operator[${index}].asset`),
      operator: normalizeAddress(item.operator, `operator[${index}].operator`)
    };
  });
  return { mode: "CLOSED_SET", operators: uniqueSorted(operators, (entry) => `${entry.owner}|${assetKey(entry.asset)}|${entry.operator}`, "operatorPolicy.operators") };
}

function normalizeAuthorityChangePolicy(value) {
  const policy = assertObject(value, "manifest.authorityChangePolicy");
  assertExactKeys(policy, ["mode"], "manifest.authorityChangePolicy");
  if (policy.mode !== "FORBID_ALL") throw new TypeError("manifest.authorityChangePolicy supports only FORBID_ALL in v0.4");
  return { mode: "FORBID_ALL" };
}

function normalizeAllowanceChangePolicy(value) {
  const policy = assertObject(value, "manifest.allowanceChangePolicy");
  assertExactKeys(policy, ["rules"], "manifest.allowanceChangePolicy");
  const values = policy.rules;
  const rank = { FORBID_INCREASE: 0, MAX_FINAL_ALLOWANCE: 1, MAX_ALLOWANCE_INCREASE: 2, REQUIRE_ZERO_POST_ALLOWANCE: 3 };
  const constraints = assertArray(values, "manifest.allowanceChangePolicy.rules").map((entry, index) => {
    const item = assertObject(entry, `manifest.allowanceChangePolicy.rules[${index}]`);
    if (!ALLOWANCE_TYPES.has(item.type)) throw new TypeError(`allowanceChangePolicy.rules[${index}].type is unsupported`);
    assertExactKeys(item, item.type === "MAX_FINAL_ALLOWANCE" || item.type === "MAX_ALLOWANCE_INCREASE" ? ["type", "owner", "asset", "spender", "rawAmount"] : ["type", "owner", "asset", "spender"], `allowanceChangePolicy.rules[${index}]`);
    const normalized = {
      type: item.type,
      owner: normalizeAddress(item.owner, `allowanceChangePolicy.rules[${index}].owner`),
      asset: normalizeTokenAsset(item.asset, `allowanceChangePolicy.rules[${index}].asset`),
      spender: normalizeAddress(item.spender, `allowanceChangePolicy.rules[${index}].spender`)
    };
    if (item.type === "MAX_FINAL_ALLOWANCE" || item.type === "MAX_ALLOWANCE_INCREASE") {
      normalized.rawAmount = normalizeUint(item.rawAmount, `allowanceChangePolicy.rules[${index}].rawAmount`);
    }
    return normalized;
  });
  return { rules: uniqueSorted(constraints, (entry) => `${rank[entry.type]}|${entry.owner}|${assetKey(entry.asset)}|${entry.spender}`, "allowanceChangePolicy.rules") };
}

function normalizeAssetConstraints(values) {
  const rank = { FORBID_ASSET_OUTFLOW: 0, MAX_ASSET_OUTFLOW: 1, MIN_ASSET_INFLOW: 2 };
  const constraints = assertArray(values, "manifest.constraints").map((entry, index) => {
    const item = assertObject(entry, `manifest.constraints[${index}]`);
    if (!(item.type in rank)) throw new TypeError(`constraints[${index}].type is unsupported`);
    assertExactKeys(item, item.type === "FORBID_ASSET_OUTFLOW" ? ["type", "accountScope", "asset"] : ["type", "accountScope", "asset", "rawAmount"], `constraints[${index}]`);
    const normalized = {
      type: item.type,
      accountScope: normalizeAccountScope(item.accountScope, `constraints[${index}].accountScope`),
      asset: normalizeAsset(item.asset, `constraints[${index}].asset`)
    };
    if (item.type !== "FORBID_ASSET_OUTFLOW") normalized.rawAmount = normalizeUint(item.rawAmount, `constraints[${index}].rawAmount`);
    return normalized;
  });
  return uniqueSorted(constraints, (entry) => `${rank[entry.type]}|${JSON.stringify(entry.accountScope)}|${assetKey(entry.asset)}`, "constraints");
}

export function normalizeManifest(input) {
  const manifest = assertObject(input, "manifest");
  assertExactKeys(manifest, ["manifestType", "authorizationId", "chainScope", "subject", "action", "rootTargetScope", "nestedTargetScope", "recipientScope", "assetOutflowScope", "approvalPolicy", "operatorPolicy", "authorityChangePolicy", "allowanceChangePolicy", "validity", "unknownEffectPolicy", "constraints"], "manifest");
  if (manifest.manifestType !== "xguard-authorization-manifest-v0.4") throw new TypeError("unsupported manifestType");
  if (typeof manifest.authorizationId !== "string" || !/^[A-Za-z0-9._:-]{1,64}$/u.test(manifest.authorizationId)) throw new TypeError("invalid authorizationId");
  const chainScope = assertObject(manifest.chainScope, "manifest.chainScope");
  assertExactKeys(chainScope, ["type", "chainId"], "manifest.chainScope");
  if (chainScope.type !== "EVM_CHAIN_ID" || !Number.isSafeInteger(chainScope.chainId) || chainScope.chainId < 1) throw new TypeError("invalid chainScope");
  if (!ACTIONS.has(manifest.action)) throw new TypeError("unsupported action");
  const rootTargetScope = assertObject(manifest.rootTargetScope, "manifest.rootTargetScope");
  assertExactKeys(rootTargetScope, ["mode", "targets"], "manifest.rootTargetScope");
  if (rootTargetScope.mode !== "ONLY") throw new TypeError("rootTargetScope must use ONLY");
  const nestedTargetScope = assertObject(manifest.nestedTargetScope, "manifest.nestedTargetScope");
  assertExactKeys(nestedTargetScope, ["mode", "targets"], "manifest.nestedTargetScope");
  if (!new Set(["ONLY", "NOT_CONSTRAINED"]).has(nestedTargetScope.mode)) throw new TypeError("unsupported nestedTargetScope mode");
  const recipientScope = assertObject(manifest.recipientScope, "manifest.recipientScope");
  assertExactKeys(recipientScope, ["mode", "recipients"], "manifest.recipientScope");
  if (!new Set(["ONLY", "NOT_APPLICABLE"]).has(recipientScope.mode)) throw new TypeError("unsupported recipientScope mode");
  const assetOutflowScope = assertObject(manifest.assetOutflowScope, "manifest.assetOutflowScope");
  assertExactKeys(assetOutflowScope, ["mode", "accountScope", "allowedAssets"], "manifest.assetOutflowScope");
  if (assetOutflowScope.mode !== "CLOSED") throw new TypeError("assetOutflowScope must be CLOSED");
  const validity = assertObject(manifest.validity, "manifest.validity");
  assertExactKeys(validity, ["validAfter", "validUntil"], "manifest.validity");
  if (!new Set(["DENY", "REQUIRE_REVIEW"]).has(manifest.unknownEffectPolicy)) throw new TypeError("unsupported unknownEffectPolicy");

  const normalized = {
    manifestType: manifest.manifestType,
    authorizationId: manifest.authorizationId,
    chainScope: { type: "EVM_CHAIN_ID", chainId: chainScope.chainId },
    subject: normalizeAddress(manifest.subject, "manifest.subject"),
    action: manifest.action,
    rootTargetScope: { mode: "ONLY", targets: normalizeAddresses(rootTargetScope.targets, "rootTargetScope.targets", 1) },
    nestedTargetScope: { mode: nestedTargetScope.mode, targets: normalizeAddresses(nestedTargetScope.targets, "nestedTargetScope.targets") },
    recipientScope: { mode: recipientScope.mode, recipients: normalizeAddresses(recipientScope.recipients, "recipientScope.recipients", recipientScope.mode === "ONLY" ? 1 : 0) },
    assetOutflowScope: {
      mode: "CLOSED",
      accountScope: normalizeAccountScope(assetOutflowScope.accountScope, "assetOutflowScope.accountScope"),
      allowedAssets: uniqueSorted(assertArray(assetOutflowScope.allowedAssets, "assetOutflowScope.allowedAssets").map((asset, index) => normalizeAsset(asset, `allowedAssets[${index}]`)), assetKey, "allowedAssets")
    },
    approvalPolicy: normalizeApprovalPolicy(manifest.approvalPolicy),
    operatorPolicy: normalizeOperatorPolicy(manifest.operatorPolicy),
    authorityChangePolicy: normalizeAuthorityChangePolicy(manifest.authorityChangePolicy),
    allowanceChangePolicy: normalizeAllowanceChangePolicy(manifest.allowanceChangePolicy),
    validity: { validAfter: normalizeUint64(validity.validAfter, "validity.validAfter"), validUntil: normalizeUint64(validity.validUntil, "validity.validUntil") },
    unknownEffectPolicy: manifest.unknownEffectPolicy,
    constraints: normalizeAssetConstraints(manifest.constraints)
  };
  if (BigInt(normalized.validity.validAfter) > BigInt(normalized.validity.validUntil)) throw new TypeError("validAfter must not exceed validUntil");
  if (normalized.nestedTargetScope.mode === "NOT_CONSTRAINED" && normalized.nestedTargetScope.targets.length !== 0) throw new TypeError("NOT_CONSTRAINED nested targets must be empty");
  if (normalized.recipientScope.mode === "NOT_APPLICABLE" && normalized.recipientScope.recipients.length !== 0) throw new TypeError("NOT_APPLICABLE recipients must be empty");
  const recipientActions = new Set(["SWAP", "ASSET_TRANSFER", "WRAP", "UNWRAP"]);
  if (recipientActions.has(normalized.action) !== (normalized.recipientScope.mode === "ONLY")) throw new TypeError(`recipientScope mode is invalid for action ${normalized.action}`);
  if (recipientActions.has(normalized.action) && normalized.assetOutflowScope.allowedAssets.length === 0) throw new TypeError(`${normalized.action} requires at least one allowed outflow asset`);
  const hasOutflowBound = normalized.constraints.some((constraint) => constraint.type === "MAX_ASSET_OUTFLOW" || constraint.type === "FORBID_ASSET_OUTFLOW");
  const hasMinimumInflow = normalized.constraints.some((constraint) => constraint.type === "MIN_ASSET_INFLOW");
  if (new Set(["SWAP", "WRAP", "UNWRAP"]).has(normalized.action) && (!hasOutflowBound || !hasMinimumInflow)) throw new TypeError(`${normalized.action} requires an outflow bound and minimum inflow`);
  if (normalized.action === "ASSET_TRANSFER" && !hasOutflowBound) throw new TypeError("ASSET_TRANSFER requires an outflow bound");
  if (normalized.action === "APPROVAL") {
    const approvalCount = normalized.approvalPolicy.mode === "CLOSED_SET" ? normalized.approvalPolicy.approvals.length : 0;
    const operatorCount = normalized.operatorPolicy.mode === "CLOSED_SET" ? normalized.operatorPolicy.operators.length : 0;
    if (approvalCount + operatorCount === 0) throw new TypeError("APPROVAL requires at least one closed approval or operator entry");
  }
  return normalized;
}

export function compileManifest(input) {
  const manifest = normalizeManifest(input);
  const invariants = [];
  const add = (invariant) => invariants.push({ stateRequirement: STATE_REQUIREMENTS.get(invariant.type) ?? "NONE", ...invariant });
  add({ type: "CHAIN_EQUALS", chainId: manifest.chainScope.chainId });
  add({ type: "SUBJECT_EQUALS", subject: manifest.subject });
  add({ type: "ALLOWED_ACTION_TYPE", action: manifest.action });
  add({ type: "ALLOWED_ROOT_TARGET", targets: manifest.rootTargetScope.targets });
  add({ type: "NESTED_TARGET_POLICY", mode: manifest.nestedTargetScope.mode, targets: manifest.nestedTargetScope.targets });
  if (manifest.recipientScope.mode === "ONLY") add({ type: "ALLOWED_RECIPIENT", recipients: manifest.recipientScope.recipients });
  add({ type: "CLOSED_ASSET_OUTFLOW_SET", accountScope: manifest.assetOutflowScope.accountScope, assets: manifest.assetOutflowScope.allowedAssets });
  add(manifest.approvalPolicy.mode === "FORBID_ALL" ? { type: "FORBID_APPROVAL_GRANT" } : { type: "CLOSED_APPROVAL_SET", approvals: manifest.approvalPolicy.approvals });
  add(manifest.operatorPolicy.mode === "FORBID_ALL" ? { type: "FORBID_OPERATOR_GRANT" } : { type: "CLOSED_OPERATOR_SET", operators: manifest.operatorPolicy.operators });
  add({ type: "FORBID_AUTHORITY_CHANGE" });
  for (const constraint of manifest.allowanceChangePolicy.rules) add({ ...constraint });
  for (const constraint of manifest.constraints) add({ ...constraint });
  add({ type: "VALID_AFTER", unixSeconds: manifest.validity.validAfter });
  add({ type: "VALID_UNTIL", unixSeconds: manifest.validity.validUntil });
  add({ type: "UNKNOWN_EFFECT_POLICY", policy: manifest.unknownEffectPolicy });
  if (invariants.length > 72) throw new RangeError("compiled invariant count exceeds 72");
  return {
    irType: "xguard-invariant-ir-v0.4",
    sourceManifestType: manifest.manifestType,
    authorizationId: manifest.authorizationId,
    invariants: invariants.map((invariant, index) => ({ id: `inv-${String(index).padStart(3, "0")}`, ...invariant }))
  };
}
