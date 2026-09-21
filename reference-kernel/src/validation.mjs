import { canonicalJSONString } from "./canonicalize.mjs";
import { assetKey, calculateDelta } from "./values.mjs";

const ACTIONS = new Set(["SWAP", "ASSET_TRANSFER", "APPROVAL", "WRAP", "UNWRAP", "CONTRACT_CALL"]);
const COVERAGE = new Set(["COMPLETE", "PARTIAL", "UNKNOWN"]);
const CERTAINTY = new Set(["EXACT", "BOUNDED", "PARTIAL", "UNKNOWN"]);
const EFFECT_TYPES = ["ASSET_OUTFLOW", "ASSET_INFLOW", "ALLOWANCE_CHANGE", "AUTHORITY_CHANGE", "UNKNOWN_EFFECT"];
const EFFECT_TYPE_SET = new Set(EFFECT_TYPES);
const STATE_REQUIREMENTS = new Map([
  ["FORBID_APPROVAL_GRANT", "PRE_AND_POST_STATE"], ["CLOSED_APPROVAL_SET", "PRE_AND_POST_STATE"],
  ["FORBID_OPERATOR_GRANT", "PRE_AND_POST_STATE"], ["CLOSED_OPERATOR_SET", "PRE_AND_POST_STATE"],
  ["FORBID_AUTHORITY_CHANGE", "PRE_AND_POST_STATE"], ["FORBID_INCREASE", "PRE_AND_POST_STATE"],
  ["MAX_FINAL_ALLOWANCE", "POST_STATE"], ["MAX_ALLOWANCE_INCREASE", "PRE_AND_POST_STATE"],
  ["REQUIRE_ZERO_POST_ALLOWANCE", "POST_STATE"]
]);
const INVARIANT_RANK = new Map([
  ["CHAIN_EQUALS", 0], ["SUBJECT_EQUALS", 1], ["ALLOWED_ACTION_TYPE", 2], ["ALLOWED_ROOT_TARGET", 3],
  ["NESTED_TARGET_POLICY", 4], ["ALLOWED_RECIPIENT", 5], ["CLOSED_ASSET_OUTFLOW_SET", 6],
  ["FORBID_APPROVAL_GRANT", 7], ["CLOSED_APPROVAL_SET", 7], ["FORBID_OPERATOR_GRANT", 8],
  ["CLOSED_OPERATOR_SET", 8], ["FORBID_AUTHORITY_CHANGE", 9], ["FORBID_INCREASE", 10],
  ["MAX_FINAL_ALLOWANCE", 11], ["MAX_ALLOWANCE_INCREASE", 12], ["REQUIRE_ZERO_POST_ALLOWANCE", 13],
  ["FORBID_ASSET_OUTFLOW", 14], ["MAX_ASSET_OUTFLOW", 15], ["MIN_ASSET_INFLOW", 16],
  ["VALID_AFTER", 17], ["VALID_UNTIL", 18], ["UNKNOWN_EFFECT_POLICY", 19]
]);
const BASE_NODE_KEYS = ["nodeId", "parentNodeId", "order", "effectType", "subject", "semanticProfile", "adapterId", "adapterVersion", "stateBindingRef", "evidence", "provenance", "certainty", "coverageStatus"];
const ADDRESS = /^0x[0-9a-f]{40}$/u;
const IDENTIFIER = /^[A-Za-z0-9._:-]{1,96}$/u;
const PROFILE = /^[A-Z0-9_]+_V[0-9]+$/u;
const SEMVER = /^[0-9]+\.[0-9]+\.[0-9]+$/u;
const FINGERPRINT = /^sha256:[0-9a-f]{64}$/u;
const UINT = /^(0|[1-9][0-9]*)$/u;
const UINT256_MAX = (1n << 256n) - 1n;
const UINT64_MAX = (1n << 64n) - 1n;

function invalid(path, message) {
  throw new TypeError(`STRUCTURALLY_INVALID: ${path} ${message}`);
}

function plainObject(value, path) {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) invalid(path, "must be a plain object");
  return value;
}

function exactObject(value, keys, path) {
  plainObject(value, path);
  const allowed = new Set(keys);
  const missing = keys.filter((key) => !Object.hasOwn(value, key));
  const extra = Object.keys(value).filter((key) => !allowed.has(key)).sort();
  if (missing.length > 0) invalid(path, `is missing required field(s): ${missing.join(", ")}`);
  if (extra.length > 0) invalid(path, `contains unsupported field(s): ${extra.join(", ")}`);
  return value;
}

function array(value, path, maximum, minimum = 0) {
  if (!Array.isArray(value) || value.length < minimum || value.length > maximum) invalid(path, `must contain ${minimum}..${maximum} item(s)`);
  return value;
}

function string(value, path, maximum = 256) {
  if (typeof value !== "string" || value.length < 1 || value.length > maximum) invalid(path, `must be a non-empty string of at most ${maximum} characters`);
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) invalid(path, "contains an unpaired high surrogate");
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) invalid(path, "contains an unpaired low surrogate");
  }
  return value;
}

function enumValue(value, values, path) {
  if (!values.has(value)) invalid(path, `has unsupported value ${String(value)}`);
  return value;
}

function address(value, path) {
  if (typeof value !== "string" || !ADDRESS.test(value) || /^0x0{40}$/u.test(value)) invalid(path, "must be a canonical lowercase nonzero address");
  return value;
}

function uint(value, path, maximum = UINT256_MAX) {
  if (typeof value !== "string" || !UINT.test(value) || BigInt(value) > maximum) invalid(path, "must be a canonical in-range unsigned decimal string");
  return value;
}

function positiveSafeInteger(value, path) {
  if (!Number.isSafeInteger(value) || value < 1) invalid(path, "must be a positive safe integer");
  return value;
}

function sortedUnique(values, key, path) {
  const seen = new Set();
  let previous = null;
  for (const value of values) {
    const current = key(value);
    if (seen.has(current)) invalid(path, `contains duplicate key ${current}`);
    if (previous !== null && previous > current) invalid(path, "is not in canonical code-unit order");
    seen.add(current);
    previous = current;
  }
}

function addressArray(value, path, maximum, minimum = 0) {
  const values = array(value, path, maximum, minimum);
  values.forEach((item, index) => address(item, `${path}[${index}]`));
  sortedUnique(values, (item) => item, path);
  return values;
}

function asset(value, path, tokenOnly = false) {
  exactObject(value, ["assetType", "address"], path);
  if (value.assetType === "NATIVE" && !tokenOnly) {
    if (value.address !== null) invalid(`${path}.address`, "must be null for NATIVE");
  } else if (value.assetType === "TOKEN") {
    address(value.address, `${path}.address`);
  } else {
    invalid(`${path}.assetType`, tokenOnly ? "must be TOKEN" : "must be NATIVE or TOKEN");
  }
  return value;
}

function accountScope(value, path) {
  plainObject(value, path);
  if (value.type === "AUTHORIZING_SUBJECT") exactObject(value, ["type"], path);
  else if (value.type === "ADDRESS") {
    exactObject(value, ["type", "address"], path);
    address(value.address, `${path}.address`);
  } else invalid(`${path}.type`, "is unsupported");
}

function approvalEntry(value, path) {
  exactObject(value, ["owner", "asset", "spender", "maxRawAmount"], path);
  address(value.owner, `${path}.owner`); asset(value.asset, `${path}.asset`, true); address(value.spender, `${path}.spender`); uint(value.maxRawAmount, `${path}.maxRawAmount`);
}

function operatorEntry(value, path) {
  exactObject(value, ["owner", "asset", "operator"], path);
  address(value.owner, `${path}.owner`); asset(value.asset, `${path}.asset`, true); address(value.operator, `${path}.operator`);
}

function invariantKey(invariant) {
  const copy = { ...invariant };
  delete copy.id;
  return canonicalJSONString(copy);
}

function invariantOrderKey(invariant) {
  if (["FORBID_INCREASE", "MAX_FINAL_ALLOWANCE", "MAX_ALLOWANCE_INCREASE", "REQUIRE_ZERO_POST_ALLOWANCE"].includes(invariant.type)) return `${invariant.owner}|${assetKey(invariant.asset)}|${invariant.spender}`;
  if (["MAX_ASSET_OUTFLOW", "MIN_ASSET_INFLOW", "FORBID_ASSET_OUTFLOW"].includes(invariant.type)) {
    const scope = invariant.accountScope.type === "AUTHORIZING_SUBJECT" ? '{"type":"AUTHORIZING_SUBJECT"}' : `{"type":"ADDRESS","address":"${invariant.accountScope.address}"}`;
    return `${scope}|${assetKey(invariant.asset)}`;
  }
  return invariantKey(invariant);
}

function validateInvariant(value, index) {
  const path = `ir.invariants[${index}]`;
  plainObject(value, path);
  const type = value.type;
  if (!INVARIANT_RANK.has(type)) invalid(`${path}.type`, "is unsupported");
  const base = ["id", "stateRequirement", "type"];
  const fieldMap = {
    CHAIN_EQUALS: ["chainId"], SUBJECT_EQUALS: ["subject"], ALLOWED_ACTION_TYPE: ["action"],
    ALLOWED_ROOT_TARGET: ["targets"], NESTED_TARGET_POLICY: ["mode", "targets"], ALLOWED_RECIPIENT: ["recipients"],
    CLOSED_ASSET_OUTFLOW_SET: ["accountScope", "assets"], FORBID_APPROVAL_GRANT: [], CLOSED_APPROVAL_SET: ["approvals"],
    FORBID_OPERATOR_GRANT: [], CLOSED_OPERATOR_SET: ["operators"], FORBID_AUTHORITY_CHANGE: [],
    FORBID_INCREASE: ["owner", "asset", "spender"], MAX_FINAL_ALLOWANCE: ["owner", "asset", "spender", "rawAmount"],
    MAX_ALLOWANCE_INCREASE: ["owner", "asset", "spender", "rawAmount"], REQUIRE_ZERO_POST_ALLOWANCE: ["owner", "asset", "spender"],
    MAX_ASSET_OUTFLOW: ["accountScope", "asset", "rawAmount"], MIN_ASSET_INFLOW: ["accountScope", "asset", "rawAmount"],
    FORBID_ASSET_OUTFLOW: ["accountScope", "asset"], VALID_AFTER: ["unixSeconds"], VALID_UNTIL: ["unixSeconds"], UNKNOWN_EFFECT_POLICY: ["policy"]
  };
  exactObject(value, [...base, ...fieldMap[type]], path);
  if (value.id !== `inv-${String(index).padStart(3, "0")}`) invalid(`${path}.id`, "must match its canonical contiguous array position");
  const requiredState = STATE_REQUIREMENTS.get(type) ?? "NONE";
  if (value.stateRequirement !== requiredState) invalid(`${path}.stateRequirement`, `must be ${requiredState} for ${type}`);
  if (type === "CHAIN_EQUALS") positiveSafeInteger(value.chainId, `${path}.chainId`);
  if (type === "SUBJECT_EQUALS") address(value.subject, `${path}.subject`);
  if (type === "ALLOWED_ACTION_TYPE") enumValue(value.action, ACTIONS, `${path}.action`);
  if (type === "ALLOWED_ROOT_TARGET") addressArray(value.targets, `${path}.targets`, 32, 1);
  if (type === "NESTED_TARGET_POLICY") {
    enumValue(value.mode, new Set(["ONLY", "NOT_CONSTRAINED"]), `${path}.mode`);
    addressArray(value.targets, `${path}.targets`, 32);
    if (value.mode === "NOT_CONSTRAINED" && value.targets.length !== 0) invalid(`${path}.targets`, "must be empty for NOT_CONSTRAINED");
  }
  if (type === "ALLOWED_RECIPIENT") addressArray(value.recipients, `${path}.recipients`, 32, 1);
  if (type === "CLOSED_ASSET_OUTFLOW_SET") {
    accountScope(value.accountScope, `${path}.accountScope`);
    array(value.assets, `${path}.assets`, 32).forEach((item, itemIndex) => asset(item, `${path}.assets[${itemIndex}]`));
    sortedUnique(value.assets, assetKey, `${path}.assets`);
  }
  if (type === "CLOSED_APPROVAL_SET") {
    array(value.approvals, `${path}.approvals`, 48).forEach((item, itemIndex) => approvalEntry(item, `${path}.approvals[${itemIndex}]`));
    sortedUnique(value.approvals, (item) => `${item.owner}|${assetKey(item.asset)}|${item.spender}`, `${path}.approvals`);
  }
  if (type === "CLOSED_OPERATOR_SET") {
    array(value.operators, `${path}.operators`, 48).forEach((item, itemIndex) => operatorEntry(item, `${path}.operators[${itemIndex}]`));
    sortedUnique(value.operators, (item) => `${item.owner}|${assetKey(item.asset)}|${item.operator}`, `${path}.operators`);
  }
  if (["FORBID_INCREASE", "MAX_FINAL_ALLOWANCE", "MAX_ALLOWANCE_INCREASE", "REQUIRE_ZERO_POST_ALLOWANCE"].includes(type)) {
    address(value.owner, `${path}.owner`); asset(value.asset, `${path}.asset`, true); address(value.spender, `${path}.spender`);
  }
  if (["MAX_FINAL_ALLOWANCE", "MAX_ALLOWANCE_INCREASE"].includes(type)) uint(value.rawAmount, `${path}.rawAmount`);
  if (["MAX_ASSET_OUTFLOW", "MIN_ASSET_INFLOW", "FORBID_ASSET_OUTFLOW"].includes(type)) {
    accountScope(value.accountScope, `${path}.accountScope`); asset(value.asset, `${path}.asset`);
    if (type !== "FORBID_ASSET_OUTFLOW") uint(value.rawAmount, `${path}.rawAmount`);
  }
  if (["VALID_AFTER", "VALID_UNTIL"].includes(type)) uint(value.unixSeconds, `${path}.unixSeconds`, UINT64_MAX);
  if (type === "UNKNOWN_EFFECT_POLICY") enumValue(value.policy, new Set(["DENY", "REQUIRE_REVIEW"]), `${path}.policy`);
  return value;
}

export function validateInvariantIR(value) {
  exactObject(value, ["irType", "sourceManifestType", "authorizationId", "invariants"], "ir");
  if (value.irType !== "xguard-invariant-ir-v0.4") invalid("ir.irType", "is unsupported");
  if (value.sourceManifestType !== "xguard-authorization-manifest-v0.4") invalid("ir.sourceManifestType", "is unsupported");
  if (typeof value.authorizationId !== "string" || !/^[A-Za-z0-9._:-]{1,64}$/u.test(value.authorizationId)) invalid("ir.authorizationId", "is invalid");
  const invariants = array(value.invariants, "ir.invariants", 72, 1);
  invariants.forEach(validateInvariant);
  let previousRank = -1;
  let previousOrderKey = null;
  const semanticKeys = new Set();
  for (let index = 0; index < invariants.length; index += 1) {
    const rank = INVARIANT_RANK.get(invariants[index].type);
    if (rank < previousRank) invalid(`ir.invariants[${index}]`, "violates canonical invariant type ordering");
    const orderKey = invariantOrderKey(invariants[index]);
    if (rank === previousRank && previousOrderKey > orderKey) invalid(`ir.invariants[${index}]`, "violates canonical semantic-key ordering");
    previousRank = rank;
    previousOrderKey = orderKey;
    const key = invariantKey(invariants[index]);
    if (semanticKeys.has(key)) invalid(`ir.invariants[${index}]`, "duplicates an earlier invariant");
    semanticKeys.add(key);
  }
  const count = (type) => invariants.filter((invariant) => invariant.type === type).length;
  const requireExactlyOne = (label, types) => {
    const total = types.reduce((sum, type) => sum + count(type), 0);
    if (total !== 1) invalid("ir.invariants", `must contain exactly one ${label} invariant`);
  };
  for (const type of ["CHAIN_EQUALS", "SUBJECT_EQUALS", "ALLOWED_ACTION_TYPE", "ALLOWED_ROOT_TARGET", "NESTED_TARGET_POLICY", "CLOSED_ASSET_OUTFLOW_SET", "FORBID_AUTHORITY_CHANGE", "VALID_AFTER", "VALID_UNTIL", "UNKNOWN_EFFECT_POLICY"]) requireExactlyOne(type, [type]);
  requireExactlyOne("approval policy", ["FORBID_APPROVAL_GRANT", "CLOSED_APPROVAL_SET"]);
  requireExactlyOne("operator policy", ["FORBID_OPERATOR_GRANT", "CLOSED_OPERATOR_SET"]);
  const action = invariants.find((invariant) => invariant.type === "ALLOWED_ACTION_TYPE").action;
  const recipientActions = new Set(["SWAP", "ASSET_TRANSFER", "WRAP", "UNWRAP"]);
  if (recipientActions.has(action) !== (count("ALLOWED_RECIPIENT") === 1)) invalid("ir.invariants", `recipient invariant set is inconsistent with ${action}`);
  const outflowBounds = count("MAX_ASSET_OUTFLOW") + count("FORBID_ASSET_OUTFLOW");
  if (new Set(["SWAP", "WRAP", "UNWRAP"]).has(action) && (outflowBounds === 0 || count("MIN_ASSET_INFLOW") === 0)) invalid("ir.invariants", `${action} requires an outflow bound and minimum inflow`);
  if (action === "ASSET_TRANSFER" && outflowBounds === 0) invalid("ir.invariants", "ASSET_TRANSFER requires an outflow bound");
  return value;
}

function validateEvidence(value, path) {
  exactObject(value, ["source", "locator"], path);
  enumValue(value.source, new Set(["SYNTHETIC_INPUT", "REFERENCE_OFFLINE_EVIDENCE", "LOCAL_ANVIL_EXECUTION"]), `${path}.source`);
  string(value.locator, `${path}.locator`);
}

function validateNode(node, index, graph, bindingIds, nodeIds) {
  const path = `graph.nodes[${index}]`;
  plainObject(node, path);
  if (!EFFECT_TYPE_SET.has(node.effectType)) invalid(`${path}.effectType`, "is unsupported");
  const effectKeys = node.effectType === "ASSET_OUTFLOW" || node.effectType === "ASSET_INFLOW" ? ["asset", "rawAmount", "from", "to"]
    : node.effectType === "ALLOWANCE_CHANGE" ? ["owner", "asset", "spender", "beforeRawAmount", "afterRawAmount", "delta", "persistence"]
      : node.effectType === "AUTHORITY_CHANGE" ? ["authoritySubject", "authorityKind", "asset", "grantee", "before", "after"]
        : ["target", "callIdentity", "reasonCode", "unresolvedEvidence"];
  exactObject(node, [...BASE_NODE_KEYS, ...effectKeys], path);
  if (node.nodeId !== `node-${String(index).padStart(3, "0")}`) invalid(`${path}.nodeId`, "must match its canonical contiguous array position");
  if (nodeIds.has(node.nodeId)) invalid(`${path}.nodeId`, "is duplicated");
  nodeIds.add(node.nodeId);
  if (node.order !== index) invalid(`${path}.order`, "must be unique, contiguous, and equal to its array position");
  if (node.parentNodeId !== null && (!nodeIds.has(node.parentNodeId) || node.parentNodeId === node.nodeId)) invalid(`${path}.parentNodeId`, "must reference an earlier node or be null");
  address(node.subject, `${path}.subject`);
  if (node.subject !== graph.subject) invalid(`${path}.subject`, "must match graph.subject");
  if (node.semanticProfile !== graph.semanticProfile) invalid(`${path}.semanticProfile`, "must match graph.semanticProfile");
  if (node.adapterId !== graph.builder.builderId) invalid(`${path}.adapterId`, "must match graph.builder.builderId");
  if (node.adapterVersion !== graph.builder.builderVersion) invalid(`${path}.adapterVersion`, "must match graph.builder.builderVersion");
  enumValue(node.certainty, CERTAINTY, `${path}.certainty`);
  enumValue(node.coverageStatus, COVERAGE, `${path}.coverageStatus`);
  if (node.stateBindingRef !== null && !bindingIds.has(node.stateBindingRef)) invalid(`${path}.stateBindingRef`, "does not resolve to graph.stateBindings");
  array(node.evidence, `${path}.evidence`, 16, 1).forEach((item, evidenceIndex) => validateEvidence(item, `${path}.evidence[${evidenceIndex}]`));
  exactObject(node.provenance, ["source", "inputFingerprint"], `${path}.provenance`);
  enumValue(node.provenance.source, new Set(["SYNTHETIC_REFERENCE_EFFECT_PROFILE", "REFERENCE_EVM_SEMANTIC_PROFILE"]), `${path}.provenance.source`);
  if (typeof node.provenance.inputFingerprint !== "string" || !FINGERPRINT.test(node.provenance.inputFingerprint)) invalid(`${path}.provenance.inputFingerprint`, "is invalid");
  if (node.effectType === "ASSET_OUTFLOW" || node.effectType === "ASSET_INFLOW") {
    asset(node.asset, `${path}.asset`); uint(node.rawAmount, `${path}.rawAmount`); address(node.from, `${path}.from`); address(node.to, `${path}.to`);
  } else if (node.effectType === "ALLOWANCE_CHANGE") {
    if (node.stateBindingRef === null) invalid(`${path}.stateBindingRef`, "is required for ALLOWANCE_CHANGE");
    address(node.owner, `${path}.owner`); asset(node.asset, `${path}.asset`, true); address(node.spender, `${path}.spender`);
    uint(node.beforeRawAmount, `${path}.beforeRawAmount`); uint(node.afterRawAmount, `${path}.afterRawAmount`);
    exactObject(node.delta, ["direction", "rawAmount"], `${path}.delta`);
    enumValue(node.delta.direction, new Set(["INCREASE", "DECREASE", "UNCHANGED"]), `${path}.delta.direction`); uint(node.delta.rawAmount, `${path}.delta.rawAmount`);
    const expected = calculateDelta(node.beforeRawAmount, node.afterRawAmount);
    if (node.delta.direction !== expected.deltaDirection || node.delta.rawAmount !== expected.deltaRawAmount) invalid(`${path}.delta`, "does not match beforeRawAmount and afterRawAmount");
    enumValue(node.persistence, new Set(["PERSISTENT", "TRANSACTION_SCOPED"]), `${path}.persistence`);
  } else if (node.effectType === "AUTHORITY_CHANGE") {
    if (node.stateBindingRef === null) invalid(`${path}.stateBindingRef`, "is required for AUTHORITY_CHANGE");
    address(node.authoritySubject, `${path}.authoritySubject`); enumValue(node.authorityKind, new Set(["TOKEN_OPERATOR", "UNSPECIFIED"]), `${path}.authorityKind`);
    if (node.authorityKind === "TOKEN_OPERATOR") asset(node.asset, `${path}.asset`, true);
    else if (node.asset !== null) invalid(`${path}.asset`, "must be null for UNSPECIFIED authority");
    address(node.grantee, `${path}.grantee`);
    if (typeof node.before !== "boolean" || typeof node.after !== "boolean") invalid(path, "before and after must be boolean");
  } else {
    address(node.target, `${path}.target`);
    if (node.callIdentity !== null && (typeof node.callIdentity !== "string" || !/^0x[0-9a-f]{8}$/u.test(node.callIdentity))) invalid(`${path}.callIdentity`, "must be null or four lowercase bytes");
    if (typeof node.reasonCode !== "string" || !/^[A-Z0-9_]{1,96}$/u.test(node.reasonCode)) invalid(`${path}.reasonCode`, "is invalid");
    string(node.unresolvedEvidence, `${path}.unresolvedEvidence`);
    if (node.coverageStatus === "COMPLETE") invalid(`${path}.coverageStatus`, "cannot be COMPLETE for UNKNOWN_EFFECT");
  }
}

export function validateConsequenceGraph(value) {
  exactObject(value, ["graphType", "chainId", "subject", "action", "rootTarget", "nestedTargets", "semanticProfile", "builder", "coverage", "stateBindings", "nodes"], "graph");
  if (value.graphType !== "xguard-consequence-graph-v0.1") invalid("graph.graphType", "is unsupported");
  positiveSafeInteger(value.chainId, "graph.chainId"); address(value.subject, "graph.subject"); enumValue(value.action, ACTIONS, "graph.action"); address(value.rootTarget, "graph.rootTarget");
  addressArray(value.nestedTargets, "graph.nestedTargets", 128);
  if (typeof value.semanticProfile !== "string" || value.semanticProfile.length > 96 || !PROFILE.test(value.semanticProfile)) invalid("graph.semanticProfile", "is invalid");
  exactObject(value.builder, ["interfaceVersion", "builderId", "builderVersion"], "graph.builder");
  if (value.builder.interfaceVersion !== "xguard-consequence-builder-v0.1") invalid("graph.builder.interfaceVersion", "is unsupported");
  if (typeof value.builder.builderId !== "string" || !IDENTIFIER.test(value.builder.builderId)) invalid("graph.builder.builderId", "is invalid");
  if (typeof value.builder.builderVersion !== "string" || !SEMVER.test(value.builder.builderVersion)) invalid("graph.builder.builderVersion", "is invalid");
  exactObject(value.coverage, ["status", "claimedEffectTypes", "unknownReasons"], "graph.coverage");
  enumValue(value.coverage.status, COVERAGE, "graph.coverage.status");
  if (!Array.isArray(value.coverage.claimedEffectTypes) || value.coverage.claimedEffectTypes.length !== EFFECT_TYPES.length || value.coverage.claimedEffectTypes.some((item, index) => item !== EFFECT_TYPES[index])) invalid("graph.coverage.claimedEffectTypes", "must equal the canonical v0.1 effect vocabulary");
  const reasons = array(value.coverage.unknownReasons, "graph.coverage.unknownReasons", 128);
  reasons.forEach((reason, index) => string(reason, `graph.coverage.unknownReasons[${index}]`)); sortedUnique(reasons, (reason) => reason, "graph.coverage.unknownReasons");
  const bindings = array(value.stateBindings, "graph.stateBindings", 64);
  const bindingIds = new Set(); const references = new Set(); let previousBindingKey = null;
  bindings.forEach((binding, index) => {
    const path = `graph.stateBindings[${index}]`;
    exactObject(binding, ["id", "bindingType", "reference", "fingerprint"], path);
    if (binding.id !== `state-${String(index).padStart(3, "0")}` || bindingIds.has(binding.id)) invalid(`${path}.id`, "must be unique, contiguous, and match its array position");
    bindingIds.add(binding.id); enumValue(binding.bindingType, new Set(["SYNTHETIC_SNAPSHOT", "REFERENCE_OFFLINE_OBSERVATION", "OTHER"]), `${path}.bindingType`); string(binding.reference, `${path}.reference`);
    if (references.has(binding.reference)) invalid(`${path}.reference`, "is duplicated"); references.add(binding.reference);
    if (typeof binding.fingerprint !== "string" || !FINGERPRINT.test(binding.fingerprint)) invalid(`${path}.fingerprint`, "is invalid");
    const key = `${binding.bindingType}|${binding.reference}|${binding.fingerprint}`;
    if (previousBindingKey !== null && previousBindingKey > key) invalid(path, "is not in canonical order"); previousBindingKey = key;
  });
  const nodes = array(value.nodes, "graph.nodes", 512);
  const nodeIds = new Set(); nodes.forEach((node, index) => validateNode(node, index, value, bindingIds, nodeIds));
  const unknownNodes = nodes.filter((node) => node.effectType === "UNKNOWN_EFFECT");
  const nonCompleteNodes = nodes.filter((node) => node.coverageStatus !== "COMPLETE");
  const knownCompleteNodes = nodes.filter((node) => node.effectType !== "UNKNOWN_EFFECT" && node.coverageStatus === "COMPLETE");
  if (value.coverage.status === "COMPLETE" && (reasons.length !== 0 || unknownNodes.length !== 0 || nonCompleteNodes.length !== 0)) invalid("graph.coverage", "COMPLETE contradicts unknown reasons, UNKNOWN_EFFECT, or non-complete node coverage");
  if (value.coverage.status !== "COMPLETE" && reasons.length === 0) invalid("graph.coverage.unknownReasons", "must explain non-complete coverage");
  if (value.coverage.status === "UNKNOWN" && knownCompleteNodes.length !== 0) invalid("graph.coverage.status", "UNKNOWN cannot include completely covered known effects");
  if (value.coverage.status === "PARTIAL" && knownCompleteNodes.length === 0) invalid("graph.coverage.status", "PARTIAL requires at least one completely covered known effect");
  return value;
}

export function validateEvaluationContext(value) {
  plainObject(value, "context");
  const allowed = new Set(["chainId", "subject", "evaluatedAtUnixSeconds"]);
  const extra = Object.keys(value).filter((key) => !allowed.has(key)).sort();
  if (extra.length > 0) invalid("context", `contains unsupported field(s): ${extra.join(", ")}`);
  if (!Object.hasOwn(value, "chainId") || !Object.hasOwn(value, "subject")) invalid("context", "requires chainId and subject");
  positiveSafeInteger(value.chainId, "context.chainId"); address(value.subject, "context.subject");
  if (value.evaluatedAtUnixSeconds !== undefined && value.evaluatedAtUnixSeconds !== null) uint(value.evaluatedAtUnixSeconds, "context.evaluatedAtUnixSeconds", UINT64_MAX);
  return value;
}
