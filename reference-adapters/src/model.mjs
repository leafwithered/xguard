import { fingerprint } from "../../reference-kernel/src/canonicalize.mjs";
import { assertArray, assertExactKeys, assertObject, normalizeAddress, normalizeUint, uniqueSorted } from "../../reference-kernel/src/values.mjs";
import { callSelector, strictHex } from "./abi.mjs";

const HASH = /^0x[0-9a-f]{64}$/u;
const FINGERPRINT = /^sha256:[0-9a-f]{64}$/u;
const ID = /^[A-Za-z0-9._:-]{1,96}$/u;
const UINT160_MAX = (1n << 160n) - 1n;
const UINT48_MAX = (1n << 48n) - 1n;

function id(value, label) {
  if (typeof value !== "string" || !ID.test(value)) throw new TypeError(`${label} is invalid`);
  return value;
}

function codeHash(value, label) {
  if (typeof value !== "string" || !HASH.test(value)) throw new TypeError(`${label} must be 32 canonical lowercase bytes`);
  return value;
}

export function normalizeExecution(input) {
  const execution = assertObject(input, "execution");
  assertExactKeys(execution, ["executionType", "chainId", "subject", "action", "rootCallId", "calls"], "execution");
  if (execution.executionType !== "xguard-evm-execution-v0.1") throw new TypeError("execution.executionType is unsupported");
  if (!Number.isSafeInteger(execution.chainId) || execution.chainId < 1) throw new TypeError("execution.chainId must be a positive safe integer");
  if (!new Set(["SWAP", "ASSET_TRANSFER", "APPROVAL", "CONTRACT_CALL"]).has(execution.action)) throw new TypeError("execution.action is unsupported");
  const subject = normalizeAddress(execution.subject, "execution.subject");
  const callInputs = assertArray(execution.calls, "execution.calls");
  if (callInputs.length < 1 || callInputs.length > 256) throw new TypeError("execution.calls must contain 1..256 calls");
  const calls = callInputs.map((entry, index) => {
    const call = assertObject(entry, `execution.calls[${index}]`);
    assertExactKeys(call, ["callId", "parentCallId", "order", "to", "value", "data", "callType"], `execution.calls[${index}]`);
    if (call.order !== index) throw new TypeError(`execution.calls[${index}].order must equal its canonical position`);
    const callId = id(call.callId, `execution.calls[${index}].callId`);
    const parentCallId = call.parentCallId === null ? null : id(call.parentCallId, `execution.calls[${index}].parentCallId`);
    const dataHex = strictHex(call.data, `execution.calls[${index}].data`);
    if (dataHex.length > 131072) throw new TypeError(`execution.calls[${index}].data exceeds the reference size limit`);
    return { callId, parentCallId, order: index, to: normalizeAddress(call.to, `execution.calls[${index}].to`), value: normalizeUint(call.value, `execution.calls[${index}].value`), data: call.data, callType: id(call.callType, `execution.calls[${index}].callType`) };
  });
  if (calls.length === 0) throw new TypeError("execution.calls requires at least one call");
  const ids = new Set();
  for (const call of calls) {
    if (ids.has(call.callId)) throw new TypeError(`execution.calls contains duplicate callId ${call.callId}`);
    if (call.parentCallId !== null && !ids.has(call.parentCallId)) throw new TypeError(`execution call ${call.callId} parent must reference an earlier call`);
    ids.add(call.callId);
  }
  const rootCallId = id(execution.rootCallId, "execution.rootCallId");
  if (!ids.has(rootCallId)) throw new TypeError("execution.rootCallId does not resolve");
  if (calls.find((call) => call.callId === rootCallId).parentCallId !== null) throw new TypeError("execution.rootCallId must identify a top-level call");
  return { executionType: execution.executionType, chainId: execution.chainId, subject, action: execution.action, rootCallId, calls };
}

function normalizeBalanceDelta(value, label) {
  const item = assertObject(value, label);
  assertExactKeys(item, ["order", "direction", "asset", "rawAmount", "from", "to"], label);
  if (!Number.isSafeInteger(item.order) || item.order < 0) throw new TypeError(`${label}.order is invalid`);
  if (!new Set(["OUTFLOW", "INFLOW"]).has(item.direction)) throw new TypeError(`${label}.direction is unsupported`);
  return { order: item.order, direction: item.direction, asset: normalizeAddress(item.asset, `${label}.asset`), rawAmount: normalizeUint(item.rawAmount, `${label}.rawAmount`), from: normalizeAddress(item.from, `${label}.from`), to: normalizeAddress(item.to, `${label}.to`) };
}

function normalizeAllowance(value, label) {
  const item = assertObject(value, label);
  assertExactKeys(item, ["order", "owner", "asset", "spender", "beforeRawAmount", "afterRawAmount"], label);
  if (!Number.isSafeInteger(item.order) || item.order < 0) throw new TypeError(`${label}.order is invalid`);
  return { order: item.order, owner: normalizeAddress(item.owner, `${label}.owner`), asset: normalizeAddress(item.asset, `${label}.asset`), spender: normalizeAddress(item.spender, `${label}.spender`), beforeRawAmount: normalizeUint(item.beforeRawAmount, `${label}.beforeRawAmount`), afterRawAmount: normalizeUint(item.afterRawAmount, `${label}.afterRawAmount`) };
}

function normalizePermit2(value, label) {
  const item = assertObject(value, label);
  assertExactKeys(item, ["order", "owner", "token", "spender", "amount", "expiration", "nonceBefore", "nonceAfter"], label);
  if (!Number.isSafeInteger(item.order) || item.order < 0) throw new TypeError(`${label}.order is invalid`);
  return {
    order: item.order, owner: normalizeAddress(item.owner, `${label}.owner`), token: normalizeAddress(item.token, `${label}.token`), spender: normalizeAddress(item.spender, `${label}.spender`),
    amount: normalizeUint(item.amount, `${label}.amount`, UINT160_MAX), expiration: normalizeUint(item.expiration, `${label}.expiration`, UINT48_MAX),
    nonceBefore: normalizeUint(item.nonceBefore, `${label}.nonceBefore`, UINT48_MAX), nonceAfter: normalizeUint(item.nonceAfter, `${label}.nonceAfter`, UINT48_MAX)
  };
}

export function normalizeEvidence(input, execution) {
  const evidence = assertObject(input, "evidence");
  assertExactKeys(evidence, ["evidenceType", "executionFingerprintRef", "calls"], "evidence");
  if (evidence.evidenceType !== "xguard-reference-execution-evidence-v0.1") throw new TypeError("evidence.evidenceType is unsupported");
  if (typeof evidence.executionFingerprintRef !== "string" || !FINGERPRINT.test(evidence.executionFingerprintRef)) throw new TypeError("evidence.executionFingerprintRef is invalid");
  const expectedFingerprint = fingerprint(execution);
  const callEvidenceInputs = assertArray(evidence.calls, "evidence.calls");
  if (callEvidenceInputs.length > 256) throw new TypeError("evidence.calls exceeds 256 entries");
  const calls = callEvidenceInputs.map((entry, index) => {
    const item = assertObject(entry, `evidence.calls[${index}]`);
    assertExactKeys(item, ["callId", "runtimeCodeHash", "adapterId", "adapterVersion", "coverageStatus", "balanceDeltas", "allowanceObservations", "permit2Observations", "provenance"], `evidence.calls[${index}]`);
    if (!new Set(["COMPLETE", "PARTIAL", "UNKNOWN"]).has(item.coverageStatus)) throw new TypeError(`evidence.calls[${index}].coverageStatus is unsupported`);
    if (!new Set(["REFERENCE_OFFLINE_EVIDENCE", "LOCAL_ANVIL_EXECUTION"]).has(item.provenance)) throw new TypeError(`evidence.calls[${index}].provenance is unsupported`);
    const deltaInputs = assertArray(item.balanceDeltas, `evidence.calls[${index}].balanceDeltas`);
    const allowanceInputs = assertArray(item.allowanceObservations, `evidence.calls[${index}].allowanceObservations`);
    const permit2Inputs = assertArray(item.permit2Observations, `evidence.calls[${index}].permit2Observations`);
    if (deltaInputs.length > 256 || allowanceInputs.length > 256 || permit2Inputs.length > 256) throw new TypeError(`evidence.calls[${index}] observation array exceeds 256 entries`);
    const balanceDeltas = deltaInputs.map((value, deltaIndex) => normalizeBalanceDelta(value, `evidence.calls[${index}].balanceDeltas[${deltaIndex}]`));
    const allowanceObservations = allowanceInputs.map((value, observationIndex) => normalizeAllowance(value, `evidence.calls[${index}].allowanceObservations[${observationIndex}]`));
    const permit2Observations = permit2Inputs.map((value, observationIndex) => normalizePermit2(value, `evidence.calls[${index}].permit2Observations[${observationIndex}]`));
    for (const [name, list] of [["balanceDeltas", balanceDeltas], ["allowanceObservations", allowanceObservations], ["permit2Observations", permit2Observations]]) list.forEach((value, valueIndex) => { if (value.order !== valueIndex) throw new TypeError(`evidence.calls[${index}].${name}[${valueIndex}].order must equal its canonical position`); });
    if (typeof item.adapterVersion !== "string" || !/^[0-9]+\.[0-9]+\.[0-9]+$/u.test(item.adapterVersion)) throw new TypeError(`evidence.calls[${index}].adapterVersion is invalid`);
    return { callId: id(item.callId, `evidence.calls[${index}].callId`), runtimeCodeHash: codeHash(item.runtimeCodeHash, `evidence.calls[${index}].runtimeCodeHash`), adapterId: id(item.adapterId, `evidence.calls[${index}].adapterId`), adapterVersion: item.adapterVersion, coverageStatus: item.coverageStatus, balanceDeltas, allowanceObservations, permit2Observations, provenance: item.provenance };
  });
  const sorted = uniqueSorted(calls, (item) => item.callId, "evidence.calls");
  return { evidenceType: evidence.evidenceType, executionFingerprintRef: String(evidence.executionFingerprintRef), expectedExecutionFingerprint: expectedFingerprint, bindingMatches: evidence.executionFingerprintRef === expectedFingerprint, calls: sorted };
}

export function selectorOf(call) {
  try { return callSelector(call.data); } catch { return null; }
}

export function executionFingerprint(execution) {
  return fingerprint(normalizeExecution(execution));
}
