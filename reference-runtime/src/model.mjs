import { assertExactKeys, assertObject, normalizeUint } from "../../reference-kernel/src/values.mjs";

const ADDRESS = /^0x[0-9a-f]{40}$/u;
const NONZERO_ADDRESS = /^(?!0x0{40}$)0x[0-9a-f]{40}$/u;
const HEX_BYTES = /^0x(?:[0-9a-f]{2})*$/u;
const IDENTIFIER = /^[A-Za-z0-9._:-]{1,96}$/u;
const FINGERPRINT = /^sha256:[0-9a-f]{64}$/u;

function exact(value, keys, label) {
  assertObject(value, label);
  assertExactKeys(value, keys, label);
  for (const key of keys) if (!Object.hasOwn(value, key)) throw new TypeError(`${label} is missing ${key}`);
  return value;
}

function canonicalAddress(value, label, allowZero = false) {
  const pattern = allowZero ? ADDRESS : NONZERO_ADDRESS;
  if (typeof value !== "string" || !pattern.test(value)) throw new TypeError(`${label} must be a canonical lowercase EVM address`);
  return value;
}

function chainId(value, label) {
  if (!Number.isSafeInteger(value) || value < 1) throw new TypeError(`${label} must be a positive safe integer`);
  return value;
}

function identifier(value, label) {
  if (typeof value !== "string" || !IDENTIFIER.test(value)) throw new TypeError(`${label} is invalid`);
  return value;
}

function fingerprint(value, label) {
  if (typeof value !== "string" || !FINGERPRINT.test(value)) throw new TypeError(`${label} is invalid`);
  return value;
}

export function normalizeSafeTransaction(value) {
  const transaction = exact(value, ["safeTransactionType", "executionType", "safeAddress", "chainId", "to", "value", "data", "operation", "safeTxGas", "baseGas", "gasPrice", "gasToken", "refundReceiver", "nonce"], "safeTransaction");
  if (transaction.safeTransactionType !== "xguard-safe-transaction-v0.1") throw new TypeError("unsupported Safe transaction version");
  if (transaction.executionType !== "SAFE_TRANSACTION") throw new TypeError("unsupported Safe execution type");
  if (transaction.operation !== "CALL" && transaction.operation !== "DELEGATECALL") throw new TypeError("unsupported Safe operation");
  if (typeof transaction.data !== "string" || !HEX_BYTES.test(transaction.data)) throw new TypeError("safeTransaction.data must be lowercase even-length hex bytes");
  return {
    safeTransactionType: transaction.safeTransactionType,
    executionType: transaction.executionType,
    safeAddress: canonicalAddress(transaction.safeAddress, "safeTransaction.safeAddress"),
    chainId: chainId(transaction.chainId, "safeTransaction.chainId"),
    to: canonicalAddress(transaction.to, "safeTransaction.to"),
    value: normalizeUint(transaction.value, "safeTransaction.value"),
    data: transaction.data,
    operation: transaction.operation,
    safeTxGas: normalizeUint(transaction.safeTxGas, "safeTransaction.safeTxGas"),
    baseGas: normalizeUint(transaction.baseGas, "safeTransaction.baseGas"),
    gasPrice: normalizeUint(transaction.gasPrice, "safeTransaction.gasPrice"),
    gasToken: canonicalAddress(transaction.gasToken, "safeTransaction.gasToken", true),
    refundReceiver: canonicalAddress(transaction.refundReceiver, "safeTransaction.refundReceiver", true),
    nonce: normalizeUint(transaction.nonce, "safeTransaction.nonce")
  };
}

export function normalizeRuntimeState(value) {
  const state = exact(value, ["stateType", "safeAddress", "chainId", "currentNonce", "provenance"], "runtimeState");
  if (state.stateType !== "xguard-reference-safe-nonce-state-v0.1") throw new TypeError("unsupported runtime state version");
  if (state.provenance !== "REFERENCE_RUNTIME_STATE") throw new TypeError("unsupported runtime state provenance");
  return { stateType: state.stateType, safeAddress: canonicalAddress(state.safeAddress, "runtimeState.safeAddress"), chainId: chainId(state.chainId, "runtimeState.chainId"), currentNonce: normalizeUint(state.currentNonce, "runtimeState.currentNonce"), provenance: state.provenance };
}

export function normalizeRuntimePolicy(value) {
  const policy = exact(value, ["policyType", "supportedExecutionType", "allowedOperation", "requireProof", "requireAuthorizationAttestation", "requireEvidenceAttestation", "requireExactNonce", "requireUnusedAuthorization", "maxGateAgeSeconds"], "runtimePolicy");
  if (policy.policyType !== "xguard-safe-runtime-policy-v0.1") throw new TypeError("unsupported runtime policy version");
  if (policy.supportedExecutionType !== "SAFE_TRANSACTION" || policy.allowedOperation !== "CALL") throw new TypeError("unsupported runtime policy boundary");
  for (const key of ["requireProof", "requireAuthorizationAttestation", "requireEvidenceAttestation", "requireExactNonce", "requireUnusedAuthorization"]) {
    if (policy[key] !== true) throw new TypeError(`runtimePolicy.${key} must be true`);
  }
  return { ...policy, maxGateAgeSeconds: normalizeUint(policy.maxGateAgeSeconds, "runtimePolicy.maxGateAgeSeconds") };
}

export function normalizeSafeExecutionBinding(value) {
  const keys = ["bindingType", "safeAddress", "chainId", "safeTransactionFingerprint", "safeNonce", "proofFingerprint", "manifestFingerprint", "proposedExecutionFingerprint", "executionEvidenceFingerprint", "semanticRegistryFingerprint", "authorizationAttestationFingerprint", "evidenceAttestationFingerprint", "runtimeTrustConfigFingerprint", "verificationTimeUnixSeconds", "validAfter", "validUntil", "sequenceIdentifier"];
  const binding = exact(value, keys, "safeExecutionBinding");
  if (binding.bindingType !== "xguard-safe-execution-binding-v0.1") throw new TypeError("unsupported Safe execution binding version");
  canonicalAddress(binding.safeAddress, "safeExecutionBinding.safeAddress"); chainId(binding.chainId, "safeExecutionBinding.chainId");
  for (const key of ["safeTransactionFingerprint", "proofFingerprint", "manifestFingerprint", "proposedExecutionFingerprint", "executionEvidenceFingerprint", "semanticRegistryFingerprint", "authorizationAttestationFingerprint", "evidenceAttestationFingerprint", "runtimeTrustConfigFingerprint"]) fingerprint(binding[key], `safeExecutionBinding.${key}`);
  for (const key of ["safeNonce", "verificationTimeUnixSeconds", "validAfter", "validUntil"]) normalizeUint(binding[key], `safeExecutionBinding.${key}`);
  identifier(binding.sequenceIdentifier, "safeExecutionBinding.sequenceIdentifier");
  return structuredClone(binding);
}

export function normalizeVerificationTime(value) { return normalizeUint(value, "verificationTimeUnixSeconds"); }
