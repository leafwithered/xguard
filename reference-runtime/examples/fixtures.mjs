import { generateAuthorizationProof } from "../../reference-proof/src/index.mjs";
import { proofInputs } from "../../reference-proof/examples/fixtures.mjs";
import { createAuthorizationAttestation, createEvidenceAttestation } from "../../reference-trust/src/index.mjs";
import { createEphemeralTrustBundle } from "../../reference-trust/examples/fixtures.mjs";
import { ReferenceReplayLedger, runtimeTrustConfigFingerprint, safeTransactionFingerprint } from "../src/index.mjs";

const ZERO = "0x0000000000000000000000000000000000000000";

export function referencePolicy() {
  return {
    policyType: "xguard-safe-runtime-policy-v0.1",
    supportedExecutionType: "SAFE_TRANSACTION",
    allowedOperation: "CALL",
    requireProof: true,
    requireAuthorizationAttestation: true,
    requireEvidenceAttestation: true,
    requireExactNonce: true,
    requireUnusedAuthorization: true,
    maxGateAgeSeconds: "60"
  };
}

export function safeTransactionForProof(proof, overrides = {}) {
  const execution = proof.proofBody.sourceInputs.proposedExecution;
  const call = execution.calls.find((candidate) => candidate.callId === execution.rootCallId);
  return {
    safeTransactionType: "xguard-safe-transaction-v0.1",
    executionType: "SAFE_TRANSACTION",
    safeAddress: execution.subject,
    chainId: execution.chainId,
    to: call.to,
    value: call.value,
    data: call.data,
    operation: "CALL",
    safeTxGas: "100000",
    baseGas: "21000",
    gasPrice: "0",
    gasToken: ZERO,
    refundReceiver: ZERO,
    nonce: "7",
    ...overrides
  };
}

export function createReferenceRequest(route = "V2") {
  const proof = generateAuthorizationProof(proofInputs(route, `safe-${route.toLowerCase()}-sequence-001`));
  const trust = createEphemeralTrustBundle(proof);
  const runtimePolicy = referencePolicy();
  const safeTransaction = safeTransactionForProof(proof);
  return {
    safeTransaction,
    proof,
    authorizationAttestation: trust.authorizationAttestation,
    evidenceAttestation: trust.evidenceAttestation,
    trustedAuthorizationAuthorities: trust.trustedAuthorizationAuthorities,
    trustedEvidenceIssuers: trust.trustedEvidenceIssuers,
    runtimePolicy,
    runtimeState: { stateType: "xguard-reference-safe-nonce-state-v0.1", safeAddress: safeTransaction.safeAddress, chainId: safeTransaction.chainId, currentNonce: safeTransaction.nonce, provenance: "REFERENCE_RUNTIME_STATE" },
    pinnedRuntimeTrustConfigFingerprint: runtimeTrustConfigFingerprint({ runtimePolicy, trustedAuthorizationAuthorities: trust.trustedAuthorizationAuthorities, trustedEvidenceIssuers: trust.trustedEvidenceIssuers }),
    pinnedSafeTransactionFingerprint: safeTransactionFingerprint(safeTransaction),
    replayLedger: new ReferenceReplayLedger(),
    verificationTimeUnixSeconds: "200",
    trust
  };
}

export function cloneRequest(request, { freshLedger = true } = {}) {
  const clone = structuredClone({
    safeTransaction: request.safeTransaction,
    proof: request.proof,
    authorizationAttestation: request.authorizationAttestation,
    evidenceAttestation: request.evidenceAttestation,
    trustedAuthorizationAuthorities: request.trustedAuthorizationAuthorities,
    trustedEvidenceIssuers: request.trustedEvidenceIssuers,
    runtimePolicy: request.runtimePolicy,
    runtimeState: request.runtimeState,
    pinnedRuntimeTrustConfigFingerprint: request.pinnedRuntimeTrustConfigFingerprint,
    pinnedSafeTransactionFingerprint: request.pinnedSafeTransactionFingerprint,
    verificationTimeUnixSeconds: request.verificationTimeUnixSeconds
  });
  return { ...clone, replayLedger: freshLedger ? new ReferenceReplayLedger() : request.replayLedger, trust: request.trust };
}

export function attestSubstitutedProof(proof, trust) {
  return {
    authorizationAttestation: createAuthorizationAttestation({ proof, issuerId: "reference.policy.authority", keyId: "policy-key-001", privateKey: trust.authorizationKeys.privateKey, issuedAtUnixSeconds: "200" }),
    evidenceAttestation: createEvidenceAttestation({ proof, issuerId: "reference.evidence.issuer", keyId: "evidence-key-001", privateKey: trust.evidenceKeys.privateKey, issuedAtUnixSeconds: "200", validUntilUnixSeconds: "300" })
  };
}
