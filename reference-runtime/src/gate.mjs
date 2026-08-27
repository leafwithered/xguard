import { verifyAuthorizationProof } from "../../reference-verifier/src/verifier.mjs";
import { verifyAuthorizationAttestation, verifyEvidenceAttestation } from "../../reference-trust/src/verifier.mjs";
import { ReferenceReplayLedger } from "./ledger.mjs";
import { authorizationAttestationFingerprint, evidenceAttestationFingerprint, runtimeTrustConfigFingerprint, safeExecutionBindingFingerprint, safeTransactionFingerprint } from "./fingerprints.mjs";
import { normalizeRuntimePolicy, normalizeRuntimeState, normalizeSafeTransaction, normalizeVerificationTime } from "./model.mjs";

const baseResult = (status, reasonCode, details = {}) => ({ gateType: "xguard-safe-runtime-gate-result-v0.1", status, reasonCode, disposition: status === "ELIGIBLE" ? "WOULD_EXECUTE" : "BLOCK", ...details });
const unsupported = (reasonCode) => baseResult("UNSUPPORTED", reasonCode, { proofVerification: null, authorizationAuthentication: null, evidenceAuthentication: null, safeBindingStatus: "NOT_CHECKED", nonceStatus: "NOT_CHECKED", replayStatus: "NOT_CHECKED", executionBinding: null, executionBindingFingerprint: null });
const blocked = (reasonCode, details = {}) => baseResult("BLOCKED", reasonCode, { proofVerification: null, authorizationAuthentication: null, evidenceAuthentication: null, safeBindingStatus: "NOT_CHECKED", nonceStatus: "NOT_CHECKED", replayStatus: "NOT_CHECKED", executionBinding: null, executionBindingFingerprint: null, ...details });

function executionMatchesSafe(proof, transaction) {
  const execution = proof.proofBody.sourceInputs.proposedExecution;
  if (execution.calls.length !== 1) return false;
  const call = execution.calls[0];
  return call.callId === execution.rootCallId && call.parentCallId === null && call.callType === "CALL" &&
    execution.subject === transaction.safeAddress && execution.chainId === transaction.chainId &&
    proof.proofBody.executionBinding.authorizingAccount === transaction.safeAddress && proof.proofBody.executionBinding.chainId === transaction.chainId &&
    call.to === transaction.to && call.value === transaction.value && call.data === transaction.data;
}

function buildBinding({ transaction, proof, authorizationAttestation, evidenceAttestation, trustFingerprint, verificationTime }) {
  const body = proof.proofBody;
  return {
    bindingType: "xguard-safe-execution-binding-v0.1",
    safeAddress: transaction.safeAddress,
    chainId: transaction.chainId,
    safeTransactionFingerprint: safeTransactionFingerprint(transaction),
    safeNonce: transaction.nonce,
    proofFingerprint: proof.proofFingerprint,
    manifestFingerprint: body.componentFingerprints.manifest,
    proposedExecutionFingerprint: body.componentFingerprints.proposedExecution,
    executionEvidenceFingerprint: body.componentFingerprints.executionEvidence,
    semanticRegistryFingerprint: body.componentFingerprints.semanticRegistry,
    authorizationAttestationFingerprint: authorizationAttestationFingerprint(authorizationAttestation),
    evidenceAttestationFingerprint: evidenceAttestationFingerprint(evidenceAttestation),
    runtimeTrustConfigFingerprint: trustFingerprint,
    verificationTimeUnixSeconds: verificationTime,
    validAfter: body.executionBinding.validAfter,
    validUntil: body.executionBinding.validUntil,
    sequenceIdentifier: body.executionBinding.sequenceIdentifier
  };
}

export function checkSafeAuthorization({ safeTransaction, proof, authorizationAttestation, evidenceAttestation, trustedAuthorizationAuthorities, trustedEvidenceIssuers, runtimePolicy, runtimeState, pinnedRuntimeTrustConfigFingerprint, pinnedSafeTransactionFingerprint, replayLedger, verificationTimeUnixSeconds } = {}) {
  if (safeTransaction?.executionType === "MODULE_TRANSACTION") return unsupported("MODULE_TRANSACTION_UNSUPPORTED");
  if (safeTransaction?.operation === "DELEGATECALL") return unsupported("DELEGATECALL_UNSUPPORTED");
  try {
    if (!(replayLedger instanceof ReferenceReplayLedger)) return blocked("REPLAY_LEDGER_REQUIRED");
    const transaction = normalizeSafeTransaction(safeTransaction);
    const policy = normalizeRuntimePolicy(runtimePolicy);
    const state = normalizeRuntimeState(runtimeState);
    const verificationTime = normalizeVerificationTime(verificationTimeUnixSeconds);
    const trustFingerprint = runtimeTrustConfigFingerprint({ runtimePolicy: policy, trustedAuthorizationAuthorities, trustedEvidenceIssuers });
    if (trustFingerprint !== pinnedRuntimeTrustConfigFingerprint) return blocked("RUNTIME_TRUST_CONFIG_MISMATCH");

    const time = { verificationTimeUnixSeconds: verificationTime };
    const proofVerification = verifyAuthorizationProof(proof, time);
    if (proofVerification.status !== "VALID") return blocked("PROOF_NOT_VALID", { proofVerification });
    const authorizationAuthentication = verifyAuthorizationAttestation(proof, authorizationAttestation, trustedAuthorizationAuthorities, time);
    if (authorizationAuthentication.status !== "AUTHENTIC") return blocked("AUTHORIZATION_NOT_AUTHENTIC", { proofVerification, authorizationAuthentication });
    const evidenceAuthentication = verifyEvidenceAttestation(proof, evidenceAttestation, trustedEvidenceIssuers, time);
    if (evidenceAuthentication.status !== "AUTHENTIC") return blocked("EVIDENCE_NOT_AUTHENTIC", { proofVerification, authorizationAuthentication, evidenceAuthentication });

    const execution = proof.proofBody.sourceInputs.proposedExecution;
    if (execution.subject !== transaction.safeAddress || proof.proofBody.executionBinding.authorizingAccount !== transaction.safeAddress) return blocked("SAFE_SUBJECT_MISMATCH", { proofVerification, authorizationAuthentication, evidenceAuthentication, safeBindingStatus: "MISMATCH" });
    if (execution.chainId !== transaction.chainId || proof.proofBody.executionBinding.chainId !== transaction.chainId) return blocked("SAFE_CHAIN_MISMATCH", { proofVerification, authorizationAuthentication, evidenceAuthentication, safeBindingStatus: "MISMATCH" });
    if (!executionMatchesSafe(proof, transaction)) return blocked("SAFE_EXECUTION_MISMATCH", { proofVerification, authorizationAuthentication, evidenceAuthentication, safeBindingStatus: "MISMATCH" });
    if (state.safeAddress !== transaction.safeAddress) return blocked("RUNTIME_SAFE_ADDRESS_MISMATCH", { proofVerification, authorizationAuthentication, evidenceAuthentication, safeBindingStatus: "MATCH" });
    if (state.chainId !== transaction.chainId) return blocked("RUNTIME_CHAIN_ID_MISMATCH", { proofVerification, authorizationAuthentication, evidenceAuthentication, safeBindingStatus: "MATCH" });
    const nonceStatus = BigInt(transaction.nonce) < BigInt(state.currentNonce) ? "OLD" : BigInt(transaction.nonce) > BigInt(state.currentNonce) ? "FUTURE" : "MATCH";
    if (nonceStatus !== "MATCH") return blocked(`SAFE_NONCE_${nonceStatus}`, { proofVerification, authorizationAuthentication, evidenceAuthentication, safeBindingStatus: "MATCH", nonceStatus });
    if (safeTransactionFingerprint(transaction) !== pinnedSafeTransactionFingerprint) return blocked("SAFE_TRANSACTION_FINGERPRINT_MISMATCH", { proofVerification, authorizationAuthentication, evidenceAuthentication, safeBindingStatus: "MATCH", nonceStatus });
    if (BigInt(verificationTime) - BigInt(proof.proofBody.executionBinding.evaluatedAtUnixSeconds) > BigInt(policy.maxGateAgeSeconds)) return blocked("GATE_AGE_EXCEEDED", { proofVerification, authorizationAuthentication, evidenceAuthentication, safeBindingStatus: "MATCH", nonceStatus });

    const executionBinding = buildBinding({ transaction, proof, authorizationAttestation, evidenceAttestation, trustFingerprint, verificationTime });
    const executionBindingFingerprint = safeExecutionBindingFingerprint(executionBinding);
    const replayStatus = replayLedger.status(executionBinding);
    if (replayStatus !== "UNUSED") return blocked("ALREADY_CONSUMED", { proofVerification, authorizationAuthentication, evidenceAuthentication, safeBindingStatus: "MATCH", nonceStatus, replayStatus, executionBinding, executionBindingFingerprint });
    return baseResult("ELIGIBLE", "SAFE_AUTHORIZATION_ELIGIBLE", { proofVerification, authorizationAuthentication, evidenceAuthentication, safeBindingStatus: "MATCH", nonceStatus, replayStatus, executionBinding, executionBindingFingerprint });
  } catch (error) {
    return blocked(`STRUCTURALLY_INVALID:${error instanceof Error ? error.message : String(error)}`);
  }
}

export function consumeSafeAuthorization(request) {
  const checked = checkSafeAuthorization(request);
  if (checked.status !== "ELIGIBLE") return checked;
  if (!request.replayLedger.consume(checked.executionBinding)) return blocked("ALREADY_CONSUMED", { ...checked, status: "BLOCKED", reasonCode: "ALREADY_CONSUMED", disposition: "BLOCK", replayStatus: "CONSUMED" });
  return { ...checked, status: "CONSUMED", reasonCode: "SAFE_AUTHORIZATION_CONSUMED", disposition: "WOULD_EXECUTE", replayStatus: "CONSUMED" };
}
