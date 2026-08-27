import { verify } from "node:crypto";
import { equalCanonical, validateProofEnvelope } from "../../reference-proof/src/model.mjs";
import { CANONICALIZATION_VERSION } from "../../reference-proof/src/fingerprints.mjs";
import { AUTHORIZATION_ATTESTATION_DOMAIN, EVIDENCE_ATTESTATION_DOMAIN, SIGNATURE_ALGORITHM, SIGNATURE_ENCODING, attestationBodyFingerprint, importPublicKey, signedBytes, validateAuthorizationAttestation, validateAuthorizationTrustSet, validateEvidenceAttestation, validateEvidenceTrustSet } from "./model.mjs";

function result(type, status, reasonCode) { return { verificationType: type, status, reasonCode }; }
const authResult = (status, reason) => result("xguard-authorization-attestation-verification-v0.1", status, reason);
const evidenceResult = (status, reason) => result("xguard-evidence-attestation-verification-v0.1", status, reason);

function unsupported(attestation, type) {
  const body = attestation?.attestationBody;
  if (!body || typeof body !== "object") return null;
  if (body.attestationType !== type) return "UNSUPPORTED_ATTESTATION_VERSION";
  if (body.algorithm !== SIGNATURE_ALGORITHM) return "UNSUPPORTED_SIGNATURE_ALGORITHM";
  if (body.signatureEncoding !== SIGNATURE_ENCODING) return "UNSUPPORTED_SIGNATURE_ENCODING";
  if (body.canonicalizationVersion !== CANONICALIZATION_VERSION) return "UNSUPPORTED_CANONICALIZATION_VERSION";
  return null;
}

function findTrustEntry(entries, issuerId, keyId) {
  if (!entries.some((entry) => entry.issuerId === issuerId)) return { reason: "UNKNOWN_ISSUER" };
  const entry = entries.find((candidate) => candidate.issuerId === issuerId && candidate.keyId === keyId);
  return entry ? { entry } : { reason: "UNKNOWN_KEY" };
}
function validateTrustTime(entry, time) {
  if (entry.status === "REVOKED") return "KEY_REVOKED";
  if (time < BigInt(entry.validAfter)) return "TRUST_KEY_NOT_YET_VALID";
  if (time > BigInt(entry.validUntil)) return "TRUST_KEY_EXPIRED";
  return null;
}
function verifySignature(envelope, entry, domain) {
  if (envelope.attestationBodyFingerprint !== attestationBodyFingerprint(domain, envelope.attestationBody)) return false;
  return verify(null, signedBytes(domain, envelope.attestationBody), importPublicKey(entry.publicKey), Buffer.from(envelope.signature, "base64url"));
}

export function verifyAuthorizationAttestation(proofValue, attestationValue, trustSetValue, { verificationTimeUnixSeconds } = {}) {
  const boundary = unsupported(attestationValue, "xguard-authorization-attestation-v0.1");
  if (boundary) return authResult("UNSUPPORTED", boundary);
  try {
    const proof = validateProofEnvelope(proofValue); const attestation = validateAuthorizationAttestation(attestationValue); const trustSet = validateAuthorizationTrustSet(trustSetValue);
    const time = BigInt(verificationTimeUnixSeconds); const body = attestation.attestationBody; const proofBody = proof.proofBody;
    const resolved = findTrustEntry(trustSet.authorities, body.issuerId, body.keyId); if (!resolved.entry) return authResult("INVALID", resolved.reason);
    const trustTime = validateTrustTime(resolved.entry, time); if (trustTime) return authResult("INVALID", trustTime);
    if (!resolved.entry.allowedSubjects.includes(body.authorizingSubject)) return authResult("INVALID", "SUBJECT_NOT_AUTHORIZED");
    if (time < BigInt(body.validAfter)) return authResult("INVALID", "AUTHORIZATION_ATTESTATION_NOT_YET_VALID");
    if (time > BigInt(body.validUntil)) return authResult("INVALID", "AUTHORIZATION_ATTESTATION_EXPIRED");
    if (time < BigInt(body.issuedAtUnixSeconds)) return authResult("INVALID", "AUTHORIZATION_ATTESTATION_NOT_YET_ISSUED");
    const manifest = proofBody.sourceInputs.manifest;
    if (BigInt(body.validAfter) < BigInt(manifest.validity.validAfter) || BigInt(body.validUntil) > BigInt(manifest.validity.validUntil)) return authResult("INVALID", "ATTESTATION_VALIDITY_EXCEEDS_MANIFEST");
    if (body.authorizationId !== proofBody.authorizationId) return authResult("INVALID", "AUTHORIZATION_ID_MISMATCH");
    if (body.authorizingSubject !== proofBody.executionBinding.authorizingAccount) return authResult("INVALID", "AUTHORIZING_SUBJECT_MISMATCH");
    if (body.manifestFingerprint !== proofBody.componentFingerprints.manifest) return authResult("INVALID", "MANIFEST_FINGERPRINT_MISMATCH");
    if (!verifySignature(attestation, resolved.entry, AUTHORIZATION_ATTESTATION_DOMAIN)) return authResult("INVALID", "SIGNATURE_INVALID");
    return authResult("AUTHENTIC", "TRUSTED_AUTHORIZATION_AUTHORITY_MATCH");
  } catch (error) { return authResult("INVALID", `STRUCTURALLY_INVALID:${error instanceof Error ? error.message : String(error)}`); }
}

export function verifyEvidenceAttestation(proofValue, attestationValue, trustSetValue, { verificationTimeUnixSeconds } = {}) {
  const boundary = unsupported(attestationValue, "xguard-evidence-attestation-v0.1");
  if (boundary) return evidenceResult("UNSUPPORTED", boundary);
  try {
    const proof = validateProofEnvelope(proofValue); const attestation = validateEvidenceAttestation(attestationValue); const trustSet = validateEvidenceTrustSet(trustSetValue);
    const time = BigInt(verificationTimeUnixSeconds); const body = attestation.attestationBody; const proofBody = proof.proofBody;
    const resolved = findTrustEntry(trustSet.issuers, body.issuerId, body.keyId); if (!resolved.entry) return evidenceResult("INVALID", resolved.reason);
    const trustTime = validateTrustTime(resolved.entry, time); if (trustTime) return evidenceResult("INVALID", trustTime);
    if (!body.profiles.every((profile) => resolved.entry.allowedProfiles.includes(profile))) return evidenceResult("INVALID", "PROFILE_NOT_AUTHORIZED");
    if (BigInt(body.issuedAtUnixSeconds) < BigInt(body.evaluatedAtUnixSeconds)) return evidenceResult("INVALID", "EVIDENCE_ISSUED_BEFORE_EVALUATION");
    if (time < BigInt(body.issuedAtUnixSeconds)) return evidenceResult("INVALID", "EVIDENCE_ATTESTATION_NOT_YET_ISSUED");
    if (time > BigInt(body.validUntilUnixSeconds)) return evidenceResult("INVALID", "EVIDENCE_ATTESTATION_STALE");
    const expected = {
      proposedExecutionFingerprint: proofBody.componentFingerprints.proposedExecution,
      executionEvidenceFingerprint: proofBody.componentFingerprints.executionEvidence,
      semanticRegistryFingerprint: proofBody.componentFingerprints.semanticRegistry,
      chainId: proofBody.executionBinding.chainId, subject: proofBody.executionBinding.authorizingAccount,
      evaluatedAtUnixSeconds: proofBody.executionBinding.evaluatedAtUnixSeconds,
      profiles: proofBody.semanticBindings.profiles, coverageStatus: proofBody.derivedArtifacts.consequenceGraph.coverage.status
    };
    const mismatchReasons = { proposedExecutionFingerprint: "PROPOSED_EXECUTION_FINGERPRINT_MISMATCH", executionEvidenceFingerprint: "EXECUTION_EVIDENCE_FINGERPRINT_MISMATCH", semanticRegistryFingerprint: "SEMANTIC_REGISTRY_FINGERPRINT_MISMATCH", chainId: "CHAIN_ID_MISMATCH", subject: "SUBJECT_MISMATCH", evaluatedAtUnixSeconds: "EVALUATED_AT_MISMATCH", coverageStatus: "COVERAGE_STATUS_MISMATCH" };
    for (const key of Object.keys(mismatchReasons)) if (body[key] !== expected[key]) return evidenceResult("INVALID", mismatchReasons[key]);
    if (!equalCanonical(body.profiles, expected.profiles)) return evidenceResult("INVALID", "PROFILE_SET_MISMATCH");
    if (!verifySignature(attestation, resolved.entry, EVIDENCE_ATTESTATION_DOMAIN)) return evidenceResult("INVALID", "SIGNATURE_INVALID");
    return evidenceResult("AUTHENTIC", "TRUSTED_EVIDENCE_ISSUER_MATCH");
  } catch (error) { return evidenceResult("INVALID", `STRUCTURALLY_INVALID:${error instanceof Error ? error.message : String(error)}`); }
}
