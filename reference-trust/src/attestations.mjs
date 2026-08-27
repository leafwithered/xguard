import { sign } from "node:crypto";
import { validateProofEnvelope } from "../../reference-proof/src/model.mjs";
import { CANONICALIZATION_VERSION } from "../../reference-proof/src/fingerprints.mjs";
import { AUTHORIZATION_ATTESTATION_DOMAIN, EVIDENCE_ATTESTATION_DOMAIN, SIGNATURE_ALGORITHM, SIGNATURE_ENCODING, attestationBodyFingerprint, signedBytes } from "./model.mjs";

function seal(body, privateKey, domain) {
  const signature = sign(null, signedBytes(domain, body), privateKey).toString("base64url");
  return { attestationBody: body, attestationBodyFingerprint: attestationBodyFingerprint(domain, body), signature };
}

export function sealAuthorizationAttestation(body, privateKey) { return seal(body, privateKey, AUTHORIZATION_ATTESTATION_DOMAIN); }
export function sealEvidenceAttestation(body, privateKey) { return seal(body, privateKey, EVIDENCE_ATTESTATION_DOMAIN); }

export function createAuthorizationAttestation({ proof, issuerId, keyId, privateKey, issuedAtUnixSeconds, validAfter, validUntil } = {}) {
  const body = validateProofEnvelope(proof).proofBody; const manifest = body.sourceInputs.manifest;
  return sealAuthorizationAttestation({
    attestationType: "xguard-authorization-attestation-v0.1", issuerId, keyId, algorithm: SIGNATURE_ALGORITHM,
    signatureEncoding: SIGNATURE_ENCODING, canonicalizationVersion: CANONICALIZATION_VERSION,
    authorizationId: body.authorizationId, authorizingSubject: body.executionBinding.authorizingAccount,
    manifestFingerprint: body.componentFingerprints.manifest,
    validAfter: validAfter ?? manifest.validity.validAfter, validUntil: validUntil ?? manifest.validity.validUntil,
    issuedAtUnixSeconds: issuedAtUnixSeconds ?? body.issuedAtUnixSeconds
  }, privateKey);
}

export function createEvidenceAttestation({ proof, issuerId, keyId, privateKey, issuedAtUnixSeconds, validUntilUnixSeconds } = {}) {
  const body = validateProofEnvelope(proof).proofBody;
  return sealEvidenceAttestation({
    attestationType: "xguard-evidence-attestation-v0.1", issuerId, keyId, algorithm: SIGNATURE_ALGORITHM,
    signatureEncoding: SIGNATURE_ENCODING, canonicalizationVersion: CANONICALIZATION_VERSION,
    proposedExecutionFingerprint: body.componentFingerprints.proposedExecution,
    executionEvidenceFingerprint: body.componentFingerprints.executionEvidence,
    semanticRegistryFingerprint: body.componentFingerprints.semanticRegistry,
    chainId: body.executionBinding.chainId, subject: body.executionBinding.authorizingAccount,
    evaluatedAtUnixSeconds: body.executionBinding.evaluatedAtUnixSeconds,
    issuedAtUnixSeconds: issuedAtUnixSeconds ?? body.issuedAtUnixSeconds,
    validUntilUnixSeconds: validUntilUnixSeconds ?? body.executionBinding.validUntil,
    profiles: [...body.semanticBindings.profiles], coverageStatus: body.derivedArtifacts.consequenceGraph.coverage.status
  }, privateKey);
}
