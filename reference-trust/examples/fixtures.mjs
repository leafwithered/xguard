import { generateKeyPairSync } from "node:crypto";
import { createAuthorizationAttestation, createEvidenceAttestation, exportPublicKey } from "../src/index.mjs";

export function createEphemeralTrustBundle(proof, options = {}) {
  const authorizationKeys = generateKeyPairSync("ed25519"); const evidenceKeys = generateKeyPairSync("ed25519");
  const authorizationIssuerId = options.authorizationIssuerId ?? "reference.policy.authority";
  const authorizationKeyId = options.authorizationKeyId ?? "policy-key-001";
  const evidenceIssuerId = options.evidenceIssuerId ?? "reference.evidence.issuer";
  const evidenceKeyId = options.evidenceKeyId ?? "evidence-key-001";
  const subject = proof.proofBody.executionBinding.authorizingAccount;
  const profiles = [...proof.proofBody.semanticBindings.profiles];
  const trustedAuthorizationAuthorities = {
    trustSetType: "xguard-trusted-authorization-authority-set-v0.1",
    authorities: [{ issuerId: authorizationIssuerId, keyId: authorizationKeyId, algorithm: "Ed25519", publicKeyEncoding: "base64url-spki-der", publicKey: exportPublicKey(authorizationKeys.publicKey), status: "ACTIVE", allowedSubjects: [subject], validAfter: "0", validUntil: "1000" }]
  };
  const trustedEvidenceIssuers = {
    trustSetType: "xguard-trusted-evidence-issuer-set-v0.1",
    issuers: [{ issuerId: evidenceIssuerId, keyId: evidenceKeyId, algorithm: "Ed25519", publicKeyEncoding: "base64url-spki-der", publicKey: exportPublicKey(evidenceKeys.publicKey), status: "ACTIVE", allowedProfiles: profiles, validAfter: "0", validUntil: "1000" }]
  };
  const authorizationAttestation = createAuthorizationAttestation({ proof, issuerId: authorizationIssuerId, keyId: authorizationKeyId, privateKey: authorizationKeys.privateKey, issuedAtUnixSeconds: "200" });
  const evidenceAttestation = createEvidenceAttestation({ proof, issuerId: evidenceIssuerId, keyId: evidenceKeyId, privateKey: evidenceKeys.privateKey, issuedAtUnixSeconds: "200", validUntilUnixSeconds: "300" });
  return { authorizationKeys, evidenceKeys, authorizationAttestation, evidenceAttestation, trustedAuthorizationAuthorities, trustedEvidenceIssuers };
}

export function gateContext(bundle, overrides = {}) {
  return { authorizationAttestation: bundle.authorizationAttestation, evidenceAttestation: bundle.evidenceAttestation, trustedAuthorizationAuthorities: bundle.trustedAuthorizationAuthorities, trustedEvidenceIssuers: bundle.trustedEvidenceIssuers, verificationTimeUnixSeconds: "200", ...overrides };
}
