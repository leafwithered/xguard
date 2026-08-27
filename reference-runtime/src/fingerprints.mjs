import { fingerprint } from "../../reference-kernel/src/canonicalize.mjs";
import { validateAuthorizationAttestation, validateAuthorizationTrustSet, validateEvidenceAttestation, validateEvidenceTrustSet } from "../../reference-trust/src/model.mjs";
import { normalizeRuntimePolicy, normalizeSafeExecutionBinding, normalizeSafeTransaction } from "./model.mjs";

export const SAFE_TRANSACTION_DOMAIN = "XGUARD_SAFE_TRANSACTION_V01";
export const SAFE_EXECUTION_BINDING_DOMAIN = "XGUARD_SAFE_EXECUTION_BINDING_V01";
export const SAFE_RUNTIME_TRUST_CONFIG_DOMAIN = "XGUARD_SAFE_RUNTIME_TRUST_CONFIG_V01";

const domainFingerprint = (domain, payload) => fingerprint({ domain, version: "0.1", payload });

export function safeTransactionFingerprint(value) { return domainFingerprint(SAFE_TRANSACTION_DOMAIN, normalizeSafeTransaction(value)); }
export function safeExecutionBindingFingerprint(value) { return domainFingerprint(SAFE_EXECUTION_BINDING_DOMAIN, normalizeSafeExecutionBinding(value)); }
export function authorizationAttestationFingerprint(value) { validateAuthorizationAttestation(value); return domainFingerprint("XGUARD_AUTHORIZATION_ATTESTATION_ENVELOPE_V01", value); }
export function evidenceAttestationFingerprint(value) { validateEvidenceAttestation(value); return domainFingerprint("XGUARD_EVIDENCE_ATTESTATION_ENVELOPE_V01", value); }

export function runtimeTrustConfigFingerprint({ runtimePolicy, trustedAuthorizationAuthorities, trustedEvidenceIssuers } = {}) {
  validateAuthorizationTrustSet(trustedAuthorizationAuthorities);
  validateEvidenceTrustSet(trustedEvidenceIssuers);
  return domainFingerprint(SAFE_RUNTIME_TRUST_CONFIG_DOMAIN, { runtimePolicy: normalizeRuntimePolicy(runtimePolicy), trustedAuthorizationAuthorities, trustedEvidenceIssuers });
}
