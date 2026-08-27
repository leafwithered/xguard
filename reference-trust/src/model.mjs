import { createPublicKey } from "node:crypto";
import { canonicalJSONString } from "../../reference-kernel/src/canonicalize.mjs";
import { assertArray, assertExactKeys, assertObject, normalizeAddress, normalizeUint } from "../../reference-kernel/src/values.mjs";
import { CANONICALIZATION_VERSION, domainFingerprint } from "../../reference-proof/src/fingerprints.mjs";

export const AUTHORIZATION_ATTESTATION_DOMAIN = "XGUARD_AUTHORIZATION_ATTESTATION_V01";
export const EVIDENCE_ATTESTATION_DOMAIN = "XGUARD_EVIDENCE_ATTESTATION_V01";
export const SIGNATURE_ALGORITHM = "Ed25519";
export const SIGNATURE_ENCODING = "base64url";
export const PUBLIC_KEY_ENCODING = "base64url-spki-der";

const IDENTIFIER = /^[A-Za-z0-9._:-]{1,96}$/u;
const FINGERPRINT = /^sha256:[0-9a-f]{64}$/u;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/u;
const PUBLIC_KEY = /^[A-Za-z0-9_-]{59}$/u;
const PROFILES = new Set(["ERC20_TRANSFER_V01", "TOKEN_AUTHORITY_CHANGE_V01", "SWAP_EXACT_IN_V01"]);

function exact(value, keys, label) {
  assertObject(value, label); assertExactKeys(value, keys, label);
  for (const key of keys) if (!Object.hasOwn(value, key)) throw new TypeError(`${label} is missing ${key}`);
  return value;
}
function identifier(value, label) { if (typeof value !== "string" || !IDENTIFIER.test(value)) throw new TypeError(`${label} is invalid`); return value; }
function fingerprint(value, label) { if (typeof value !== "string" || !FINGERPRINT.test(value)) throw new TypeError(`${label} is invalid`); return value; }
function canonicalUint(value, label) { return normalizeUint(value, label); }
function orderedUnique(values, normalize, label) {
  const normalized = assertArray(values, label).map((value, index) => normalize(value, `${label}[${index}]`));
  if (new Set(normalized).size !== normalized.length) throw new TypeError(`${label} contains duplicates`);
  if (normalized.some((value, index) => index > 0 && normalized[index - 1] >= value)) throw new TypeError(`${label} must be strictly sorted`);
  return normalized;
}
function profile(value, label) { if (!PROFILES.has(value)) throw new TypeError(`${label} is unsupported`); return value; }

export function exportPublicKey(publicKey) {
  const key = publicKey?.type === "public" ? publicKey : createPublicKey(publicKey);
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("public key must be Ed25519");
  return key.export({ format: "der", type: "spki" }).toString("base64url");
}

export function importPublicKey(encoded) {
  if (typeof encoded !== "string" || !PUBLIC_KEY.test(encoded)) throw new TypeError("publicKey must be canonical base64url Ed25519 SPKI DER");
  const bytes = Buffer.from(encoded, "base64url");
  if (bytes.length !== 44 || bytes.toString("base64url") !== encoded) throw new TypeError("publicKey encoding is invalid");
  const key = createPublicKey({ key: bytes, format: "der", type: "spki" });
  if (key.asymmetricKeyType !== "ed25519" || exportPublicKey(key) !== encoded) throw new TypeError("publicKey is not canonical Ed25519 SPKI DER");
  return key;
}

export function signedBytes(domain, body) {
  return Buffer.from(canonicalJSONString({ domain, version: "0.1", payload: body }), "utf8");
}
export function attestationBodyFingerprint(domain, body) { return domainFingerprint(domain, "0.1", body); }

function validateCommonBody(body, type, label) {
  if (body.attestationType !== type) throw new TypeError(`${label}.attestationType is unsupported`);
  identifier(body.issuerId, `${label}.issuerId`); identifier(body.keyId, `${label}.keyId`);
  if (body.algorithm !== SIGNATURE_ALGORITHM) throw new TypeError(`${label}.algorithm is unsupported`);
  if (body.signatureEncoding !== SIGNATURE_ENCODING) throw new TypeError(`${label}.signatureEncoding is unsupported`);
  if (body.canonicalizationVersion !== CANONICALIZATION_VERSION) throw new TypeError(`${label}.canonicalizationVersion is unsupported`);
}

export function validateAuthorizationAttestation(value) {
  const envelope = exact(value, ["attestationBody", "attestationBodyFingerprint", "signature"], "authorizationAttestation");
  fingerprint(envelope.attestationBodyFingerprint, "authorizationAttestation.attestationBodyFingerprint");
  const signatureBytes = typeof envelope.signature === "string" ? Buffer.from(envelope.signature, "base64url") : Buffer.alloc(0);
  if (typeof envelope.signature !== "string" || !SIGNATURE.test(envelope.signature) || signatureBytes.length !== 64 || signatureBytes.toString("base64url") !== envelope.signature) throw new TypeError("authorizationAttestation.signature is invalid");
  const body = exact(envelope.attestationBody, ["attestationType", "issuerId", "keyId", "algorithm", "signatureEncoding", "canonicalizationVersion", "authorizationId", "authorizingSubject", "manifestFingerprint", "validAfter", "validUntil", "issuedAtUnixSeconds"], "authorizationAttestation.attestationBody");
  validateCommonBody(body, "xguard-authorization-attestation-v0.1", "authorizationAttestation.attestationBody");
  identifier(body.authorizationId, "authorizationAttestation.authorizationId"); normalizeAddress(body.authorizingSubject, "authorizationAttestation.authorizingSubject"); fingerprint(body.manifestFingerprint, "authorizationAttestation.manifestFingerprint");
  canonicalUint(body.validAfter, "authorizationAttestation.validAfter"); canonicalUint(body.validUntil, "authorizationAttestation.validUntil"); canonicalUint(body.issuedAtUnixSeconds, "authorizationAttestation.issuedAtUnixSeconds");
  if (BigInt(body.validAfter) > BigInt(body.validUntil)) throw new TypeError("authorization attestation validity is inverted");
  return envelope;
}

export function validateEvidenceAttestation(value) {
  const envelope = exact(value, ["attestationBody", "attestationBodyFingerprint", "signature"], "evidenceAttestation");
  fingerprint(envelope.attestationBodyFingerprint, "evidenceAttestation.attestationBodyFingerprint");
  const signatureBytes = typeof envelope.signature === "string" ? Buffer.from(envelope.signature, "base64url") : Buffer.alloc(0);
  if (typeof envelope.signature !== "string" || !SIGNATURE.test(envelope.signature) || signatureBytes.length !== 64 || signatureBytes.toString("base64url") !== envelope.signature) throw new TypeError("evidenceAttestation.signature is invalid");
  const body = exact(envelope.attestationBody, ["attestationType", "issuerId", "keyId", "algorithm", "signatureEncoding", "canonicalizationVersion", "proposedExecutionFingerprint", "executionEvidenceFingerprint", "semanticRegistryFingerprint", "chainId", "subject", "evaluatedAtUnixSeconds", "issuedAtUnixSeconds", "validUntilUnixSeconds", "profiles", "coverageStatus"], "evidenceAttestation.attestationBody");
  validateCommonBody(body, "xguard-evidence-attestation-v0.1", "evidenceAttestation.attestationBody");
  fingerprint(body.proposedExecutionFingerprint, "evidenceAttestation.proposedExecutionFingerprint"); fingerprint(body.executionEvidenceFingerprint, "evidenceAttestation.executionEvidenceFingerprint"); fingerprint(body.semanticRegistryFingerprint, "evidenceAttestation.semanticRegistryFingerprint");
  if (!Number.isSafeInteger(body.chainId) || body.chainId < 1) throw new TypeError("evidenceAttestation.chainId is invalid");
  normalizeAddress(body.subject, "evidenceAttestation.subject"); canonicalUint(body.evaluatedAtUnixSeconds, "evidenceAttestation.evaluatedAtUnixSeconds"); canonicalUint(body.issuedAtUnixSeconds, "evidenceAttestation.issuedAtUnixSeconds"); canonicalUint(body.validUntilUnixSeconds, "evidenceAttestation.validUntilUnixSeconds");
  orderedUnique(body.profiles, profile, "evidenceAttestation.profiles");
  if (body.coverageStatus !== "COMPLETE") throw new TypeError("evidence attestation requires COMPLETE coverage");
  if (BigInt(body.issuedAtUnixSeconds) > BigInt(body.validUntilUnixSeconds)) throw new TypeError("evidence attestation freshness is inverted");
  return envelope;
}

function validateTrustEntry(value, label, scopeKey) {
  const keys = ["issuerId", "keyId", "algorithm", "publicKeyEncoding", "publicKey", "status", scopeKey, "validAfter", "validUntil"];
  const entry = exact(value, keys, label); identifier(entry.issuerId, `${label}.issuerId`); identifier(entry.keyId, `${label}.keyId`);
  if (entry.algorithm !== SIGNATURE_ALGORITHM) throw new TypeError(`${label}.algorithm is unsupported`);
  if (entry.publicKeyEncoding !== PUBLIC_KEY_ENCODING) throw new TypeError(`${label}.publicKeyEncoding is unsupported`);
  importPublicKey(entry.publicKey);
  if (entry.status !== "ACTIVE" && entry.status !== "REVOKED") throw new TypeError(`${label}.status is invalid`);
  canonicalUint(entry.validAfter, `${label}.validAfter`); canonicalUint(entry.validUntil, `${label}.validUntil`);
  if (BigInt(entry.validAfter) > BigInt(entry.validUntil)) throw new TypeError(`${label} validity is inverted`);
  if (scopeKey === "allowedSubjects") orderedUnique(entry.allowedSubjects, normalizeAddress, `${label}.allowedSubjects`);
  else orderedUnique(entry.allowedProfiles, profile, `${label}.allowedProfiles`);
  return entry;
}

function validateTrustSet(value, type, collectionKey, scopeKey, label) {
  const set = exact(value, ["trustSetType", collectionKey], label);
  if (set.trustSetType !== type) throw new TypeError(`${label}.trustSetType is unsupported`);
  const entries = assertArray(set[collectionKey], `${label}.${collectionKey}`);
  entries.forEach((entry, index) => validateTrustEntry(entry, `${label}.${collectionKey}[${index}]`, scopeKey));
  const identities = entries.map((entry) => `${entry.issuerId}|${entry.keyId}`);
  if (new Set(identities).size !== identities.length) throw new TypeError(`${label} contains duplicate issuer/key identities`);
  return set;
}

export function validateAuthorizationTrustSet(value) { return validateTrustSet(value, "xguard-trusted-authorization-authority-set-v0.1", "authorities", "allowedSubjects", "trustedAuthorizationAuthorities"); }
export function validateEvidenceTrustSet(value) { return validateTrustSet(value, "xguard-trusted-evidence-issuer-set-v0.1", "issuers", "allowedProfiles", "trustedEvidenceIssuers"); }
