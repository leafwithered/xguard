import { canonicalJSONString } from "../../reference-kernel/src/canonicalize.mjs";
import { assertArray, assertExactKeys, assertObject, normalizeAddress, normalizeUint } from "../../reference-kernel/src/values.mjs";
import { ReferenceProfileRegistry } from "../../reference-adapters/src/registry.mjs";
import { CANONICALIZATION_VERSION, HASH_SUITE } from "./fingerprints.mjs";

const FP = /^sha256:[0-9a-f]{64}$/u;
const SEMVER = /^[0-9]+\.[0-9]+\.[0-9]+$/u;
const IDENTIFIER = /^[A-Za-z0-9._:-]{1,96}$/u;
const PROFILES = new Set(["ERC20_TRANSFER_V01", "TOKEN_AUTHORITY_CHANGE_V01", "SWAP_EXACT_IN_V01"]);

function exact(value, keys, label) { assertObject(value, label); assertExactKeys(value, keys, label); for (const key of keys) if (!Object.hasOwn(value, key)) throw new TypeError(`${label} is missing ${key}`); return value; }
function fp(value, label) { if (typeof value !== "string" || !FP.test(value)) throw new TypeError(`${label} is invalid`); return value; }
function identifier(value, label) { if (typeof value !== "string" || !IDENTIFIER.test(value)) throw new TypeError(`${label} is invalid`); return value; }
function semver(value, label) { if (typeof value !== "string" || !SEMVER.test(value)) throw new TypeError(`${label} is invalid`); return value; }

export function normalizeRegistrySnapshot(value) {
  const registry = exact(value, ["registryType", "registryVersion", "entries"], "semanticRegistry");
  if (registry.registryType !== "xguard-semantic-profile-registry-v0.1") throw new TypeError("unsupported semantic registry type");
  if (registry.registryVersion !== "0.1.0") throw new TypeError("unsupported semantic registry version");
  const normalized = new ReferenceProfileRegistry(registry.entries).entries;
  return { registryType: registry.registryType, registryVersion: registry.registryVersion, entries: normalized };
}

export function semanticBindings(execution, registrySnapshot) {
  const used = execution.calls.map((call) => {
    const entry = registrySnapshot.entries.find((candidate) => candidate.chainId === execution.chainId && candidate.target === call.to);
    if (!entry) throw new TypeError(`missing registry binding for ${call.callId}`);
    return entry;
  });
  const profiles = [...new Set(used.map((entry) => entry.profile))].sort();
  const adapters = [...new Map(used.map((entry) => [`${entry.adapterId}|${entry.adapterVersion}`, { adapterId: entry.adapterId, adapterVersion: entry.adapterVersion }])).values()].sort((a, b) => `${a.adapterId}|${a.adapterVersion}` < `${b.adapterId}|${b.adapterVersion}` ? -1 : 1);
  const runtimeTargets = [...new Map(used.map((entry) => [`${entry.chainId}|${entry.target}`, { chainId: entry.chainId, target: entry.target, runtimeCodeHash: entry.runtimeCodeHash, profile: entry.profile, adapterId: entry.adapterId, adapterVersion: entry.adapterVersion }])).values()].sort((a, b) => a.target < b.target ? -1 : 1);
  return { profiles, adapters, runtimeTargets };
}

export function validateProofEnvelope(value) {
  const envelope = exact(value, ["proofBody", "proofFingerprint"], "proof");
  fp(envelope.proofFingerprint, "proof.proofFingerprint");
  const body = exact(envelope.proofBody, ["proofType", "authorizationId", "canonicalizationVersion", "hashSuite", "issuedAtUnixSeconds", "completeCoverage", "sourceInputs", "derivedArtifacts", "componentFingerprints", "semanticBindings", "executionBinding"], "proof.proofBody");
  if (body.proofType !== "xguard-authorization-proof-v0.3") throw new TypeError("unsupported proof type");
  identifier(body.authorizationId, "proof.authorizationId");
  if (body.canonicalizationVersion !== CANONICALIZATION_VERSION) throw new TypeError("unsupported canonicalization version");
  if (body.hashSuite !== HASH_SUITE) throw new TypeError("unsupported hash suite");
  normalizeUint(body.issuedAtUnixSeconds, "proof.issuedAtUnixSeconds");
  if (body.completeCoverage !== true) throw new TypeError("authorization proof requires complete coverage");
  exact(body.sourceInputs, ["manifest", "proposedExecution", "executionEvidence", "semanticRegistry", "evaluationContext"], "proof.sourceInputs");
  exact(body.derivedArtifacts, ["invariantIR", "consequenceGraph", "containmentResult"], "proof.derivedArtifacts");
  exact(body.componentFingerprints, ["manifest", "invariantIR", "proposedExecution", "executionEvidence", "semanticRegistry", "consequenceGraph", "containmentResult", "evaluationContext"], "proof.componentFingerprints");
  Object.entries(body.componentFingerprints).forEach(([key, value]) => fp(value, `proof.componentFingerprints.${key}`));
  const bindings = exact(body.semanticBindings, ["profiles", "adapters", "runtimeTargets"], "proof.semanticBindings");
  assertArray(bindings.profiles, "proof.semanticBindings.profiles").forEach((profile) => { if (!PROFILES.has(profile)) throw new TypeError("unsupported semantic profile"); });
  assertArray(bindings.adapters, "proof.semanticBindings.adapters").forEach((entry, index) => { exact(entry, ["adapterId", "adapterVersion"], `adapters[${index}]`); identifier(entry.adapterId, "adapterId"); semver(entry.adapterVersion, "adapterVersion"); });
  assertArray(bindings.runtimeTargets, "proof.semanticBindings.runtimeTargets").forEach((entry, index) => { exact(entry, ["chainId", "target", "runtimeCodeHash", "profile", "adapterId", "adapterVersion"], `runtimeTargets[${index}]`); normalizeAddress(entry.target, "target"); });
  const binding = exact(body.executionBinding, ["bindingType", "chainId", "authorizingAccount", "executionFingerprint", "sequenceIdentifier", "evaluatedAtUnixSeconds", "validAfter", "validUntil", "registryFingerprint", "stateEvidenceFingerprint", "observationBlock"], "proof.executionBinding");
  if (binding.bindingType !== "xguard-execution-binding-v0.1") throw new TypeError("unsupported execution binding type");
  if (!Number.isSafeInteger(binding.chainId) || binding.chainId < 1) throw new TypeError("invalid binding chainId");
  normalizeAddress(binding.authorizingAccount, "authorizingAccount"); fp(binding.executionFingerprint, "executionFingerprint"); identifier(binding.sequenceIdentifier, "sequenceIdentifier");
  for (const key of ["evaluatedAtUnixSeconds", "validAfter", "validUntil"]) normalizeUint(binding[key], key);
  fp(binding.registryFingerprint, "registryFingerprint"); fp(binding.stateEvidenceFingerprint, "stateEvidenceFingerprint");
  exact(binding.observationBlock, ["status", "provenance"], "observationBlock");
  if (binding.observationBlock.status !== "ABSENT" || binding.observationBlock.provenance !== "REFERENCE_OFFLINE_EVIDENCE") throw new TypeError("unsupported observation block claim");
  return envelope;
}

export function equalCanonical(left, right) { return canonicalJSONString(left) === canonicalJSONString(right); }
