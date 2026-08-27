import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import { canonicalJSONString } from "../../reference-kernel/src/canonicalize.mjs";
import { generateAuthorizationProof } from "../../reference-proof/src/index.mjs";
import { proofInputs } from "../../reference-proof/examples/fixtures.mjs";
import { ReferenceReplayLedger, checkSafeAuthorization, consumeSafeAuthorization, normalizeRuntimePolicy, normalizeRuntimeState, normalizeSafeTransaction, runtimeTrustConfigFingerprint, safeExecutionBindingFingerprint, safeTransactionFingerprint } from "../src/index.mjs";
import { attestSubstitutedProof, cloneRequest, createReferenceRequest } from "../examples/fixtures.mjs";

test("exact Safe CALL is eligible without mutating replay state", () => {
  const request = createReferenceRequest();
  const first = checkSafeAuthorization(request); const second = checkSafeAuthorization(request);
  assert.equal(first.status, "ELIGIBLE"); assert.equal(first.disposition, "WOULD_EXECUTE");
  assert.equal(first.proofVerification.status, "VALID"); assert.equal(first.authorizationAuthentication.status, "AUTHENTIC"); assert.equal(first.evidenceAuthentication.status, "AUTHENTIC");
  assert.equal(second.executionBindingFingerprint, first.executionBindingFingerprint); assert.deepEqual(request.replayLedger.snapshot(), []);
});

test("consume atomically records the full replay identity", () => {
  const request = createReferenceRequest(); const result = consumeSafeAuthorization(request); const entries = request.replayLedger.snapshot();
  assert.equal(result.status, "CONSUMED"); assert.equal(entries.length, 1); assert.equal(entries[0].status, "CONSUMED");
  assert.equal(entries[0].safeTransactionFingerprint, result.executionBinding.safeTransactionFingerprint);
  assert.equal(entries[0].proofFingerprint, result.executionBinding.proofFingerprint); assert.equal(entries[0].sequenceIdentifier, result.executionBinding.sequenceIdentifier); assert.equal(entries[0].nonce, "7");
});

test("replay is blocked and failed checks never consume", () => {
  const request = createReferenceRequest(); assert.equal(consumeSafeAuthorization(request).status, "CONSUMED");
  const replay = consumeSafeAuthorization(request); assert.equal(replay.reasonCode, "ALREADY_CONSUMED"); assert.equal(request.replayLedger.snapshot().length, 1);
  const invalid = createReferenceRequest(); invalid.runtimeState.currentNonce = "8"; assert.equal(consumeSafeAuthorization(invalid).reasonCode, "SAFE_NONCE_OLD"); assert.deepEqual(invalid.replayLedger.snapshot(), []);
});

test("old and future Safe nonces fail closed", () => {
  const old = createReferenceRequest(); old.runtimeState.currentNonce = "8"; assert.equal(checkSafeAuthorization(old).reasonCode, "SAFE_NONCE_OLD");
  const future = createReferenceRequest(); future.runtimeState.currentNonce = "6"; assert.equal(checkSafeAuthorization(future).reasonCode, "SAFE_NONCE_FUTURE");
});

test("wrong calldata, Safe, chain, and runtime state are blocked", async (suite) => {
  const cases = [
    ["calldata", (r) => { r.safeTransaction.data = "0xdeadbeef"; }, "SAFE_EXECUTION_MISMATCH"],
    ["Safe", (r) => { r.safeTransaction.safeAddress = "0x9999999999999999999999999999999999999999"; }, "SAFE_SUBJECT_MISMATCH"],
    ["chain", (r) => { r.safeTransaction.chainId = 197; }, "SAFE_CHAIN_MISMATCH"],
    ["state Safe", (r) => { r.runtimeState.safeAddress = "0x9999999999999999999999999999999999999999"; }, "RUNTIME_SAFE_ADDRESS_MISMATCH"],
    ["state chain", (r) => { r.runtimeState.chainId = 197; }, "RUNTIME_CHAIN_ID_MISMATCH"]
  ];
  for (const [name, mutate, reason] of cases) await suite.test(name, () => { const request = createReferenceRequest(); mutate(request); const result = checkSafeAuthorization(request); assert.equal(result.reasonCode, reason); assert.equal(result.disposition, "BLOCK"); });
});

test("DELEGATECALL and MODULE_TRANSACTION are explicit unsupported boundaries", () => {
  const delegate = createReferenceRequest(); delegate.safeTransaction.operation = "DELEGATECALL"; assert.deepEqual([checkSafeAuthorization(delegate).status, checkSafeAuthorization(delegate).reasonCode], ["UNSUPPORTED", "DELEGATECALL_UNSUPPORTED"]);
  const module = createReferenceRequest(); module.safeTransaction.executionType = "MODULE_TRANSACTION"; assert.deepEqual([checkSafeAuthorization(module).status, checkSafeAuthorization(module).reasonCode], ["UNSUPPORTED", "MODULE_TRANSACTION_UNSUPPORTED"]);
});

test("P0-3 proof substitution and P0-3.1 attestation substitution are blocked", () => {
  const request = createReferenceRequest(); const proof = generateAuthorizationProof(proofInputs("V3", "substituted-sequence"));
  request.proof = proof; Object.assign(request, attestSubstitutedProof(proof, request.trust));
  assert.equal(checkSafeAuthorization(request).reasonCode, "SAFE_EXECUTION_MISMATCH");
  const auth = createReferenceRequest(); auth.authorizationAttestation.signature = `${auth.authorizationAttestation.signature[0] === "A" ? "B" : "A"}${auth.authorizationAttestation.signature.slice(1)}`; assert.equal(checkSafeAuthorization(auth).reasonCode, "AUTHORIZATION_NOT_AUTHENTIC");
  const evidence = createReferenceRequest(); evidence.evidenceAttestation.signature = `${evidence.evidenceAttestation.signature[0] === "A" ? "B" : "A"}${evidence.evidenceAttestation.signature.slice(1)}`; assert.equal(checkSafeAuthorization(evidence).reasonCode, "EVIDENCE_NOT_AUTHENTIC");
});

test("runtime trust configuration is pinned", () => {
  const request = createReferenceRequest(); const original = request.pinnedRuntimeTrustConfigFingerprint;
  request.trustedAuthorizationAuthorities.authorities[0].status = "REVOKED";
  assert.notEqual(runtimeTrustConfigFingerprint(request), original); assert.equal(checkSafeAuthorization(request).reasonCode, "RUNTIME_TRUST_CONFIG_MISMATCH");
});

test("gate age is bounded independently of proof validity", () => {
  const request = createReferenceRequest(); request.verificationTimeUnixSeconds = "261";
  assert.equal(checkSafeAuthorization(request).reasonCode, "GATE_AGE_EXCEEDED");
});

test("expired proof, stale evidence, and revoked keys fail closed", async (suite) => {
  await suite.test("expired proof", () => { const request = createReferenceRequest(); request.verificationTimeUnixSeconds = "501"; assert.equal(checkSafeAuthorization(request).reasonCode, "PROOF_NOT_VALID"); });
  await suite.test("stale evidence", () => { const request = createReferenceRequest(); request.verificationTimeUnixSeconds = "301"; assert.equal(checkSafeAuthorization(request).reasonCode, "EVIDENCE_NOT_AUTHENTIC"); });
  await suite.test("revoked authorization key", () => {
    const request = createReferenceRequest(); request.trustedAuthorizationAuthorities.authorities[0].status = "REVOKED";
    request.pinnedRuntimeTrustConfigFingerprint = runtimeTrustConfigFingerprint(request);
    assert.equal(checkSafeAuthorization(request).reasonCode, "AUTHORIZATION_NOT_AUTHENTIC");
  });
});

test("strict models reject unknown fields and noncanonical forms", async (suite) => {
  const request = createReferenceRequest();
  const cases = [
    ["transaction unknown field", () => normalizeSafeTransaction({ ...request.safeTransaction, ignored: true })],
    ["uppercase address", () => normalizeSafeTransaction({ ...request.safeTransaction, safeAddress: "0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" })],
    ["odd hex", () => normalizeSafeTransaction({ ...request.safeTransaction, data: "0xabc" })],
    ["noncanonical uint", () => normalizeSafeTransaction({ ...request.safeTransaction, nonce: "07" })],
    ["state provenance", () => normalizeRuntimeState({ ...request.runtimeState, provenance: "RPC" })],
    ["policy weakening", () => normalizeRuntimePolicy({ ...request.runtimePolicy, requireProof: false })]
  ];
  for (const [name, operation] of cases) await suite.test(name, () => assert.throws(operation));
});

test("canonical fingerprints bind every Safe field and use domain-separated SHA-256", () => {
  const request = createReferenceRequest(); const baseline = safeTransactionFingerprint(request.safeTransaction);
  assert.match(baseline, /^sha256:[0-9a-f]{64}$/u);
  const reordered = Object.fromEntries(Object.entries(request.safeTransaction).reverse()); assert.equal(safeTransactionFingerprint(reordered), baseline);
  const mutations = { safeAddress: "0x9999999999999999999999999999999999999999", chainId: 197, to: "0x9999999999999999999999999999999999999999", value: "1", data: "0xdeadbeef", operation: "DELEGATECALL", safeTxGas: "100001", baseGas: "21001", gasPrice: "1", gasToken: "0x9999999999999999999999999999999999999999", refundReceiver: "0x9999999999999999999999999999999999999999", nonce: "8" };
  for (const [key, value] of Object.entries(mutations)) assert.notEqual(baseline, safeTransactionFingerprint({ ...request.safeTransaction, [key]: value }), key);
  const checked = checkSafeAuthorization(request); assert.equal(checked.executionBindingFingerprint, safeExecutionBindingFingerprint(checked.executionBinding));
  assert.equal(canonicalJSONString(checked.executionBinding), canonicalJSONString(structuredClone(checked.executionBinding)));
});

test("all four runtime schemas are standalone Draft 2020-12 closed objects", () => {
  for (const name of ["safe-transaction", "safe-execution-binding", "safe-runtime-state", "safe-runtime-policy"]) {
    const schema = JSON.parse(fs.readFileSync(new URL(`../../schemas/${name}.schema.json`, import.meta.url), "utf8"));
    assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema"); assert.equal(schema.additionalProperties, false); assert.match(schema.$id, /^urn:xguard:schema:/u);
  }
});

test("a ledger blocks collisions on transaction, proof, sequence, or Safe nonce", () => {
  const request = createReferenceRequest(); const checked = checkSafeAuthorization(request); const ledger = new ReferenceReplayLedger(); assert.equal(ledger.consume(checked.executionBinding), true);
  for (const key of ["safeTransactionFingerprint", "proofFingerprint", "sequenceIdentifier"]) {
    const changed = { ...checked.executionBinding, [key]: key === "sequenceIdentifier" ? "different-sequence" : `sha256:${"a".repeat(64)}` };
    assert.equal(ledger.status(changed), "CONSUMED");
  }
  assert.equal(ledger.status({ ...checked.executionBinding, safeTransactionFingerprint: `sha256:${"b".repeat(64)}`, proofFingerprint: `sha256:${"c".repeat(64)}`, sequenceIdentifier: "different", safeNonce: "7" }), "CONSUMED");
});
