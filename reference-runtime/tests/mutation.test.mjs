import assert from "node:assert/strict";
import test from "node:test";
import { checkSafeAuthorization, consumeSafeAuthorization } from "../src/index.mjs";
import { createReferenceRequest } from "../examples/fixtures.mjs";

const other = "0x9999999999999999999999999999999999999999";
const safeMutations = [
  ["safeAddress", (r) => { r.safeTransaction.safeAddress = other; }],
  ["chainId", (r) => { r.safeTransaction.chainId = 197; }],
  ["to", (r) => { r.safeTransaction.to = other; }],
  ["value", (r) => { r.safeTransaction.value = "1"; }],
  ["data", (r) => { r.safeTransaction.data = "0xdeadbeef"; }],
  ["safeTxGas", (r) => { r.safeTransaction.safeTxGas = "100001"; }],
  ["baseGas", (r) => { r.safeTransaction.baseGas = "21001"; }],
  ["gasPrice", (r) => { r.safeTransaction.gasPrice = "1"; }],
  ["gasToken", (r) => { r.safeTransaction.gasToken = other; }],
  ["refundReceiver", (r) => { r.safeTransaction.refundReceiver = other; }],
  ["nonce", (r) => { r.safeTransaction.nonce = "8"; }]
];

for (const [name, mutate] of safeMutations) test(`Safe ${name} mutation cannot preserve execution eligibility`, () => {
  const request = createReferenceRequest(); mutate(request); const result = checkSafeAuthorization(request);
  assert.equal(result.disposition, "BLOCK"); assert.notEqual(result.status, "ELIGIBLE");
});

test("operation mutation fails closed as unsupported", () => { const request = createReferenceRequest(); request.safeTransaction.operation = "DELEGATECALL"; assert.equal(checkSafeAuthorization(request).disposition, "BLOCK"); });
test("proof fingerprint mutation cannot execute", () => { const request = createReferenceRequest(); request.proof.proofFingerprint = `sha256:${"a".repeat(64)}`; assert.equal(checkSafeAuthorization(request).disposition, "BLOCK"); });
test("authorization attestation mutation cannot execute", () => { const request = createReferenceRequest(); request.authorizationAttestation.attestationBody.validUntil = "499"; assert.equal(checkSafeAuthorization(request).disposition, "BLOCK"); });
test("evidence attestation mutation cannot execute", () => { const request = createReferenceRequest(); request.evidenceAttestation.attestationBody.coverageStatus = "PARTIAL"; assert.equal(checkSafeAuthorization(request).disposition, "BLOCK"); });
test("trust configuration mutation cannot execute", () => { const request = createReferenceRequest(); request.trustedEvidenceIssuers.issuers[0].status = "REVOKED"; assert.equal(checkSafeAuthorization(request).disposition, "BLOCK"); });
test("sequence mutation cannot execute", () => { const request = createReferenceRequest(); request.proof.proofBody.executionBinding.sequenceIdentifier = "mutated-sequence"; assert.equal(checkSafeAuthorization(request).disposition, "BLOCK"); });
test("runtime nonce mutation cannot execute", () => { const request = createReferenceRequest(); request.runtimeState.currentNonce = "9"; assert.equal(checkSafeAuthorization(request).disposition, "BLOCK"); });
test("pinned transaction identity mutation cannot execute", () => { const request = createReferenceRequest(); request.pinnedSafeTransactionFingerprint = `sha256:${"a".repeat(64)}`; assert.equal(checkSafeAuthorization(request).disposition, "BLOCK"); });
test("consumption mutation cannot execute twice", () => { const request = createReferenceRequest(); assert.equal(consumeSafeAuthorization(request).status, "CONSUMED"); assert.equal(consumeSafeAuthorization(request).disposition, "BLOCK"); });

test("mutation suite has zero false executable outcomes", () => {
  const outcomes = safeMutations.map(([, mutate]) => { const request = createReferenceRequest(); mutate(request); return checkSafeAuthorization(request).disposition; });
  assert.equal(outcomes.filter((value) => value === "WOULD_EXECUTE").length, 0);
});
