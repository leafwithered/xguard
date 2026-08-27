import assert from "node:assert/strict";
import test from "node:test";
import { canonicalJSONString } from "../../reference-kernel/src/canonicalize.mjs";
import { generateAuthorizationProof, generateEvaluationReceipt, proofBodyFingerprint } from "../src/index.mjs";
import { gateAuthorization, verifyAuthorizationProof } from "../../reference-verifier/src/index.mjs";
import { extraOutflowInputs, proofInputs, unknownInputs, violationInputs } from "../examples/fixtures.mjs";

const verify = (proof, time = "200") => verifyAuthorizationProof(proof, { verificationTimeUnixSeconds: time });

test("PASS + COMPLETE generates a reconstructable authorization proof", () => {
  const proof = generateAuthorizationProof(proofInputs()); const verification = verify(JSON.parse(JSON.stringify(proof)));
  assert.equal(verification.status, "VALID"); assert.equal(verification.reconstructedContainment.semanticResult, "PASS");
  const unauthenticated = gateAuthorization(proof, { verificationTimeUnixSeconds: "200" });
  assert.equal(unauthenticated.reasonCode, "AUTHORIZATION_TRUST_REQUIRED"); assert.equal(unauthenticated.disposition, "BLOCK");
});

test("non-PASS outcomes receive receipts but no authorization proof", async (suite) => {
  for (const [name, inputs, decision] of [["violation", violationInputs(), "VIOLATION"], ["extra outflow", extraOutflowInputs(), "VIOLATION"], ["unknown", unknownInputs(), "UNDETERMINED"]]) await suite.test(name, () => {
    const receipt = generateEvaluationReceipt(inputs); assert.equal(receipt.receiptBody.decision, decision); assert.equal("executionEligible" in receipt.receiptBody, false);
    assert.throws(() => generateAuthorizationProof(inputs), /NOT_ELIGIBLE/);
  });
});

test("proof binds every source and derived component with domain separation", () => {
  const proof = generateAuthorizationProof(proofInputs()); const fps = proof.proofBody.componentFingerprints;
  assert.equal(new Set(Object.values(fps)).size, Object.values(fps).length);
  assert.equal(proof.proofFingerprint, proofBodyFingerprint(proof.proofBody));
  assert.equal(proof.proofBody.executionBinding.executionFingerprint, fps.proposedExecution);
  assert.equal(proof.proofBody.executionBinding.stateEvidenceFingerprint, fps.executionEvidence);
  assert.equal(proof.proofBody.executionBinding.registryFingerprint, fps.semanticRegistry);
});

test("V2 and V3 both verify but have execution-specific graph/proof identities", () => {
  const a = generateAuthorizationProof(proofInputs("V2", "route-a")); const b = generateAuthorizationProof(proofInputs("V3", "route-b"));
  assert.equal(verify(a).status, "VALID"); assert.equal(verify(b).status, "VALID");
  assert.notEqual(a.proofBody.componentFingerprints.proposedExecution, b.proofBody.componentFingerprints.proposedExecution);
  assert.notEqual(a.proofBody.componentFingerprints.consequenceGraph, b.proofBody.componentFingerprints.consequenceGraph);
  assert.notEqual(a.proofFingerprint, b.proofFingerprint);
});

test("JSON roundtrip and object key insertion order preserve VALID", () => {
  const proof = generateAuthorizationProof(proofInputs()); const roundtrip = JSON.parse(JSON.stringify(proof));
  assert.equal(verify(roundtrip).status, "VALID");
  const reordered = { proofFingerprint: proof.proofFingerprint, proofBody: Object.fromEntries(Object.entries(proof.proofBody).reverse()) };
  assert.equal(canonicalJSONString(reordered), canonicalJSONString(proof)); assert.equal(verify(reordered).status, "VALID");
});

test("verification time is an external freshness gate", () => {
  const proof = generateAuthorizationProof(proofInputs());
  assert.equal(verify(proof, "99").status, "INVALID"); assert.equal(verify(proof, "501").status, "INVALID"); assert.equal(verify(proof, "200").status, "VALID");
});

test("unknown proof fields are structurally INVALID", () => { const proof = generateAuthorizationProof(proofInputs()); proof.proofBody.ignoredAuthority = true; assert.equal(verify(proof).status, "INVALID"); });

test("unsupported versions fail closed without crashing", async (suite) => {
  const cases = [
    ["proof", (p) => { p.proofBody.proofType = "xguard-authorization-proof-v9.9"; }],
    ["manifest", (p) => { p.proofBody.sourceInputs.manifest.manifestType = "xguard-authorization-manifest-v9.9"; }],
    ["graph", (p) => { p.proofBody.derivedArtifacts.consequenceGraph.graphType = "xguard-consequence-graph-v9.9"; }],
    ["registry", (p) => { p.proofBody.sourceInputs.semanticRegistry.registryVersion = "9.9.9"; }],
    ["adapter", (p) => { p.proofBody.semanticBindings.adapters[0].adapterVersion = "9.9.9"; }],
    ["canonicalization", (p) => { p.proofBody.canonicalizationVersion = "UNKNOWN"; }],
    ["hash suite", (p) => { p.proofBody.hashSuite = "UNKNOWN"; }]
  ];
  for (const [name, mutate] of cases) await suite.test(name, () => { const proof = generateAuthorizationProof(proofInputs()); mutate(proof); assert.equal(verify(proof).status, "UNSUPPORTED"); });
});

test("receipt cannot be passed to the proof gate", () => { const receipt = generateEvaluationReceipt(proofInputs()); const gate = gateAuthorization(receipt, { verificationTimeUnixSeconds: "200" }); assert.equal(gate.verification.status, "INVALID"); assert.equal(gate.disposition, "BLOCK"); });
