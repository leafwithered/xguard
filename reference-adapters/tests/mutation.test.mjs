import assert from "node:assert/strict";
import test from "node:test";
import { evaluateAuthorization } from "../../reference-kernel/src/api.mjs";
import { ReferenceEvmConsequenceBuilder } from "../src/index.mjs";
import { ADDRESSES, evidenceFor, evaluationContext, passExecution, registry, treasuryManifest } from "../examples/fixtures.mjs";

const cases = [
  ["balance delta", (_execution, evidence) => { evidence.calls[0].balanceDeltas[0].rawAmount = "10001"; }],
  ["allowance after", (_execution, evidence) => { evidence.calls[0].allowanceObservations[0].afterRawAmount = "1"; }],
  ["allowance before/post", (_execution, evidence) => { evidence.calls[0].allowanceObservations[0].beforeRawAmount = "1"; evidence.calls[0].allowanceObservations[0].afterRawAmount = "1"; }],
  ["recipient", (_execution, evidence) => { evidence.calls[0].balanceDeltas[1].to = ADDRESSES.attacker; }],
  ["execution fingerprint", (_execution, evidence) => { evidence.executionFingerprintRef = `sha256:${"a".repeat(64)}`; }],
  ["runtime code hash", (_execution, evidence) => { evidence.calls[0].runtimeCodeHash = `0x${"ab".repeat(32)}`; }],
  ["adapter version", (_execution, evidence) => { evidence.calls[0].adapterVersion = "0.1.1"; }],
  ["coverage", (_execution, evidence) => { evidence.calls[0].coverageStatus = "PARTIAL"; }],
  ["extra outflow", (_execution, evidence) => { evidence.calls[0].balanceDeltas.push({ order: 2, direction: "OUTFLOW", asset: ADDRESSES.dai, rawAmount: "1", from: ADDRESSES.treasury, to: ADDRESSES.pool }); }],
  ["direction forgery", (_execution, evidence) => { evidence.calls[0].balanceDeltas.push({ order: 2, direction: "INFLOW", asset: ADDRESSES.dai, rawAmount: "1", from: ADDRESSES.treasury, to: ADDRESSES.pool }); }]
];

test("lightweight reference-evidence mutations cannot preserve executable PASS", async (suite) => {
  for (const [name, mutate] of cases) await suite.test(name, () => {
    const execution = passExecution(); const evidence = evidenceFor(execution); mutate(execution, evidence);
    const outcome = evaluateAuthorization({ manifest: treasuryManifest(), proposedExecution: execution, stateContext: evidence, evaluationContext: evaluationContext(), consequenceBuilder: new ReferenceEvmConsequenceBuilder(registry()) });
    assert.equal(outcome.shouldExecute, false); assert.notEqual(outcome.decision, "PASS");
  });
});
