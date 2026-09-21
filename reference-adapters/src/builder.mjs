import { CONSEQUENCE_BUILDER_INTERFACE_VERSION } from "../../reference-kernel/src/builder-interface.mjs";
import { fingerprint, canonicalJSONString } from "../../reference-kernel/src/canonicalize.mjs";
import { validateConsequenceGraph } from "../../reference-kernel/src/validation.mjs";
import { calculateDelta } from "../../reference-kernel/src/values.mjs";
import { SELECTORS, callSelector, decodeErc20Approve, decodeErc20Transfer, decodeErc20TransferFrom, decodePermit2Approve, decodeV2SwapExactIn, decodeV3ExactInputSingle } from "./abi.mjs";
import { normalizeEvidence, normalizeExecution } from "./model.mjs";
import { ReferenceProfileRegistry } from "./registry.mjs";

const EFFECT_TYPES = ["ASSET_OUTFLOW", "ASSET_INFLOW", "ALLOWANCE_CHANGE", "AUTHORITY_CHANGE", "UNKNOWN_EFFECT"];
const GRAPH_PROFILE = "TREASURY_GATE_REFERENCE_EVM_V01";

function token(address) { return { assetType: "TOKEN", address }; }
function evidenceLocator(callId, kind, order = null) { return `calls/${callId}/${kind}${order === null ? "" : `/${order}`}`; }

function trustedBinding(entry, callEvidence) {
  return callEvidence.runtimeCodeHash === entry.runtimeCodeHash
    && callEvidence.adapterId === entry.adapterId
    && callEvidence.adapterVersion === entry.adapterVersion
    && callEvidence.coverageStatus === "COMPLETE"
    && entry.coverage === "COMPLETE"
    && entry.assurance === "REFERENCE_PINNED_EXACT";
}

function balanceEffects(callEvidence) {
  return callEvidence.balanceDeltas.map((delta) => ({
    effectType: delta.direction === "OUTFLOW" ? "ASSET_OUTFLOW" : "ASSET_INFLOW",
    asset: token(delta.asset), rawAmount: delta.rawAmount, from: delta.from, to: delta.to,
    locator: evidenceLocator(callEvidence.callId, "balanceDeltas", delta.order), stateReference: null
  }));
}

function allowanceEffects(callEvidence) {
  return callEvidence.allowanceObservations.map((observation) => {
    const delta = calculateDelta(observation.beforeRawAmount, observation.afterRawAmount);
    return {
      effectType: "ALLOWANCE_CHANGE", owner: observation.owner, asset: token(observation.asset), spender: observation.spender,
      beforeRawAmount: observation.beforeRawAmount, afterRawAmount: observation.afterRawAmount,
      delta: { direction: delta.deltaDirection, rawAmount: delta.deltaRawAmount }, persistence: "PERSISTENT",
      locator: evidenceLocator(callEvidence.callId, "allowanceObservations", observation.order),
      stateReference: `${callEvidence.callId}:allowance:${observation.order}`,
      stateValue: observation
    };
  });
}

function requiredSwapDeltas(decoded, callEvidence, subject) {
  const tokenIn = decoded.path?.[0] ?? decoded.tokenIn;
  const tokenOut = decoded.path?.at(-1) ?? decoded.tokenOut;
  const hasOut = callEvidence.balanceDeltas.some((delta) => delta.direction === "OUTFLOW" && delta.asset === tokenIn && delta.from === subject && delta.rawAmount === decoded.amountIn);
  const hasIn = callEvidence.balanceDeltas.some((delta) => delta.direction === "INFLOW" && delta.asset === tokenOut && delta.to === decoded.recipient && BigInt(delta.rawAmount) >= BigInt(decoded.amountOutMinimum));
  return hasOut && hasIn;
}

function analyzeCall(call, callEvidence, entry, subject) {
  const effects = [];
  const unknowns = [];
  const addUnknown = (reasonCode, detail) => unknowns.push({ reasonCode, detail });
  if (call.callType !== "CALL") addUnknown("UNSUPPORTED_CALL_TYPE", `call ${call.callId} uses ${call.callType}`);
  if (call.value !== "0") addUnknown("NONZERO_NATIVE_VALUE", `call ${call.callId} transfers native value outside the selected token profiles`);
  if (entry === null) addUnknown("UNREGISTERED_TARGET", `call ${call.callId} target has no exact reference profile binding`);
  if (callEvidence === null) addUnknown("MISSING_CALL_EVIDENCE", `call ${call.callId} has no bound offline evidence`);
  if (unknowns.length > 0) return { effects, unknowns };
  if (!trustedBinding(entry, callEvidence)) {
    addUnknown("REFERENCE_BINDING_MISMATCH", `call ${call.callId} code, adapter, assurance, or coverage binding is not exact`);
    return { effects, unknowns };
  }
  // Local state observations may establish delivery to a third party. Preserve
  // that recipient so containment can report a violation rather than erasing it.
  const localSwap = callEvidence.provenance === "LOCAL_ANVIL_EXECUTION" && entry.profile === "SWAP_EXACT_IN_V01";
  const invalidDirection = callEvidence.balanceDeltas.find((delta) => delta.direction === "OUTFLOW" ? delta.from !== subject : !localSwap && delta.to !== subject);
  if (invalidDirection) {
    addUnknown("BALANCE_DIRECTION_INCONSISTENT", `call ${call.callId} ${invalidDirection.direction} observation is not oriented to the authorizing subject`);
    return { effects, unknowns };
  }

  let selector;
  try { selector = callSelector(call.data); } catch (error) {
    addUnknown("MALFORMED_CALLDATA", error.message); return { effects, unknowns };
  }
  try {
    if (entry.profile === "ERC20_TRANSFER_V01") {
      const decoded = selector === SELECTORS.ERC20_TRANSFER ? decodeErc20Transfer(call.data)
        : selector === SELECTORS.ERC20_TRANSFER_FROM ? decodeErc20TransferFrom(call.data) : null;
      if (decoded === null) { addUnknown("UNSUPPORTED_SELECTOR", `selector ${selector} is outside ERC20_TRANSFER_V01`); return { effects, unknowns }; }
      const from = decoded.from ?? subject;
      const expectedDirection = from === subject ? "OUTFLOW" : decoded.to === subject ? "INFLOW" : null;
      const consistent = expectedDirection !== null && callEvidence.allowanceObservations.length === 0 && callEvidence.balanceDeltas.length === 1
        && callEvidence.balanceDeltas[0].direction === expectedDirection && callEvidence.balanceDeltas[0].asset === call.to
        && callEvidence.balanceDeltas[0].from === from && callEvidence.balanceDeltas[0].to === decoded.to && callEvidence.balanceDeltas[0].rawAmount === decoded.amount;
      effects.push(...balanceEffects(callEvidence));
      if (!consistent) addUnknown("TRANSFER_EVIDENCE_INCONSISTENT", `call ${call.callId} evidence does not establish exact standard ERC-20 movement`);
    } else if (entry.profile === "TOKEN_AUTHORITY_CHANGE_V01") {
      if (selector === SELECTORS.ERC20_APPROVE) {
        const decoded = decodeErc20Approve(call.data);
        effects.push(...allowanceEffects(callEvidence));
        const consistent = callEvidence.balanceDeltas.length === 0 && callEvidence.allowanceObservations.length === 1
          && callEvidence.allowanceObservations[0].owner === subject && callEvidence.allowanceObservations[0].asset === call.to
          && callEvidence.allowanceObservations[0].spender === decoded.spender && callEvidence.allowanceObservations[0].afterRawAmount === decoded.amount;
        if (!consistent) addUnknown("ALLOWANCE_EVIDENCE_INCONSISTENT", `call ${call.callId} pre/post allowance evidence does not match approve calldata`);
      } else if (selector === SELECTORS.PERMIT2_APPROVE) {
        const decoded = decodePermit2Approve(call.data);
        const observation = callEvidence.permit2Observations[0];
        const consistent = callEvidence.permit2Observations.length === 1 && observation.owner === subject && observation.token === decoded.token
          && observation.spender === decoded.spender && observation.amount === decoded.amount && observation.expiration === decoded.expiration;
        if (!consistent) addUnknown("PERMIT2_EVIDENCE_INCONSISTENT", `call ${call.callId} lacks matching owner/token/spender/amount/expiration/nonce observations`);
        else addUnknown("PERMIT2_STATE_DIMENSIONS_UNREPRESENTED", `decoded amount=${decoded.amount}, expiration=${decoded.expiration}, nonce=${observation.nonceBefore}->${observation.nonceAfter}; expiration and nonce are not represented by Consequence Graph v0.1`);
      } else addUnknown("UNSUPPORTED_SELECTOR", `selector ${selector} is outside TOKEN_AUTHORITY_CHANGE_V01`);
    } else if (entry.profile === "SWAP_EXACT_IN_V01") {
      const decoded = selector === SELECTORS.V2_SWAP_EXACT_TOKENS_FOR_TOKENS ? decodeV2SwapExactIn(call.data)
        : selector === SELECTORS.V3_EXACT_INPUT_SINGLE ? decodeV3ExactInputSingle(call.data) : null;
      if (decoded === null) { addUnknown("UNSUPPORTED_SELECTOR", `selector ${selector} is outside SWAP_EXACT_IN_V01`); return { effects, unknowns }; }
      effects.push(...balanceEffects(callEvidence), ...allowanceEffects(callEvidence));
      if (!requiredSwapDeltas(decoded, callEvidence, subject)) addUnknown("SWAP_EVIDENCE_INCONSISTENT", `call ${call.callId} evidence does not bind amountIn and actual token pair/recipient deltas`);
    } else addUnknown("UNSUPPORTED_PROFILE", `profile ${entry.profile} is unsupported`);
  } catch (error) {
    addUnknown("MALFORMED_CALLDATA", error.message);
  }
  return { effects, unknowns };
}

export class ReferenceEvmConsequenceBuilder {
  interfaceVersion = CONSEQUENCE_BUILDER_INTERFACE_VERSION;
  builderId = "org.xguard.reference.evm";
  builderVersion = "0.2.0";

  constructor(registry) {
    this.registry = registry instanceof ReferenceProfileRegistry ? registry : new ReferenceProfileRegistry(registry);
  }

  supports(input) { return input?.executionType === "xguard-evm-execution-v0.1"; }

  build(input, evidenceInput) {
    const execution = normalizeExecution(input);
    const evidence = normalizeEvidence(evidenceInput, execution);
    const evidenceByCall = new Map(evidence.calls.map((item) => [item.callId, item]));
    const effectsByCall = [];
    const unknownReasons = [];
    for (const call of execution.calls) {
      const result = evidence.bindingMatches
        ? analyzeCall(call, evidenceByCall.get(call.callId) ?? null, this.registry.resolve(execution.chainId, call.to), execution.subject)
        : { effects: [], unknowns: [{ reasonCode: "EXECUTION_FINGERPRINT_MISMATCH", detail: "offline evidence does not bind the normalized execution fingerprint" }] };
      effectsByCall.push({ call, callEvidence: evidenceByCall.get(call.callId) ?? null, ...result });
      unknownReasons.push(...result.unknowns.map((item) => `${item.reasonCode}: ${item.detail}`));
    }
    for (const callEvidence of evidence.calls) if (!execution.calls.some((call) => call.callId === callEvidence.callId)) unknownReasons.push(`ORPHAN_CALL_EVIDENCE: evidence for ${callEvidence.callId} has no execution call`);

    const bindingInputs = effectsByCall.flatMap((item) => item.effects.filter((effect) => effect.stateReference !== null));
    bindingInputs.sort((left, right) => left.stateReference < right.stateReference ? -1 : left.stateReference > right.stateReference ? 1 : 0);
    const bindingMap = new Map();
    const stateBindings = bindingInputs.map((effect, index) => {
      const binding = { id: `state-${String(index).padStart(3, "0")}`, bindingType: "REFERENCE_OFFLINE_OBSERVATION", reference: effect.stateReference, fingerprint: fingerprint(effect.stateValue) };
      bindingMap.set(effect.stateReference, binding.id); return binding;
    });

    const rawNodes = [];
    for (const item of effectsByCall) {
      for (const effect of item.effects) rawNodes.push({ call: item.call, callEvidence: item.callEvidence, effect });
      for (const unknown of item.unknowns) rawNodes.push({ call: item.call, callEvidence: item.callEvidence, unknown });
    }
    if (evidence.calls.some((item) => !execution.calls.some((call) => call.callId === item.callId))) {
      const root = execution.calls.find((call) => call.callId === execution.rootCallId);
      rawNodes.push({ call: root, callEvidence: null, unknown: { reasonCode: "ORPHAN_CALL_EVIDENCE", detail: "offline evidence contains a call absent from the normalized execution" } });
    }
    const firstNodeIndexByCall = new Map();
    rawNodes.forEach((item, index) => { if (!firstNodeIndexByCall.has(item.call.callId)) firstNodeIndexByCall.set(item.call.callId, index); });
    const nodes = rawNodes.map((item, index) => {
      const partial = item.unknown !== undefined;
      const base = {
        nodeId: `node-${String(index).padStart(3, "0")}`,
        parentNodeId: item.call.parentCallId === null ? null : (() => { const parentIndex = firstNodeIndexByCall.get(item.call.parentCallId); return parentIndex === undefined ? null : `node-${String(parentIndex).padStart(3, "0")}`; })(),
        order: index, subject: execution.subject,
        semanticProfile: GRAPH_PROFILE, adapterId: this.builderId, adapterVersion: this.builderVersion,
        stateBindingRef: item.effect?.stateReference ? bindingMap.get(item.effect.stateReference) : null,
        evidence: [{ source: item.callEvidence?.provenance ?? "REFERENCE_OFFLINE_EVIDENCE", locator: item.effect?.locator ?? evidenceLocator(item.call.callId, "coverage") }],
        provenance: { source: "REFERENCE_EVM_SEMANTIC_PROFILE", inputFingerprint: fingerprint({ executionCall: item.call, callEvidence: item.callEvidence, registryEntry: this.registry.resolve(execution.chainId, item.call.to) }) },
        certainty: partial ? "UNKNOWN" : "EXACT", coverageStatus: partial ? "UNKNOWN" : "COMPLETE"
      };
      if (partial) return { ...base, effectType: "UNKNOWN_EFFECT", target: item.call.to, callIdentity: (() => { try { return callSelector(item.call.data); } catch { return null; } })(), reasonCode: item.unknown.reasonCode, unresolvedEvidence: item.unknown.detail };
      const { locator: _locator, stateReference: _stateReference, stateValue: _stateValue, ...effect } = item.effect;
      return { ...base, ...effect };
    });
    const known = nodes.some((node) => node.effectType !== "UNKNOWN_EFFECT" && node.coverageStatus === "COMPLETE");
    const unknown = unknownReasons.length > 0;
    const rootTarget = execution.calls.find((call) => call.callId === execution.rootCallId).to;
    const nestedTargets = [...new Set(execution.calls.map((call) => call.to).filter((target) => target !== rootTarget))].sort();
    const graph = {
      graphType: "xguard-consequence-graph-v0.1", chainId: execution.chainId, subject: execution.subject, action: execution.action, rootTarget, nestedTargets,
      semanticProfile: GRAPH_PROFILE, builder: { interfaceVersion: this.interfaceVersion, builderId: this.builderId, builderVersion: this.builderVersion },
      coverage: { status: unknown ? (known ? "PARTIAL" : "UNKNOWN") : "COMPLETE", claimedEffectTypes: EFFECT_TYPES, unknownReasons: [...new Set(unknownReasons)].sort() },
      stateBindings, nodes
    };
    validateConsequenceGraph(graph);
    return graph;
  }
}

export function authorizationRelevantProjection(graph) {
  validateConsequenceGraph(graph);
  const projected = graph.nodes.filter((node) => node.effectType !== "UNKNOWN_EFFECT").map((node) => {
    const base = { effectType: node.effectType, subject: node.subject };
    if (node.effectType === "ASSET_OUTFLOW" || node.effectType === "ASSET_INFLOW") return { ...base, asset: node.asset, rawAmount: node.rawAmount, from: node.from, to: node.to };
    if (node.effectType === "ALLOWANCE_CHANGE") return { ...base, owner: node.owner, asset: node.asset, spender: node.spender, beforeRawAmount: node.beforeRawAmount, afterRawAmount: node.afterRawAmount, persistence: node.persistence };
    return { ...base, authoritySubject: node.authoritySubject, authorityKind: node.authorityKind, asset: node.asset, grantee: node.grantee, before: node.before, after: node.after };
  });
  projected.sort((left, right) => canonicalJSONString(left).localeCompare(canonicalJSONString(right)));
  return { projectionType: "xguard-authorization-relevant-consequences-v0.1", chainId: graph.chainId, subject: graph.subject, action: graph.action, coverageStatus: graph.coverage.status, consequences: projected };
}
