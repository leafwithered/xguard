import { fingerprint } from "./canonicalize.mjs";
import { CONSEQUENCE_BUILDER_INTERFACE_VERSION } from "./builder-interface.mjs";
import { assertArray, assertExactKeys, assertObject, assertString, calculateDelta, normalizeAddress, normalizeAsset, normalizeTokenAsset, normalizeUint, uniqueSorted } from "./values.mjs";

const SUPPORTED_EFFECT_TYPES = ["ASSET_OUTFLOW", "ASSET_INFLOW", "ALLOWANCE_CHANGE", "AUTHORITY_CHANGE", "UNKNOWN_EFFECT"];
const ACTIONS = new Set(["SWAP", "ASSET_TRANSFER", "APPROVAL", "WRAP", "UNWRAP", "CONTRACT_CALL"]);
const AUTHORITY_KINDS = new Set(["TOKEN_OPERATOR", "UNSPECIFIED"]);

function normalizeStateBindings(stateContext) {
  const context = assertObject(stateContext, "stateContext");
  assertExactKeys(context, ["stateContextType", "bindings"], "stateContext");
  if (context.stateContextType !== "xguard-synthetic-state-context-v0.1") throw new TypeError("unsupported synthetic state context");
  const unordered = assertArray(context.bindings, "stateContext.bindings").map((value, index) => {
    const binding = assertObject(value, `stateContext.bindings[${index}]`);
    assertExactKeys(binding, ["bindingType", "reference", "value"], `stateContext.bindings[${index}]`);
    if (!new Set(["SYNTHETIC_SNAPSHOT", "OTHER"]).has(binding.bindingType)) throw new TypeError(`stateContext.bindings[${index}].bindingType is unsupported`);
    return {
      bindingType: binding.bindingType,
      reference: assertString(binding.reference, `stateContext.bindings[${index}].reference`),
      fingerprint: fingerprint(binding.value),
      value: binding.value
    };
  });
  const sorted = uniqueSorted(unordered, (binding) => `${binding.bindingType}|${binding.reference}|${binding.fingerprint}`, "stateContext.bindings");
  for (let index = 1; index < sorted.length; index += 1) {
    if (sorted[index - 1].reference === sorted[index].reference) throw new TypeError(`stateContext.bindings contains duplicate reference ${sorted[index].reference}`);
  }
  return sorted.map((binding, index) => ({ id: `state-${String(index).padStart(3, "0")}`, ...binding }));
}

function stateBinding(operation, stateBindings, label) {
  if (operation.stateBinding == null) return null;
  const reference = assertString(operation.stateBinding, `${label}.stateBinding`);
  const match = stateBindings.find((binding) => binding.reference === reference);
  return match ?? null;
}

export class SyntheticConsequenceBuilder {
  interfaceVersion = CONSEQUENCE_BUILDER_INTERFACE_VERSION;
  builderId = "org.xguard.reference.synthetic";
  builderVersion = "0.1.0";

  supports(input) {
    return input?.executionType === "xguard-synthetic-execution-v0.1"
      && input?.semanticProfile === "SYNTHETIC_REFERENCE_EFFECT_PROFILE_V01";
  }

  build(input, stateContext) {
    const execution = assertObject(input, "execution");
    assertExactKeys(execution, ["executionType", "chainId", "subject", "action", "rootTarget", "nestedTargets", "semanticProfile", "coverageComplete", "operations"], "execution");
    if (!this.supports(execution)) throw new TypeError("unsupported synthetic execution/profile");
    if (!Number.isSafeInteger(execution.chainId) || execution.chainId < 1) throw new TypeError("execution.chainId must be a positive safe integer");
    if (!ACTIONS.has(execution.action)) throw new TypeError("execution.action is unsupported");

    const subject = normalizeAddress(execution.subject, "execution.subject");
    const rootTarget = normalizeAddress(execution.rootTarget, "execution.rootTarget");
    const nestedTargets = uniqueSorted(assertArray(execution.nestedTargets ?? [], "execution.nestedTargets").map((value, index) => normalizeAddress(value, `nestedTargets[${index}]`)), (value) => value, "nestedTargets");
    const normalizedStateBindings = normalizeStateBindings(stateContext);
    const stateBindings = normalizedStateBindings.map(({ value: _value, ...binding }) => binding);
    const operations = assertArray(execution.operations, "execution.operations");
    const builder = { interfaceVersion: this.interfaceVersion, builderId: this.builderId, builderVersion: this.builderVersion };
    const unknownReasons = [];
    const nodes = [];

    const makeBase = (operation, index, certainty = "EXACT", coverageStatus = "COMPLETE") => ({
      nodeId: `node-${String(index).padStart(3, "0")}`,
      parentNodeId: null,
      order: index,
      subject,
      semanticProfile: execution.semanticProfile,
      adapterId: this.builderId,
      adapterVersion: this.builderVersion,
      stateBindingRef: stateBinding(operation, normalizedStateBindings, `operations[${index}]`)?.id ?? null,
      evidence: [{ source: "SYNTHETIC_INPUT", locator: `operations/${index}` }],
      provenance: { source: "SYNTHETIC_REFERENCE_EFFECT_PROFILE", inputFingerprint: fingerprint(operation) },
      certainty,
      coverageStatus
    });

    const pushUnknown = (operation, index, reasonCode, unresolvedEvidence, target = rootTarget) => {
      const base = makeBase(operation, index, "UNKNOWN", "UNKNOWN");
      unknownReasons.push(`${reasonCode}: ${unresolvedEvidence}`);
      const callIdentity = operation.callIdentity == null ? null : String(operation.callIdentity).toLowerCase();
      if (callIdentity !== null && !/^0x[0-9a-f]{8}$/u.test(callIdentity)) throw new TypeError(`operations[${index}].callIdentity must be four lowercase bytes`);
      nodes.push({
        ...base,
        effectType: "UNKNOWN_EFFECT",
        target: normalizeAddress(target, `operations[${index}].target`),
        callIdentity,
        reasonCode,
        unresolvedEvidence
      });
    };

    for (let index = 0; index < operations.length; index += 1) {
      const operation = assertObject(operations[index], `operations[${index}]`);
      if (operation.type === "ASSET_OUTFLOW" || operation.type === "ASSET_INFLOW") {
        assertExactKeys(operation, ["type", "asset", "rawAmount", "from", "to", "stateBinding"], `operations[${index}]`);
        nodes.push({
          ...makeBase(operation, index),
          effectType: operation.type,
          asset: normalizeAsset(operation.asset, `operations[${index}].asset`),
          rawAmount: normalizeUint(operation.rawAmount, `operations[${index}].rawAmount`),
          from: normalizeAddress(operation.from, `operations[${index}].from`),
          to: normalizeAddress(operation.to, `operations[${index}].to`)
        });
      } else if (operation.type === "ALLOWANCE_CHANGE") {
        assertExactKeys(operation, ["type", "owner", "asset", "spender", "persistence", "stateBinding"], `operations[${index}]`);
        const binding = stateBinding(operation, normalizedStateBindings, `operations[${index}]`);
        if (binding === null || binding.value === null || typeof binding.value !== "object") {
          pushUnknown(operation, index, "MISSING_REQUIRED_STATE", "ALLOWANCE_CHANGE requires a bound beforeRawAmount and afterRawAmount state object", operation.asset?.address ?? rootTarget);
          continue;
        }
        const allowanceState = assertObject(binding.value, `stateContext binding ${binding.reference}`);
        assertExactKeys(allowanceState, ["beforeRawAmount", "afterRawAmount"], `stateContext binding ${binding.reference}`);
        if (allowanceState.beforeRawAmount == null || allowanceState.afterRawAmount == null) {
          pushUnknown(operation, index, "MISSING_REQUIRED_STATE", "ALLOWANCE_CHANGE state is missing beforeRawAmount or afterRawAmount", operation.asset?.address ?? rootTarget);
          continue;
        }
        const beforeRawAmount = normalizeUint(allowanceState.beforeRawAmount, `stateContext binding ${binding.reference}.beforeRawAmount`);
        const afterRawAmount = normalizeUint(allowanceState.afterRawAmount, `stateContext binding ${binding.reference}.afterRawAmount`);
        if (!new Set(["PERSISTENT", "TRANSACTION_SCOPED"]).has(operation.persistence)) throw new TypeError(`operations[${index}].persistence is unsupported`);
        const delta = calculateDelta(beforeRawAmount, afterRawAmount);
        nodes.push({
          ...makeBase(operation, index),
          effectType: "ALLOWANCE_CHANGE",
          owner: normalizeAddress(operation.owner, `operations[${index}].owner`),
          asset: normalizeTokenAsset(operation.asset, `operations[${index}].asset`),
          spender: normalizeAddress(operation.spender, `operations[${index}].spender`),
          beforeRawAmount,
          afterRawAmount,
          delta: { direction: delta.deltaDirection, rawAmount: delta.deltaRawAmount },
          persistence: operation.persistence
        });
      } else if (operation.type === "AUTHORITY_CHANGE") {
        assertExactKeys(operation, ["type", "authoritySubject", "authorityKind", "asset", "grantee", "stateBinding"], `operations[${index}]`);
        const binding = stateBinding(operation, normalizedStateBindings, `operations[${index}]`);
        if (binding === null || binding.value === null || typeof binding.value !== "object") {
          pushUnknown(operation, index, "MISSING_REQUIRED_STATE", "AUTHORITY_CHANGE requires a bound before and after state object", operation.authoritySubject ?? rootTarget);
          continue;
        }
        if (!AUTHORITY_KINDS.has(operation.authorityKind)) {
          pushUnknown(operation, index, "UNSUPPORTED_AUTHORITY_SEMANTICS", `unsupported authority kind: ${String(operation.authorityKind)}`, operation.authoritySubject ?? rootTarget);
          continue;
        }
        const authorityState = assertObject(binding.value, `stateContext binding ${binding.reference}`);
        assertExactKeys(authorityState, ["before", "after"], `stateContext binding ${binding.reference}`);
        if (typeof authorityState.before !== "boolean" || typeof authorityState.after !== "boolean") {
          pushUnknown(operation, index, "MISSING_REQUIRED_STATE", "AUTHORITY_CHANGE state is missing boolean before or after", operation.authoritySubject ?? rootTarget);
          continue;
        }
        nodes.push({
          ...makeBase(operation, index),
          effectType: "AUTHORITY_CHANGE",
          authoritySubject: normalizeAddress(operation.authoritySubject, `operations[${index}].authoritySubject`),
          authorityKind: operation.authorityKind,
          asset: operation.authorityKind === "TOKEN_OPERATOR" ? normalizeTokenAsset(operation.asset, `operations[${index}].asset`) : null,
          grantee: normalizeAddress(operation.grantee, `operations[${index}].grantee`),
          before: authorityState.before,
          after: authorityState.after
        });
      } else if (operation.type === "UNKNOWN_EFFECT") {
        assertExactKeys(operation, ["type", "target", "callIdentity", "reasonCode", "unresolvedEvidence", "stateBinding"], `operations[${index}]`);
        pushUnknown(
          operation,
          index,
          assertString(operation.reasonCode, `operations[${index}].reasonCode`),
          assertString(operation.unresolvedEvidence, `operations[${index}].unresolvedEvidence`),
          operation.target
        );
      } else {
        pushUnknown(operation, index, "UNSUPPORTED_EFFECT_TYPE", `unsupported synthetic operation type: ${String(operation.type)}`, operation.target ?? rootTarget);
      }
    }

    if (execution.coverageComplete !== true) unknownReasons.push("AMBIGUOUS_ADAPTER_COVERAGE: builder input did not assert complete semantic coverage");
    const uniqueUnknownReasons = [...new Set(unknownReasons)].sort();
    const hasKnownEffects = nodes.some((node) => node.effectType !== "UNKNOWN_EFFECT");
    const status = uniqueUnknownReasons.length === 0 ? "COMPLETE" : hasKnownEffects ? "PARTIAL" : "UNKNOWN";
    return {
      graphType: "xguard-consequence-graph-v0.1",
      chainId: execution.chainId,
      subject,
      action: execution.action,
      rootTarget,
      nestedTargets,
      semanticProfile: execution.semanticProfile,
      builder,
      coverage: { status, claimedEffectTypes: SUPPORTED_EFFECT_TYPES, unknownReasons: uniqueUnknownReasons },
      stateBindings,
      nodes
    };
  }
}
