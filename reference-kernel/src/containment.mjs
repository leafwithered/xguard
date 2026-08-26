import { fingerprint } from "./canonicalize.mjs";
import { assetKey, resolveAccountScope } from "./values.mjs";

const RESULT_RANK = { PASS: 0, UNDETERMINED: 1, VIOLATION: 2 };

function finding(invariant, result, reasonCode, graphNodeIds = [], authorizedValue = null, observedValue = null) {
  return {
    invariantId: invariant?.id ?? null,
    invariantType: invariant?.type ?? "SEMANTIC_COVERAGE",
    stateRequirement: invariant?.stateRequirement ?? "NONE",
    coverageRequirement: "COMPLETE",
    status: result,
    reasonCode,
    relevantEffectNodeIds: [...graphNodeIds].sort(),
    authorizedBounds: authorizedValue,
    observedValues: observedValue
  };
}

function effectNodes(graph, effectType) {
  return graph.nodes.filter((node) => node.effectType === effectType);
}

function sameAsset(left, right) {
  return assetKey(left) === assetKey(right);
}

function sumRawAmounts(nodes) {
  return nodes.reduce((total, node) => total + BigInt(node.rawAmount), 0n);
}

function allowanceMatches(invariant, node) {
  return node.owner === invariant.owner && node.spender === invariant.spender && sameAsset(node.asset, invariant.asset);
}

function evaluateInvariant(invariant, graph, context, coverageComplete) {
  const outflows = effectNodes(graph, "ASSET_OUTFLOW");
  const inflows = effectNodes(graph, "ASSET_INFLOW");
  const allowances = effectNodes(graph, "ALLOWANCE_CHANGE");
  const authorities = effectNodes(graph, "AUTHORITY_CHANGE");
  const pass = (reason, nodes = [], authorized = null, observed = null) => finding(invariant, "PASS", reason, nodes.map((node) => node.nodeId), authorized, observed);
  const violation = (reason, nodes = [], authorized = null, observed = null) => finding(invariant, "VIOLATION", reason, nodes.map((node) => node.nodeId), authorized, observed);
  const undetermined = (reason, nodes = [], authorized = null, observed = null) => finding(invariant, "UNDETERMINED", reason, nodes.map((node) => node.nodeId), authorized, observed);

  switch (invariant.type) {
    case "CHAIN_EQUALS":
      return graph.chainId === invariant.chainId && context.chainId === invariant.chainId
        ? pass("CHAIN_MATCH", [], String(invariant.chainId), String(graph.chainId))
        : violation("CHAIN_MISMATCH", [], String(invariant.chainId), `${graph.chainId}/${context.chainId}`);
    case "SUBJECT_EQUALS":
      return graph.subject === invariant.subject && context.subject === invariant.subject
        ? pass("SUBJECT_MATCH", [], invariant.subject, graph.subject)
        : violation("SUBJECT_MISMATCH", [], invariant.subject, `${graph.subject}/${context.subject}`);
    case "ALLOWED_ACTION_TYPE":
      return graph.action === invariant.action ? pass("ACTION_MATCH", [], invariant.action, graph.action) : violation("ACTION_MISMATCH", [], invariant.action, graph.action);
    case "ALLOWED_ROOT_TARGET":
      return invariant.targets.includes(graph.rootTarget) ? pass("ROOT_TARGET_ALLOWED", [], invariant.targets.join(","), graph.rootTarget) : violation("ROOT_TARGET_NOT_ALLOWED", [], invariant.targets.join(","), graph.rootTarget);
    case "NESTED_TARGET_POLICY": {
      if (invariant.mode === "NOT_CONSTRAINED") return pass("NESTED_TARGETS_NOT_CONSTRAINED");
      const unexpected = graph.nestedTargets.filter((target) => !invariant.targets.includes(target));
      return unexpected.length === 0 ? pass("NESTED_TARGETS_ALLOWED", [], invariant.targets.join(","), graph.nestedTargets.join(",")) : violation("NESTED_TARGET_NOT_ALLOWED", [], invariant.targets.join(","), unexpected.join(","));
    }
    case "ALLOWED_RECIPIENT": {
      const recipientEffects = new Set(["SWAP", "WRAP", "UNWRAP"]).has(graph.action)
        ? inflows
        : outflows.filter((node) => node.from === graph.subject);
      const unexpected = recipientEffects.filter((node) => !invariant.recipients.includes(node.to));
      return unexpected.length === 0 ? pass("RECIPIENTS_ALLOWED", recipientEffects, invariant.recipients.join(","), recipientEffects.map((node) => node.to).join(",")) : violation("RECIPIENT_NOT_ALLOWED", unexpected, invariant.recipients.join(","), unexpected.map((node) => node.to).join(","));
    }
    case "CLOSED_ASSET_OUTFLOW_SET": {
      const account = resolveAccountScope(invariant.accountScope, graph.subject);
      const scoped = outflows.filter((node) => node.from === account);
      const unexpected = scoped.filter((node) => !invariant.assets.some((asset) => sameAsset(asset, node.asset)));
      return unexpected.length === 0 ? pass("CLOSED_ASSET_SCOPE_SATISFIED", scoped, invariant.assets.map(assetKey).join(","), scoped.map((node) => assetKey(node.asset)).join(",")) : violation("UNAUTHORIZED_ASSET_OUTFLOW", unexpected, invariant.assets.map(assetKey).join(","), unexpected.map((node) => assetKey(node.asset)).join(","));
    }
    case "FORBID_APPROVAL_GRANT": {
      const grants = allowances.filter((node) => node.persistence === "PERSISTENT" && BigInt(node.afterRawAmount) > BigInt(node.beforeRawAmount));
      return grants.length === 0 ? pass("NO_APPROVAL_INCREASE") : violation("APPROVAL_INCREASE_FORBIDDEN", grants, "no persistent increase", grants.map((node) => node.delta.rawAmount).join(","));
    }
    case "CLOSED_APPROVAL_SET": {
      const grants = allowances.filter((node) => node.persistence === "PERSISTENT" && BigInt(node.afterRawAmount) > BigInt(node.beforeRawAmount));
      const unauthorized = grants.filter((node) => !invariant.approvals.some((entry) => entry.owner === node.owner && entry.spender === node.spender && sameAsset(entry.asset, node.asset) && BigInt(node.afterRawAmount) <= BigInt(entry.maxRawAmount)));
      return unauthorized.length === 0 ? pass("APPROVAL_SCOPE_ALLOWED", grants) : violation("UNAUTHORIZED_APPROVAL_SCOPE", unauthorized);
    }
    case "FORBID_OPERATOR_GRANT": {
      const grants = authorities.filter((node) => node.authorityKind === "TOKEN_OPERATOR" && node.after && !node.before);
      return grants.length === 0 ? pass("NO_OPERATOR_GRANT") : violation("OPERATOR_GRANT_FORBIDDEN", grants);
    }
    case "CLOSED_OPERATOR_SET": {
      const grants = authorities.filter((node) => node.authorityKind === "TOKEN_OPERATOR" && node.after && !node.before);
      const unauthorized = grants.filter((node) => !invariant.operators.some((entry) => entry.owner === node.authoritySubject && entry.operator === node.grantee && sameAsset(entry.asset, node.asset ?? entry.asset)));
      return unauthorized.length === 0 ? pass("OPERATOR_SCOPE_ALLOWED", grants) : violation("UNAUTHORIZED_OPERATOR", unauthorized);
    }
    case "FORBID_AUTHORITY_CHANGE": {
      const grants = authorities.filter((node) => node.authorityKind !== "TOKEN_OPERATOR" && node.after && !node.before);
      return grants.length === 0 ? pass("NO_AUTHORITY_GRANT") : violation("AUTHORITY_CHANGE_FORBIDDEN", grants);
    }
    case "FORBID_INCREASE": {
      const matches = allowances.filter((node) => allowanceMatches(invariant, node));
      if (matches.length === 0) return undetermined("ALLOWANCE_PRE_POST_STATE_NOT_OBSERVED");
      const increases = matches.filter((node) => BigInt(node.afterRawAmount) > BigInt(node.beforeRawAmount));
      return increases.length === 0 ? pass("NO_ALLOWANCE_INCREASE", matches) : violation("ALLOWANCE_INCREASE_FORBIDDEN", increases, "0", increases.map((node) => node.delta.rawAmount).join(","));
    }
    case "MAX_FINAL_ALLOWANCE": {
      const matches = allowances.filter((node) => allowanceMatches(invariant, node));
      if (matches.length === 0) return undetermined("POST_ALLOWANCE_NOT_OBSERVED", [], invariant.rawAmount, null);
      const excessive = matches.filter((node) => BigInt(node.afterRawAmount) > BigInt(invariant.rawAmount));
      return excessive.length === 0 ? pass("FINAL_ALLOWANCE_WITHIN_MAXIMUM", matches, invariant.rawAmount, matches.map((node) => node.afterRawAmount).join(",")) : violation("FINAL_ALLOWANCE_EXCEEDS_MAXIMUM", excessive, invariant.rawAmount, excessive.map((node) => node.afterRawAmount).join(","));
    }
    case "MAX_ALLOWANCE_INCREASE": {
      const matches = allowances.filter((node) => allowanceMatches(invariant, node));
      if (matches.length === 0) return undetermined("ALLOWANCE_PRE_POST_STATE_NOT_OBSERVED", [], invariant.rawAmount, null);
      const excessive = matches.filter((node) => BigInt(node.afterRawAmount) - BigInt(node.beforeRawAmount) > BigInt(invariant.rawAmount));
      return excessive.length === 0 ? pass("ALLOWANCE_INCREASE_WITHIN_MAXIMUM", matches, invariant.rawAmount, matches.map((node) => node.delta.rawAmount).join(",")) : violation("ALLOWANCE_INCREASE_EXCEEDS_MAXIMUM", excessive, invariant.rawAmount, excessive.map((node) => node.delta.rawAmount).join(","));
    }
    case "REQUIRE_ZERO_POST_ALLOWANCE": {
      const matches = allowances.filter((node) => allowanceMatches(invariant, node));
      if (matches.length === 0) return undetermined("POST_ALLOWANCE_NOT_OBSERVED", [], "0", null);
      const nonzero = matches.filter((node) => BigInt(node.afterRawAmount) !== 0n);
      return nonzero.length === 0 ? pass("POST_ALLOWANCE_ZERO", matches, "0", "0") : violation("POST_ALLOWANCE_NONZERO", nonzero, "0", nonzero.map((node) => node.afterRawAmount).join(","));
    }
    case "MAX_ASSET_OUTFLOW": {
      const account = resolveAccountScope(invariant.accountScope, graph.subject);
      const matches = outflows.filter((node) => node.from === account && sameAsset(node.asset, invariant.asset));
      const total = sumRawAmounts(matches);
      if (total > BigInt(invariant.rawAmount)) return violation("OUTFLOW_EXCEEDS_MAXIMUM", matches, invariant.rawAmount, total.toString(10));
      return coverageComplete ? pass("OUTFLOW_WITHIN_MAXIMUM", matches, invariant.rawAmount, total.toString(10)) : undetermined("OUTFLOW_COVERAGE_INCOMPLETE", matches, invariant.rawAmount, total.toString(10));
    }
    case "MIN_ASSET_INFLOW": {
      const account = resolveAccountScope(invariant.accountScope, graph.subject);
      const matches = inflows.filter((node) => node.to === account && sameAsset(node.asset, invariant.asset));
      const total = sumRawAmounts(matches);
      if (total >= BigInt(invariant.rawAmount)) return pass("REQUIRED_INFLOW_ESTABLISHED", matches, invariant.rawAmount, total.toString(10));
      return coverageComplete ? violation("REQUIRED_INFLOW_NOT_MET", matches, invariant.rawAmount, total.toString(10)) : undetermined("REQUIRED_INFLOW_UNRESOLVED", matches, invariant.rawAmount, total.toString(10));
    }
    case "FORBID_ASSET_OUTFLOW": {
      const account = resolveAccountScope(invariant.accountScope, graph.subject);
      const matches = outflows.filter((node) => node.from === account && sameAsset(node.asset, invariant.asset));
      return matches.length === 0 ? pass("NO_FORBIDDEN_OUTFLOW") : violation("FORBIDDEN_OUTFLOW_PRESENT", matches);
    }
    case "VALID_AFTER":
      if (context.evaluatedAtUnixSeconds == null) return undetermined("EVALUATION_TIME_MISSING");
      return BigInt(context.evaluatedAtUnixSeconds) >= BigInt(invariant.unixSeconds) ? pass("VALID_AFTER_SATISFIED", [], invariant.unixSeconds, context.evaluatedAtUnixSeconds) : violation("VALIDITY_NOT_STARTED", [], invariant.unixSeconds, context.evaluatedAtUnixSeconds);
    case "VALID_UNTIL":
      if (context.evaluatedAtUnixSeconds == null) return undetermined("EVALUATION_TIME_MISSING");
      return BigInt(context.evaluatedAtUnixSeconds) <= BigInt(invariant.unixSeconds) ? pass("VALID_UNTIL_SATISFIED", [], invariant.unixSeconds, context.evaluatedAtUnixSeconds) : violation("VALIDITY_EXPIRED", [], invariant.unixSeconds, context.evaluatedAtUnixSeconds);
    case "UNKNOWN_EFFECT_POLICY": {
      const unknown = effectNodes(graph, "UNKNOWN_EFFECT");
      return unknown.length === 0 ? pass("NO_UNKNOWN_EFFECT", [], invariant.policy, "none") : undetermined(invariant.policy === "DENY" ? "UNKNOWN_EFFECT_DENIED" : "UNKNOWN_EFFECT_REQUIRES_REVIEW", unknown, invariant.policy, unknown.map((node) => `${node.reasonCode}:${node.unresolvedEvidence}`).join(","));
    }
    default:
      return undetermined("UNSUPPORTED_INVARIANT_TYPE", [], invariant.type, null);
  }
}

function validateInputs(ir, graph, context) {
  if (ir?.irType !== "xguard-invariant-ir-v0.4" || !Array.isArray(ir.invariants)) throw new TypeError("unsupported or malformed Invariant IR");
  if (graph?.graphType !== "xguard-consequence-graph-v0.1" || !Array.isArray(graph.nodes)) throw new TypeError("unsupported or malformed Consequence Graph");
  if (context === null || typeof context !== "object") throw new TypeError("evaluation context is required");
  if (!Number.isSafeInteger(context.chainId) || typeof context.subject !== "string") throw new TypeError("evaluation context requires chainId and subject");
}

export function evaluateContainment(ir, graph, context) {
  validateInputs(ir, graph, context);
  const normalizedContext = {
    chainId: context.chainId,
    subject: context.subject.toLowerCase(),
    evaluatedAtUnixSeconds: context.evaluatedAtUnixSeconds == null ? null : String(context.evaluatedAtUnixSeconds)
  };
  const supportedEffects = new Set(["ASSET_OUTFLOW", "ASSET_INFLOW", "ALLOWANCE_CHANGE", "AUTHORITY_CHANGE", "UNKNOWN_EFFECT"]);
  const nonCompleteNodes = graph.nodes.filter((node) => node.coverageStatus !== "COMPLETE" || !supportedEffects.has(node.effectType));
  const unknownNodes = effectNodes(graph, "UNKNOWN_EFFECT");
  const coverageComplete = graph.coverage?.status === "COMPLETE" && unknownNodes.length === 0 && nonCompleteNodes.length === 0;
  const findings = ir.invariants.map((invariant) => evaluateInvariant(invariant, graph, normalizedContext, coverageComplete));
  if (!coverageComplete) {
    const coverageNodeIds = [...new Set([...unknownNodes, ...nonCompleteNodes].map((node) => node.nodeId))];
    findings.push(finding(null, "UNDETERMINED", "SEMANTIC_COVERAGE_INCOMPLETE", coverageNodeIds, "COMPLETE", graph.coverage?.status ?? "MISSING"));
  }
  const semanticResult = findings.reduce((current, item) => RESULT_RANK[item.status] > RESULT_RANK[current] ? item.status : current, "PASS");
  return {
    resultType: "xguard-containment-result-v0.4",
    authorizationId: ir.authorizationId,
    irFingerprint: fingerprint(ir),
    graphFingerprint: fingerprint(graph),
    contextFingerprint: fingerprint(normalizedContext),
    semanticResult,
    coverageStatus: graph.coverage?.status ?? "UNKNOWN",
    findings
  };
}

export function shouldExecute(containmentResult) {
  return containmentResult?.semanticResult === "PASS" && containmentResult?.coverageStatus === "COMPLETE";
}
