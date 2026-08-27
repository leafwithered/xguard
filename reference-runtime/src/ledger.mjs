import { normalizeSafeExecutionBinding } from "./model.mjs";
import { safeExecutionBindingFingerprint } from "./fingerprints.mjs";

export class ReferenceReplayLedger {
  #entries = new Map();

  status(bindingValue) {
    const binding = normalizeSafeExecutionBinding(bindingValue);
    const conflict = [...this.#entries.values()].find((entry) => entry.status === "CONSUMED" && (
      entry.safeTransactionFingerprint === binding.safeTransactionFingerprint ||
      entry.proofFingerprint === binding.proofFingerprint ||
      entry.sequenceIdentifier === binding.sequenceIdentifier ||
      (entry.safeAddress === binding.safeAddress && entry.chainId === binding.chainId && entry.nonce === binding.safeNonce)
    ));
    return conflict ? "CONSUMED" : "UNUSED";
  }

  consume(bindingValue) {
    const binding = normalizeSafeExecutionBinding(bindingValue);
    if (this.status(binding) !== "UNUSED") return false;
    const entry = {
      ledgerEntryType: "xguard-reference-replay-ledger-entry-v0.1",
      bindingFingerprint: safeExecutionBindingFingerprint(binding),
      safeAddress: binding.safeAddress,
      chainId: binding.chainId,
      safeTransactionFingerprint: binding.safeTransactionFingerprint,
      proofFingerprint: binding.proofFingerprint,
      sequenceIdentifier: binding.sequenceIdentifier,
      nonce: binding.safeNonce,
      status: "CONSUMED"
    };
    this.#entries.set(entry.bindingFingerprint, Object.freeze(entry));
    return true;
  }

  snapshot() { return [...this.#entries.values()].map((entry) => ({ ...entry })).sort((a, b) => a.bindingFingerprint.localeCompare(b.bindingFingerprint)); }
}
