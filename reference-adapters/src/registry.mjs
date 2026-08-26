import { assertArray, assertExactKeys, assertObject, normalizeAddress, uniqueSorted } from "../../reference-kernel/src/values.mjs";

const HASH = /^0x[0-9a-f]{64}$/u;
const PROFILE = new Set(["ERC20_TRANSFER_V01", "TOKEN_AUTHORITY_CHANGE_V01", "SWAP_EXACT_IN_V01"]);

export class ReferenceProfileRegistry {
  constructor(entries) {
    this.entries = uniqueSorted(assertArray(entries, "registry.entries").map((value, index) => {
      const entry = assertObject(value, `registry.entries[${index}]`);
      assertExactKeys(entry, ["chainId", "target", "runtimeCodeHash", "profile", "adapterId", "adapterVersion", "assurance", "coverage"], `registry.entries[${index}]`);
      if (!Number.isSafeInteger(entry.chainId) || entry.chainId < 1) throw new TypeError(`registry.entries[${index}].chainId is invalid`);
      if (typeof entry.runtimeCodeHash !== "string" || !HASH.test(entry.runtimeCodeHash)) throw new TypeError(`registry.entries[${index}].runtimeCodeHash is invalid`);
      if (!PROFILE.has(entry.profile)) throw new TypeError(`registry.entries[${index}].profile is unsupported`);
      if (typeof entry.adapterId !== "string" || !/^[A-Za-z0-9._:-]{1,96}$/u.test(entry.adapterId)) throw new TypeError(`registry.entries[${index}].adapterId is invalid`);
      if (typeof entry.adapterVersion !== "string" || !/^[0-9]+\.[0-9]+\.[0-9]+$/u.test(entry.adapterVersion)) throw new TypeError(`registry.entries[${index}].adapterVersion is invalid`);
      if (!new Set(["REFERENCE_PINNED_EXACT", "ABI_ONLY", "REFERENCE_PARTIAL"]).has(entry.assurance)) throw new TypeError(`registry.entries[${index}].assurance is unsupported`);
      if (!new Set(["COMPLETE", "PARTIAL"]).has(entry.coverage)) throw new TypeError(`registry.entries[${index}].coverage is unsupported`);
      return { chainId: entry.chainId, target: normalizeAddress(entry.target, `registry.entries[${index}].target`), runtimeCodeHash: entry.runtimeCodeHash, profile: entry.profile, adapterId: entry.adapterId, adapterVersion: entry.adapterVersion, assurance: entry.assurance, coverage: entry.coverage };
    }), (entry) => `${String(entry.chainId).padStart(16, "0")}|${entry.target}|${entry.profile}`, "registry.entries");
  }

  resolve(chainId, target) {
    const normalized = normalizeAddress(target, "target");
    const matches = this.entries.filter((entry) => entry.chainId === chainId && entry.target === normalized);
    return matches.length === 1 ? matches[0] : null;
  }
}
