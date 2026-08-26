const UINT256_MAX = (1n << 256n) - 1n;
const UINT64_MAX = (1n << 64n) - 1n;
const ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/u;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

export function assertObject(value, label) {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) {
    throw new TypeError(`${label} must be a plain object`);
  }
  return value;
}

export function assertArray(value, label) {
  if (!Array.isArray(value)) throw new TypeError(`${label} must be an array`);
  return value;
}

export function assertString(value, label) {
  if (typeof value !== "string" || value.length === 0) throw new TypeError(`${label} must be a non-empty string`);
  return value;
}

export function assertExactKeys(value, allowedKeys, label) {
  const allowed = new Set(allowedKeys);
  const unexpected = Object.keys(value).filter((key) => !allowed.has(key)).sort();
  if (unexpected.length > 0) throw new TypeError(`${label} contains unsupported field(s): ${unexpected.join(", ")}`);
  return value;
}

export function normalizeAddress(value, label) {
  if (typeof value !== "string" || !ADDRESS_PATTERN.test(value) || value.toLowerCase() === ZERO_ADDRESS) {
    throw new TypeError(`${label} must be a nonzero EVM address`);
  }
  return value.toLowerCase();
}

export function normalizeUint(value, label, maximum = UINT256_MAX) {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/u.test(value)) {
    throw new TypeError(`${label} must be a canonical unsigned decimal string`);
  }
  const parsed = BigInt(value);
  if (parsed > maximum) throw new RangeError(`${label} exceeds its protocol maximum`);
  return parsed.toString(10);
}

export function normalizeUint64(value, label) {
  return normalizeUint(value, label, UINT64_MAX);
}

export function normalizeAsset(value, label) {
  const asset = assertObject(value, label);
  assertExactKeys(asset, ["assetType", "address"], label);
  if (asset.assetType === "NATIVE") {
    if (asset.address !== null) throw new TypeError(`${label}.address must be null for NATIVE`);
    return { assetType: "NATIVE", address: null };
  }
  if (asset.assetType === "TOKEN") {
    return { assetType: "TOKEN", address: normalizeAddress(asset.address, `${label}.address`) };
  }
  throw new TypeError(`${label}.assetType is unsupported`);
}

export function normalizeTokenAsset(value, label) {
  const asset = normalizeAsset(value, label);
  if (asset.assetType !== "TOKEN") throw new TypeError(`${label} must identify a token contract`);
  return asset;
}

export function assetKey(asset) {
  return asset.assetType === "NATIVE" ? "NATIVE" : `TOKEN:${asset.address.toLowerCase()}`;
}

export function normalizeAccountScope(value, label) {
  const scope = assertObject(value, label);
  if (scope.type === "AUTHORIZING_SUBJECT") {
    assertExactKeys(scope, ["type"], label);
    return { type: "AUTHORIZING_SUBJECT" };
  }
  if (scope.type === "ADDRESS") {
    assertExactKeys(scope, ["type", "address"], label);
    return { type: "ADDRESS", address: normalizeAddress(scope.address, `${label}.address`) };
  }
  throw new TypeError(`${label}.type is unsupported`);
}

export function resolveAccountScope(scope, authorizingSubject) {
  return scope.type === "AUTHORIZING_SUBJECT" ? authorizingSubject.toLowerCase() : scope.address.toLowerCase();
}

export function uniqueSorted(values, key, label) {
  const sorted = [...values].sort((left, right) => {
    const leftKey = key(left);
    const rightKey = key(right);
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
  for (let index = 1; index < sorted.length; index += 1) {
    if (key(sorted[index - 1]) === key(sorted[index])) throw new TypeError(`${label} contains a duplicate ${key(sorted[index])}`);
  }
  return sorted;
}

export function compareBigInt(left, right) {
  return BigInt(left) < BigInt(right) ? -1 : BigInt(left) > BigInt(right) ? 1 : 0;
}

export function calculateDelta(previousRawAmount, finalRawAmount) {
  const previous = BigInt(previousRawAmount);
  const final = BigInt(finalRawAmount);
  if (final > previous) return { deltaDirection: "INCREASE", deltaRawAmount: (final - previous).toString(10) };
  if (final < previous) return { deltaDirection: "DECREASE", deltaRawAmount: (previous - final).toString(10) };
  return { deltaDirection: "UNCHANGED", deltaRawAmount: "0" };
}
