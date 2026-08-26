import { createHash } from "node:crypto";

function assertUnicodeScalarString(value, path) {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) throw new TypeError(`${path} contains an unpaired high surrogate`);
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new TypeError(`${path} contains an unpaired low surrogate`);
    }
  }
}

function canonicalValue(value, path) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    if (typeof value === "string") assertUnicodeScalarString(value, path);
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) {
      throw new TypeError(`${path} must use a safe non-negative-zero integer; protocol quantities use decimal strings`);
    }
    return value;
  }
  if (Array.isArray(value)) return value.map((item, index) => canonicalValue(item, `${path}/${index}`));
  if (typeof value !== "object" || Object.getPrototypeOf(value) !== Object.prototype) {
    throw new TypeError(`${path} must be composed only of JSON values and plain objects`);
  }
  const output = {};
  for (const key of Object.keys(value).sort()) {
    if (value[key] === undefined) throw new TypeError(`${path}/${key} is undefined`);
    assertUnicodeScalarString(key, `${path}/<key>`);
    output[key] = canonicalValue(value[key], `${path}/${key}`);
  }
  return output;
}

export function canonicalize(value) {
  return canonicalValue(value, "$");
}

export function canonicalJSONString(value) {
  return JSON.stringify(canonicalize(value));
}

export function fingerprint(value) {
  const digest = createHash("sha256").update(canonicalJSONString(value), "utf8").digest("hex");
  return `sha256:${digest}`;
}
