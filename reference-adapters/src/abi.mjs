const WORD_BYTES = 32;
const SELECTOR_BYTES = 4;
const UINT256_MAX = (1n << 256n) - 1n;

export class UnsupportedSelectorError extends TypeError {
  constructor(expected, actual) {
    super(`UNSUPPORTED_SELECTOR: expected ${expected}, received ${actual}`);
    this.name = "UnsupportedSelectorError";
  }
}

function malformed(label, message) {
  throw new TypeError(`MALFORMED_ABI: ${label} ${message}`);
}

export function strictHex(value, label = "calldata") {
  if (typeof value !== "string" || !/^0x(?:[0-9a-f]{2})+$/u.test(value)) malformed(label, "must be canonical lowercase even-length hex");
  return value.slice(2);
}

export function callSelector(data) {
  const hex = strictHex(data);
  if (hex.length < SELECTOR_BYTES * 2) malformed("calldata", "is shorter than a selector");
  return `0x${hex.slice(0, 8)}`;
}

function bodyFor(data, expectedSelector, exactWords = null) {
  const hex = strictHex(data);
  if (hex.length < 8) malformed("calldata", "is shorter than a selector");
  const selector = `0x${hex.slice(0, 8)}`;
  if (selector !== expectedSelector) throw new UnsupportedSelectorError(expectedSelector, selector);
  const body = hex.slice(8);
  if (body.length % (WORD_BYTES * 2) !== 0) malformed("calldata", "body is not word-aligned");
  if (exactWords !== null && body.length !== exactWords * WORD_BYTES * 2) malformed("calldata", `must contain exactly ${exactWords} ABI word(s)`);
  return body;
}

function word(body, index, label) {
  const start = index * WORD_BYTES * 2;
  if (start + WORD_BYTES * 2 > body.length) malformed(label, "is out of bounds");
  return body.slice(start, start + WORD_BYTES * 2);
}

function decodeUintWord(encoded, bits, label) {
  const parsed = BigInt(`0x${encoded}`);
  const maximum = (1n << BigInt(bits)) - 1n;
  if (parsed > maximum) malformed(label, `overflows uint${bits}`);
  return parsed.toString(10);
}

function decodeAddressWord(encoded, label) {
  if (!/^0{24}/u.test(encoded)) malformed(label, "has nonzero address padding");
  const address = `0x${encoded.slice(24)}`;
  if (/^0x0{40}$/u.test(address)) malformed(label, "must not be the zero address");
  return address;
}

export function decodeStaticCall(data, selector, types) {
  const body = bodyFor(data, selector, types.length);
  return types.map((type, index) => {
    const encoded = word(body, index, `argument[${index}]`);
    if (type === "address") return decodeAddressWord(encoded, `argument[${index}]`);
    const match = /^uint(24|48|160|256)$/u.exec(type);
    if (match) return decodeUintWord(encoded, Number(match[1]), `argument[${index}]`);
    malformed(`argument[${index}]`, `uses unsupported static type ${type}`);
  });
}

export function decodeAddressArrayCall(data, selector, headTypes, arrayIndex, minimumLength = 1) {
  const body = bodyFor(data, selector);
  if (body.length < headTypes.length * WORD_BYTES * 2) malformed("calldata", "is shorter than its static head");
  const values = headTypes.map((type, index) => {
    const encoded = word(body, index, `argument[${index}]`);
    if (index === arrayIndex) return decodeUintWord(encoded, 256, `argument[${index}].offset`);
    if (type === "address") return decodeAddressWord(encoded, `argument[${index}]`);
    if (type === "uint256") return decodeUintWord(encoded, 256, `argument[${index}]`);
    malformed(`argument[${index}]`, `uses unsupported type ${type}`);
  });
  const offset = BigInt(values[arrayIndex]);
  const headBytes = BigInt(headTypes.length * WORD_BYTES);
  if (offset !== headBytes || offset % 32n !== 0n) malformed(`argument[${arrayIndex}].offset`, "must canonically point immediately after the static head");
  const lengthIndex = Number(offset / 32n);
  const length = BigInt(decodeUintWord(word(body, lengthIndex, `argument[${arrayIndex}].length`), 256, `argument[${arrayIndex}].length`));
  if (length < BigInt(minimumLength) || length > 256n) malformed(`argument[${arrayIndex}]`, `must contain ${minimumLength}..256 addresses`);
  const expectedWords = lengthIndex + 1 + Number(length);
  if (body.length !== expectedWords * WORD_BYTES * 2) malformed(`argument[${arrayIndex}]`, "is truncated or has trailing data");
  values[arrayIndex] = Array.from({ length: Number(length) }, (_, index) => decodeAddressWord(word(body, lengthIndex + 1 + index, `argument[${arrayIndex}][${index}]`), `argument[${arrayIndex}][${index}]`));
  return values;
}

export function decodeBytesCall(data, selector, headTypes, bytesIndex) {
  const body = bodyFor(data, selector);
  if (body.length < headTypes.length * 64) malformed("calldata", "is shorter than its static head");
  const offset = BigInt(decodeUintWord(word(body, bytesIndex, `argument[${bytesIndex}].offset`), 256, `argument[${bytesIndex}].offset`));
  const headBytes = BigInt(headTypes.length * WORD_BYTES);
  if (offset !== headBytes || offset % 32n !== 0n) malformed(`argument[${bytesIndex}].offset`, "must canonically point immediately after the static head");
  const lengthIndex = Number(offset / 32n);
  const length = BigInt(decodeUintWord(word(body, lengthIndex, `argument[${bytesIndex}].length`), 256, `argument[${bytesIndex}].length`));
  if (length > 65536n) malformed(`argument[${bytesIndex}]`, "exceeds the reference size limit");
  const padded = Number((length + 31n) / 32n) * 32;
  const expectedHex = (Number(offset) + WORD_BYTES + padded) * 2;
  if (body.length !== expectedHex) malformed(`argument[${bytesIndex}]`, "is truncated or has trailing data");
  const start = (Number(offset) + WORD_BYTES) * 2;
  const payload = body.slice(start, start + Number(length) * 2);
  const padding = body.slice(start + Number(length) * 2);
  if (!/^0*$/u.test(padding)) malformed(`argument[${bytesIndex}]`, "has nonzero bytes padding");
  return `0x${payload}`;
}

export const SELECTORS = Object.freeze({
  ERC20_TRANSFER: "0xa9059cbb",
  ERC20_TRANSFER_FROM: "0x23b872dd",
  ERC20_APPROVE: "0x095ea7b3",
  PERMIT2_APPROVE: "0x87517c45",
  V2_SWAP_EXACT_TOKENS_FOR_TOKENS: "0x38ed1739",
  V3_EXACT_INPUT_SINGLE: "0x414bf389"
});

export function decodeErc20Transfer(data) {
  const [to, amount] = decodeStaticCall(data, SELECTORS.ERC20_TRANSFER, ["address", "uint256"]);
  return { method: "transfer", to, amount };
}

export function decodeErc20TransferFrom(data) {
  const [from, to, amount] = decodeStaticCall(data, SELECTORS.ERC20_TRANSFER_FROM, ["address", "address", "uint256"]);
  return { method: "transferFrom", from, to, amount };
}

export function decodeErc20Approve(data) {
  const [spender, amount] = decodeStaticCall(data, SELECTORS.ERC20_APPROVE, ["address", "uint256"]);
  return { method: "approve", spender, amount };
}

export function decodePermit2Approve(data) {
  const [token, spender, amount, expiration] = decodeStaticCall(data, SELECTORS.PERMIT2_APPROVE, ["address", "address", "uint160", "uint48"]);
  return { method: "permit2Approve", token, spender, amount, expiration };
}

export function decodeV2SwapExactIn(data) {
  const [amountIn, amountOutMinimum, path, recipient, deadline] = decodeAddressArrayCall(data, SELECTORS.V2_SWAP_EXACT_TOKENS_FOR_TOKENS, ["uint256", "uint256", "address[]", "address", "uint256"], 2, 2);
  return { method: "swapExactTokensForTokens", amountIn, amountOutMinimum, path, recipient, deadline };
}

export function decodeV3ExactInputSingle(data) {
  const [tokenIn, tokenOut, fee, recipient, deadline, amountIn, amountOutMinimum, sqrtPriceLimitX96] = decodeStaticCall(data, SELECTORS.V3_EXACT_INPUT_SINGLE, ["address", "address", "uint24", "address", "uint256", "uint256", "uint256", "uint160"]);
  return { method: "exactInputSingle", tokenIn, tokenOut, fee, recipient, deadline, amountIn, amountOutMinimum, sqrtPriceLimitX96 };
}

export function encodeWord(value, type) {
  if (type === "address") {
    if (typeof value !== "string" || !/^0x[0-9a-f]{40}$/u.test(value) || /^0x0{40}$/u.test(value)) throw new TypeError("address must be canonical lowercase nonzero");
    return `${"0".repeat(24)}${value.slice(2)}`;
  }
  const bits = Number(/^uint(24|48|160|256)$/u.exec(type)?.[1] ?? 0);
  const parsed = typeof value === "bigint" ? value : BigInt(value);
  if (bits === 0 || parsed < 0n || parsed > ((1n << BigInt(bits)) - 1n) || parsed > UINT256_MAX) throw new RangeError(`${type} value is out of range`);
  return parsed.toString(16).padStart(64, "0");
}

export function encodeStaticCall(selector, values, types) {
  if (!/^0x[0-9a-f]{8}$/u.test(selector) || values.length !== types.length) throw new TypeError("invalid static call encoding input");
  return `${selector}${values.map((value, index) => encodeWord(value, types[index])).join("")}`;
}

export function encodeV2SwapExactIn({ amountIn, amountOutMinimum, path, recipient, deadline }) {
  if (!Array.isArray(path) || path.length < 2) throw new TypeError("path requires at least two addresses");
  const head = [encodeWord(amountIn, "uint256"), encodeWord(amountOutMinimum, "uint256"), encodeWord(160, "uint256"), encodeWord(recipient, "address"), encodeWord(deadline, "uint256")];
  const tail = [encodeWord(path.length, "uint256"), ...path.map((address) => encodeWord(address, "address"))];
  return `${SELECTORS.V2_SWAP_EXACT_TOKENS_FOR_TOKENS}${head.join("")}${tail.join("")}`;
}
