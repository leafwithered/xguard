import { assertExactKeys, assertObject, normalizeAddress, normalizeUint } from "../../reference-kernel/src/values.mjs";
import { fingerprint } from "../../reference-kernel/src/canonicalize.mjs";

const HASH = /^0x[0-9a-f]{64}$/u;

function hash(value, label) {
  if (typeof value !== "string" || !HASH.test(value)) throw new TypeError(`${label} must be a canonical 32-byte hash`);
  return value;
}

function block(value, label) {
  const item = assertObject(value, label);
  assertExactKeys(item, ["number", "hash", "parentHash", "timestamp"], label);
  return { number: normalizeUint(item.number, `${label}.number`), hash: hash(item.hash, `${label}.hash`), parentHash: hash(item.parentHash, `${label}.parentHash`), timestamp: normalizeUint(item.timestamp, `${label}.timestamp`) };
}

export function validateRawEvidence(value) {
  const bundle = assertObject(value, "evmEvidenceBundle");
  assertExactKeys(bundle, ["evidenceType", "provider", "request", "transactionHash", "transaction", "receipt", "pre", "post", "coverage"], "evmEvidenceBundle");
  if (bundle.evidenceType !== "effectbind-evm-evidence-bundle-v1") throw new TypeError("unsupported evidence bundle version");
  assertExactKeys(bundle.provider, ["id", "method", "collectedAtUnixMilliseconds"], "evmEvidenceBundle.provider");
  if (bundle.provider.method !== "JSON_RPC_LOCAL_ANVIL" || typeof bundle.provider.id !== "string") throw new TypeError("unsupported evidence provider");
  const request = assertObject(bundle.request, "evmEvidenceBundle.request");
  assertExactKeys(request, ["chainId", "sender", "target", "value", "data", "inputToken", "outputToken", "recipient", "allowanceSpender"], "evmEvidenceBundle.request");
  if (!Number.isSafeInteger(request.chainId) || request.chainId < 1) throw new TypeError("invalid chainId");
  normalizeUint(request.value, "request.value");
  for (const key of ["sender", "target", "inputToken", "outputToken", "recipient", "allowanceSpender"]) normalizeAddress(request[key], `request.${key}`);
  if (typeof request.data !== "string" || !/^0x[0-9a-f]+$/u.test(request.data)) throw new TypeError("request.data is not canonical hex");
  hash(bundle.transactionHash, "transactionHash");
  assertObject(bundle.transaction, "evmEvidenceBundle.transaction");
  assertObject(bundle.receipt, "evmEvidenceBundle.receipt");
  const pre = block(bundle.pre.block, "evmEvidenceBundle.pre.block");
  const post = block(bundle.post.block, "evmEvidenceBundle.post.block");
  for (const observation of [bundle.pre, bundle.post]) {
    assertExactKeys(observation, ["block", "target", "targetCode", "targetCodeHash", "sender", "inputToken", "outputToken", "recipient", "allowanceSpender", "inputBalance", "outputBalance", "allowance", "inputCode", "outputCode"], "evmEvidenceBundle.observation");
    if (typeof observation.targetCode !== "string" || !/^0x(?:[a-f0-9]{2})*$/u.test(observation.targetCode)) throw new TypeError("invalid targetCode");
    for (const key of ["inputCode", "outputCode"]) if (typeof observation[key] !== "string" || !/^0x(?:[a-f0-9]{2})+$/u.test(observation[key])) throw new TypeError(`missing ${key}`);
    normalizeAddress(observation.target, "observation.target");
    for (const key of ["sender", "inputToken", "outputToken", "recipient", "allowanceSpender"]) normalizeAddress(observation[key], `observation.${key}`);
    normalizeUint(observation.inputBalance, "observation.inputBalance"); normalizeUint(observation.outputBalance, "observation.outputBalance"); normalizeUint(observation.allowance, "observation.allowance");
    if (observation.targetCodeHash !== null) hash(observation.targetCodeHash, "observation.targetCodeHash");
  }
  assertExactKeys(bundle.coverage, ["status", "unsupported"], "evmEvidenceBundle.coverage");
  if (!new Set(["COMPLETE", "PARTIAL"]).has(bundle.coverage.status) || !Array.isArray(bundle.coverage.unsupported)) throw new TypeError("invalid evidence coverage");
  if (BigInt(post.number) !== BigInt(pre.number) + 1n || post.parentHash !== pre.hash) throw new TypeError("evidence requires adjacent pinned blocks");
  const tx = bundle.transaction;
  const receipt = bundle.receipt;
  if (tx.hash !== bundle.transactionHash || receipt.transactionHash !== bundle.transactionHash || tx.from !== request.sender || tx.to !== request.target || tx.input !== request.data || BigInt(tx.value) !== BigInt(request.value) || Number(BigInt(tx.chainId)) !== request.chainId) throw new TypeError("transaction binding mismatch");
  if (receipt.blockHash !== post.hash || tx.blockHash !== post.hash || BigInt(receipt.blockNumber) !== BigInt(post.number) || BigInt(tx.blockNumber) !== BigInt(post.number)) throw new TypeError("receipt block mismatch");
  for (const observation of [bundle.pre, bundle.post]) {
    for (const key of ["sender", "target", "inputToken", "outputToken", "recipient", "allowanceSpender"]) if (observation[key] !== request[key]) throw new TypeError(`observation ${key} mismatch`);
  }
  if (bundle.pre.targetCodeHash !== bundle.post.targetCodeHash) throw new TypeError("target code identity changed during observation");
  return bundle;
}

export function rawEvidenceFingerprint(bundle) {
  validateRawEvidence(bundle);
  // Collection time is provenance metadata, not an observation. Exclude it
  // from the canonical binding so recollecting the same chain state yields
  // the same fingerprint.
  const { provider, ...content } = bundle;
  const { collectedAtUnixMilliseconds, ...stableProvider } = provider;
  return fingerprint({ ...content, provider: stableProvider });
}
