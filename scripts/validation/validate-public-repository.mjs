#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url));
const repositoryRoot = path.resolve(scriptDirectory, "..", "..");
const jsonFiles = [];
const markdownFiles = [];
const textFiles = [];
const failures = [];
const checks = [];

function relative(file) {
  return path.relative(repositoryRoot, file).split(path.sep).join("/");
}

function walk(directory) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if ([".git", "node_modules", "out", "cache", "coverage", "dist", "build", "target"].includes(entry.name)) continue;
    const absolute = path.join(directory, entry.name);
    if (entry.isDirectory()) walk(absolute);
    else {
      textFiles.push(absolute);
      if (entry.name.endsWith(".json")) jsonFiles.push(absolute);
      if (entry.name.endsWith(".md")) markdownFiles.push(absolute);
    }
  }
}

function check(name, operation) {
  try {
    const detail = operation();
    checks.push({ name, status: "PASS", detail });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    checks.push({ name, status: "FAIL", detail: message });
    failures.push(`${name}: ${message}`);
  }
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function parseJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function resolveJsonPointer(document, pointer) {
  assert(pointer.startsWith("#/"), `unsupported internal reference ${pointer}`);
  return pointer.slice(2).split("/").reduce((value, token) => {
    const key = token.replaceAll("~1", "/").replaceAll("~0", "~");
    assert(value !== null && typeof value === "object" && Object.hasOwn(value, key), `unresolved internal reference ${pointer}`);
    return value[key];
  }, document);
}

walk(repositoryRoot);

check("JSON syntax", () => {
  for (const file of jsonFiles) parseJson(file);
  return `${jsonFiles.length} JSON files parsed`;
});

check("OpenAPI syntax and internal references", () => {
  const file = path.join(repositoryRoot, "openapi", "xguard-authorization.openapi.yaml");
  const document = parseJson(file);
  assert(document.openapi === "3.1.0", "OpenAPI version must be 3.1.0");
  assert(document.paths?.["/authorize"]?.post, "missing POST /authorize");
  assert(document.paths?.["/verify"]?.post, "missing POST /verify");
  const visit = (value) => {
    if (Array.isArray(value)) return value.forEach(visit);
    if (value === null || typeof value !== "object") return;
    if (typeof value.$ref === "string" && value.$ref.startsWith("#")) resolveJsonPointer(document, value.$ref);
    Object.values(value).forEach(visit);
  };
  visit(document);
  return "OpenAPI 3.1 document and internal references resolved";
});

check("Example index and fail-closed outcomes", () => {
  const index = parseJson(path.join(repositoryRoot, "examples", "index.json"));
  assert(Array.isArray(index.examples) && index.examples.length === 7, "example index must contain seven response fixtures");
  const decisions = new Set();
  const statuses = new Set();
  for (const entry of index.examples) {
    const file = path.resolve(repositoryRoot, entry.path);
    assert(file.startsWith(repositoryRoot + path.sep), `example path escapes repository: ${entry.path}`);
    assert(fs.existsSync(file), `missing indexed example: ${entry.path}`);
    const value = parseJson(file);
    if (value.decision) decisions.add(value.decision);
    if (value.status) statuses.add(value.status);
    if (value.containment === "UNDETERMINED") assert(value.status === "INVALID", `${entry.path}: UNDETERMINED containment must be INVALID`);
  }
  assert(["PASS", "VIOLATION", "UNDETERMINED"].every((item) => decisions.has(item)), "authorization decision coverage is incomplete");
  assert(["VALID", "INVALID", "UNSUPPORTED"].every((item) => statuses.has(item)), "verification status coverage is incomplete");
  return "three authorization decisions and three verification statuses covered";
});

check("Standalone schema references", () => {
  const schemaDirectory = path.join(repositoryRoot, "schemas");
  const schemas = jsonFiles.filter((file) => path.dirname(file) === schemaDirectory);
  const identifiers = new Set();
  for (const file of schemas) {
    const schema = parseJson(file);
    assert(typeof schema.$id === "string" && schema.$id.length > 0, `${relative(file)}: missing $id`);
    assert(!identifiers.has(schema.$id), `${relative(file)}: duplicate $id ${schema.$id}`);
    identifiers.add(schema.$id);
    const visit = (value) => {
      if (Array.isArray(value)) return value.forEach(visit);
      if (value === null || typeof value !== "object") return;
      if (typeof value.$ref === "string" && !value.$ref.startsWith("#") && !value.$ref.startsWith("https://")) {
        const local = value.$ref.split("#", 1)[0];
        assert(fs.existsSync(path.resolve(path.dirname(file), local)), `${relative(file)}: missing local $ref ${value.$ref}`);
      }
      Object.values(value).forEach(visit);
    };
    visit(schema);
  }
  return `${schemas.length} schemas checked`;
});

check("Relative Markdown links", () => {
  const linkPattern = /\[[^\]]+\]\(([^)]+)\)/gu;
  let count = 0;
  for (const file of markdownFiles) {
    const content = fs.readFileSync(file, "utf8");
    for (const match of content.matchAll(linkPattern)) {
      const target = match[1].trim().replace(/^<|>$/gu, "");
      if (!target || target.startsWith("#") || /^[a-z][a-z0-9+.-]*:/iu.test(target)) continue;
      const pathname = decodeURIComponent(target.split("#", 1)[0]);
      assert(fs.existsSync(path.resolve(path.dirname(file), pathname)), `${relative(file)}: broken link ${target}`);
      count += 1;
    }
  }
  return `${count} relative links resolved`;
});

check("Publication boundary", () => {
  const forbidden = [
    "P2_" + "RESUME_CHECKPOINT.md",
    "CURRENT_" + "PRODUCTION_GAP.md",
    "foundry.toml",
    ["contracts", "reference"].join("/"),
    ["lib", "authorization"].join("/"),
    ["tools", "xguard-authz-verifier-rs"].join("/"),
    ["vectors", "integration"].join("/"),
    ["examples", "agent-" + "treasury"].join("/"),
    "pnpm-lock.yaml",
    "hardhat.config.ts",
    "rust-toolchain.toml",
    "LICENSE"
  ];
  for (const item of forbidden) assert(!fs.existsSync(path.join(repositoryRoot, ...item.split("/"))), `forbidden path present: ${item}`);
  return `${forbidden.length} excluded paths absent`;
});

check("Privacy and internal-language patterns", () => {
  const phrases = [
    ["C:", "Users"].join("\\"),
    ["/home", "alex"].join("/"),
    ["work", "block"].join(" "),
    ["the user", "ordered"].join(" "),
    ["the user", "reported"].join(" "),
    ["authorized by", "the user"].join(" "),
    ["Chat", "GPT"].join(""),
    ["Co", "dex"].join(""),
    ["resume", "checkpoint"].join(" "),
    ["internal", "prompt"].join(" ")
  ];
  for (const file of textFiles) {
    const content = fs.readFileSync(file, "utf8").toLowerCase();
    for (const phrase of phrases) assert(!content.includes(phrase.toLowerCase()), `${relative(file)} contains forbidden publication phrase`);
  }
  return `${textFiles.length} files scanned`;
});

check("Wallet provenance", () => {
  const banned = [
    "0x" + "a8ce8aee21bc2a48a5ef670afcc9274c7bbbc035",
    "0x" + "5a77f1443d16ee5761d310e38b62f77f726bc71c",
    "0x" + "74b7f16337b8972027f6196a17a631ac6de26d22"
  ];
  for (const file of textFiles) {
    const content = fs.readFileSync(file, "utf8").toLowerCase();
    for (const address of banned) assert(!content.includes(address), `${relative(file)} contains an unapproved address`);
  }
  return "unapproved addresses absent";
});

check("Secret-shaped material", () => {
  const patterns = [
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/u,
    /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/u,
    /\bsk-[A-Za-z0-9_-]{20,}\b/u,
    /\bAKIA[0-9A-Z]{16}\b/u,
    /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/u,
    /(?:password|api[_-]?key|secret|mnemonic)\s*[:=]\s*["'][^"']{12,}["']/iu
  ];
  for (const file of textFiles) {
    const content = fs.readFileSync(file, "utf8");
    for (const pattern of patterns) assert(!pattern.test(content), `${relative(file)} contains secret-shaped material`);
  }
  const envFiles = fs.readdirSync(repositoryRoot).filter((name) => name === ".env" || (name.startsWith(".env.") && name !== ".env.example"));
  assert(envFiles.length === 0, `environment files present: ${envFiles.join(", ")}`);
  return "no real-secret-shaped values or environment files found";
});

const jsonOutput = process.argv.includes("--json");
const result = { status: failures.length === 0 ? "PASS" : "FAIL", checks, passed: checks.length - failures.length, failed: failures.length };
if (jsonOutput) console.log(JSON.stringify(result, null, 2));
else {
  for (const item of checks) console.log(`${item.status}  ${item.name}: ${item.detail}`);
  console.log("");
  console.log(`XGUARD_PUBLIC_REPOSITORY_VALIDATION=${result.status}`);
}
process.exitCode = failures.length === 0 ? 0 : 1;
