import {readFile} from "node:fs/promises";
const files=["slither-effectbind.json","slither-experimental-guard.json","slither-local-fixture.json"];
for(const file of files){const value=JSON.parse(await readFile(new URL(`../artifacts/${file}`,import.meta.url),"utf8"));if(!value.success)throw new Error(`${file}: Slither failed`);const findings=value.results?.detectors??[];for(const finding of findings)if(!finding.check||!finding.impact)throw new Error(`${file}: malformed finding`);console.log(`${file}: ${findings.length} findings parsed`);}
console.log("STATIC_REPORTS=VERIFIED TRIAGE=docs/audit/INTERNAL_SECURITY_REVIEW.md,docs/audit/KNOWN_ISSUES.md");
