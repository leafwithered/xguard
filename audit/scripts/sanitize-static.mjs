import {readFile,writeFile} from "node:fs/promises";
const files=["slither-effectbind.json","slither-experimental-guard.json","slither-local-fixture.json"];
for(const file of files){const url=new URL(`../artifacts/${file}`,import.meta.url);let text=await readFile(url,"utf8");text=text.replaceAll(/C:\/Users\/[^/]+\/Documents\/[^/]+\/xguard\//g,"");await writeFile(url,text);}
console.log("STATIC_PATHS=SANITIZED");
