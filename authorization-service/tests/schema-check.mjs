import {readFileSync} from "node:fs";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import assert from "node:assert/strict";

export function checkSchemas(samples){
 const names=["request","credential","key-metadata","audit-event"];
 const schemas=Object.fromEntries(names.map(name=>[name,JSON.parse(readFileSync(new URL(`../../schemas/service-${name}-v1.schema.json`,import.meta.url),"utf8"))]));
 const script=fileURLToPath(new URL("./schema-check.py",import.meta.url));
 const windows=process.platform==="win32";
 const wslPath=script.replace(/^([A-Za-z]):/,(_,drive)=>`/mnt/${drive.toLowerCase()}`).replaceAll("\\","/");
 const result=spawnSync(windows?"wsl.exe":"python3",windows?["-d","Ubuntu-24.04","--","python3",wslPath]:[script],{input:JSON.stringify({schemas,samples}),encoding:"utf8",timeout:30000,windowsHide:true,maxBuffer:1024*1024});
 assert.equal(result.status,0,`Existing Python/jsonschema tooling required: ${result.stderr??result.error}`);
 return result.stdout.trim();
}
