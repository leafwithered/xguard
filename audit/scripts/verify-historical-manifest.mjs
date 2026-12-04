import {readFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../..',import.meta.url));
const record=JSON.parse(readFileSync(new URL('../artifacts/hash-discrepancy-investigation.json',import.meta.url)));
const blob=p=>execFileSync('git',['show',`${record.postAmendCommit}:${p}`],{cwd:root,windowsHide:true,maxBuffer:8e6});
const hash=b=>createHash('sha256').update(b).digest('hex');
const original=blob('audit/MANIFEST.json');
if(hash(original)!==record.originalManifestSha256||!readFileSync(new URL('../MANIFEST.json',import.meta.url)).equals(original))throw Error('historical manifest changed');
const manifest=JSON.parse(original),documentMap=new Map(record.discrepancies.map(x=>[x.path,x]));
let exact=0,terminalLF=0,crlf=0;
for(const f of manifest.artifacts){const bytes=blob(f.path);if(hash(bytes)===f.sha256){exact++;continue;}
 const d=documentMap.get(f.path);
 if(d){if(hash(bytes)!==d.postAmendSha256||hash(Buffer.concat([bytes,Buffer.from('\n')]))!==f.sha256||!d.manifestMatchesPreAmend||!d.exactlyOneTerminalLFRemoved)throw Error(`unexplained document: ${f.path}`);terminalLF++;continue;}
 const representation=record.representationDifferences.find(x=>x.path===f.path);
 if(!representation||hash(Buffer.from(bytes.toString('utf8').replace(/\r?\n/g,'\r\n')))!==f.sha256)throw Error(`unexplained artifact: ${f.path}`);crlf++;
}
if(terminalLF!==14||crlf!==3||exact+terminalLF+crlf!==manifest.artifacts.length)throw Error('investigation counts mismatch');
console.log(`HISTORICAL_INVESTIGATION=VERIFIED EXACT_GIT_BLOBS=${exact} TERMINAL_LF_DIFFERENCES=${terminalLF} CRLF_REPRESENTATIONS=${crlf}`);
console.log('HISTORICAL_MANIFEST_PRESERVED=YES ORIGINAL_MANIFEST_CURRENT_BYTE_MATCH=NO');
