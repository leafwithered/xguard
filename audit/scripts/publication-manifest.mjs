import fs from 'node:fs';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../..',import.meta.url));
const target='audit/PUBLICATION_MANIFEST.json';
const hash=b=>createHash('sha256').update(b).digest('hex');
function files(){return execFileSync('git',['ls-files','--cached','--others','--exclude-standard','-z'],{cwd:root}).toString().split('\0').filter(p=>p&&p!==target).sort();}
function entry(p){const b=fs.readFileSync(path.join(root,p)),text=b.toString('utf8');const isText=!b.includes(0)&&Buffer.from(text,'utf8').equals(b);const data=isText?Buffer.from(text.replace(/\r\n/g,'\n'),'utf8'):b;return {path:p,representation:isText?'UTF8_CRLF_TO_LF_ONLY':'RAW_BINARY',sha256:hash(data),bytes:data.length};}
const artifacts=files().map(entry);
const actual={format:'xguard-publication-manifest-v1',implementationBaseline:'9f21c99031a54fea2dfb5218796ae4b59fd5c6cd',candidateIdentity:'commit containing this manifest; verify HEAD and the complete listed artifact set',selfReferencePolicy:'only audit/PUBLICATION_MANIFEST.json is excluded',historicalManifestPolicy:'audit/MANIFEST.json is retained unchanged and included',artifactSetSha256:hash(Buffer.from(artifacts.map(a=>`${a.path}\0${a.representation}\0${a.sha256}\n`).join(''))),artifacts};
if(process.argv.includes('--generate')){fs.writeFileSync(path.join(root,target),JSON.stringify(actual,null,2)+'\n');console.log(`PUBLICATION_MANIFEST_GENERATED FILES=${artifacts.length}`);}
else if(process.argv.includes('--check')){const expected=JSON.parse(fs.readFileSync(path.join(root,target),'utf8'));if(JSON.stringify(expected)!==JSON.stringify(actual))throw Error('publication manifest differs from candidate files; investigate before regenerating');console.log(`PUBLICATION_MANIFEST=PASS FILES=${artifacts.length} SET_SHA256=${actual.artifactSetSha256}`);}
else throw Error('Specify --generate to create a reviewed candidate or --check for read-only verification');
