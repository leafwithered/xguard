import {cp,mkdtemp,readFile,writeFile,rm,symlink} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {spawnSync} from "node:child_process";
const root=path.resolve(new URL("../..",import.meta.url).pathname.replace(/^\/([A-Za-z]:)/,"$1"));
const temp=await mkdtemp(path.join(tmpdir(),"effectbind-mutation-"));
const filter=source=>!/[\\/](?:\.git|node_modules|out|cache|artifacts)(?:[\\/]|$)/.test(source);
await cp(root,temp,{recursive:true,filter});
try{await symlink(path.join(root,"node_modules"),path.join(temp,"node_modules"),"junction");}catch{}
const run=(command,args)=>spawnSync(command,args,{cwd:temp,encoding:"utf8",windowsHide:true,env:process.env});
const node=process.execPath,foundry=[node,"scripts/foundry-run.mjs","test","--root","official-safe","--match-test","test(AuthorityRecoveryMutationsEvenWithCredential|RecoveryWrongValueOperationTargetAndRefund)","-q"];
const forgeTest=name=>[node,["scripts/foundry-run.mjs","test","--root","official-safe","--match-test",name,"-q"]];
const mutants=[
 {id:"RPC_RESPONSE_ID_CHECK_REMOVED",file:"reference-evidence/src/provider.mjs",from:"body.id!==id||",to:"",cmd:[node,["--test","audit/tests/security.test.mjs"]]},
 {id:"SIGNER_KEY_TYPE_CHECK_REMOVED",file:"authorization-service/src/signer.mjs",from:'if(key.asymmetricKeyType!=="ed25519")throw new Error();',to:"",cmd:[node,["--test","audit/tests/security.test.mjs"]]},
 {id:"ADDRESS_CANONICAL_CHECK_REMOVED",file:"authorization-service/src/model.mjs",from:'if(!/^0x[0-9a-f]{40}$/.test(value.tx[field]))fail("INVALID_ADDRESS",400);',to:"if(false)fail(\"INVALID_ADDRESS\",400);",cmd:[node,["--test","audit/tests/security.test.mjs"]]},
 {id:"JSON_DEPTH_CHECK_REMOVED",file:"authorization-service/src/model.mjs",from:'if(depth>48)fail("JSON_TOO_DEEP",400);',to:"",cmd:[node,["--test","audit/tests/security.test.mjs"]]},
 {id:"RECOVERY_CALLDATA_CHECK_REMOVED",file:"official-safe/src/EffectBindGuard.sol",from:'keccak256(data) == keccak256(abi.encodeWithSignature("setGuard(address)", address(0))) &&',to:"",cmd:[foundry[0],foundry.slice(1)]},
 {id:"REGISTRATION_SAFE_CHECK_REMOVED",file:"official-safe/src/EffectBindGuard.sol",from:"boundSafe == address(safe) && ",to:"",cmd:forgeTest("testRegistrationGuards")},
 {id:"REGISTRATION_CHAIN_CHECK_REMOVED",file:"official-safe/src/EffectBindGuard.sol",from:"chain == block.chainid && ",to:"",cmd:forgeTest("testRegistrationGuards")},
 {id:"PASS_DECISION_CHECK_INVERTED",file:"official-safe/src/EffectBindGuard.sol",from:"decision == 1 && c.status == Status.AUTHORIZED",to:"decision != 1 && c.status == Status.AUTHORIZED",cmd:forgeTest("testPositiveNonceConsumptionAndReplay")},
 {id:"ISSUER_EPOCH_CHECK_REMOVED",file:"official-safe/src/EffectBindGuard.sol",from:" && c.issuerEpoch == issuerEpoch, \"PASS_ONLY\"",to:", \"PASS_ONLY\"",cmd:forgeTest("testWrongIssuerEpochRegistrationRejected")},
 {id:"CREDENTIAL_REPLAY_CHECK_REMOVED",file:"official-safe/src/EffectBindGuard.sol",from:"!usedIds[c.id] && credentials[txHash].status == Status.NONE",to:"credentials[txHash].status == Status.NONE",cmd:forgeTest("testCredentialIdCannotBeReused")},
 {id:"EXPIRY_CHECK_REMOVED",file:"official-safe/src/EffectBindGuard.sol",from:" && block.timestamp <= c.validUntil",to:"",cmd:forgeTest("testExpired")},
 {id:"NONCE_CHECK_REMOVED",file:"official-safe/src/EffectBindGuard.sol",from:"c.nonce == n-1 && ",to:"",cmd:forgeTest("testNonceMismatchInCredential")},
 {id:"OPERATION_CHECK_REMOVED",file:"official-safe/src/EffectBindGuard.sol",from:"pending == 0 && operation == Enum.Operation.Call",to:"pending == 0",cmd:forgeTest("testOperationCannotBeAuthorized")}
];
const results=[];
for(const mutant of mutants){const target=path.join(temp,mutant.file),original=await readFile(path.join(root,mutant.file),"utf8");if(!original.includes(mutant.from))throw new Error(`mutation anchor missing: ${mutant.id}`);await writeFile(target,original.replace(mutant.from,mutant.to));const result=run(...mutant.cmd);results.push({id:mutant.id,status:result.status===0?"SURVIVED":"KILLED",exitCode:result.status,command:[mutant.cmd[0],...mutant.cmd[1]].join(" ")});await writeFile(target,original);}
await rm(temp,{recursive:true,force:true});
const summary={format:"effectbind-security-mutation-v1",mutants:results,killed:results.filter(x=>x.status==="KILLED").length,survived:results.filter(x=>x.status==="SURVIVED").length};
await writeFile(path.join(root,"audit/artifacts/mutation-summary.json"),JSON.stringify(summary,null,2)+"\n");console.log(JSON.stringify(summary,null,2));if(summary.survived)process.exitCode=1;
