import {readFile} from "node:fs/promises";
import {poolFor,migrate,verifyAudit} from "./database.mjs";
import {addKey,activateKey,revokeKey,runtimeEpoch} from "./trust.mjs";
import {AuthorizationService} from "./service.mjs";
import {LocalFileSigner} from "./signer.mjs";
import {Reconciler} from "./chain.mjs";
import {call,abi} from "../../official-safe/js/rpc.mjs";
import {JsonRpcEvmEvidenceProvider} from "../../reference-evidence/src/provider.mjs";
const pool=poolFor(process.env.EFFECTBIND_DATABASE_URL);
try{
 const [command,scope,id,reason]=process.argv.slice(2);
 if(command==="migrate")await migrate(pool);
 else if(command==="audit-verify")console.log(JSON.stringify(await verifyAudit(pool)));
 else if(command==="key-add")await addKey(pool,scope,JSON.parse(await readFile(id,"utf8")));
 else if(["key-activate","key-rotate"].includes(command))await activateKey(pool,scope,id);
 else if(command==="key-revoke")await revokeKey(pool,scope,id,reason??"OPERATOR_REVOKED");
 else {
 const config=JSON.parse(await readFile(process.env.EFFECTBIND_SERVICE_CONFIG,"utf8"));
 const service=new AuthorizationService({pool,config,signer:new LocalFileSigner(process.env.EFFECTBIND_SIGNER_FILE)});const worker=new Reconciler(service);
 if(command==="runtime-sync"){
 const s=config.scopes[scope],p=new JsonRpcEvmEvidenceProvider({rpcUrl:s.rpcUrl});
 await runtimeEpoch(pool,scope,{chainId:1,safe:s.trustedSafeIdentity.safe,guard:s.guard,epoch:BigInt(await call(p,s.guard,abi("issuerEpoch()"))).toString(),authorizer:`0x${(await call(p,s.guard,abi("authorizer()"))).slice(-40)}`});
 }else if(command==="register")console.log(JSON.stringify(await worker.register(scope)));
 else if(command==="reconcile")await worker.tick();
 else if(command==="credential-revoke"){await service.revoke(id,scope,reason??"OPERATOR_REVOKED");await worker.revokeOnChain(scope);}
 else throw new Error("UNKNOWN_COMMAND");
 }
}catch{console.error("OPERATION_FAILED");process.exitCode=1;}finally{await pool.end();}
