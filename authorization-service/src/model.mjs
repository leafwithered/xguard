import {randomUUID,timingSafeEqual,createHash,createPublicKey,verify} from "node:crypto";
import {fingerprint,canonicalJSONString} from "../../reference-kernel/src/canonicalize.mjs";
export class ServiceError extends Error { constructor(code,status=409){super(code);this.code=code;this.status=status;} }
export const fail=(code,status)=>{throw new ServiceError(code,status);};
export const equal=(a,b)=>canonicalJSONString(a)===canonicalJSONString(b);
export const digest=text=>createHash("sha256").update(text).digest("hex");
export function authMatches(token,hash){const a=Buffer.from(digest(token??"")),b=Buffer.from(hash??"");return a.length===b.length&&timingSafeEqual(a,b);}
export function exact(obj,keys){if(!obj||typeof obj!=="object"||Array.isArray(obj)||Object.keys(obj).some(k=>!keys.includes(k))||keys.some(k=>!(k in obj)))fail("INVALID_SHAPE",400);}
function boundedPublicInput(value,depth=0){
 if(depth>48)fail("JSON_TOO_DEEP",400);
 if(typeof value==="string"&&/-----BEGIN[^\n]*PRIVATE KEY-----/.test(value))fail("PRIVATE_MATERIAL_FORBIDDEN",400);
 if(value&&typeof value==="object")for(const [key,item] of Object.entries(value)){if(/private.?key|mnemonic|password|signing.?seed|rpc.?credential/i.test(key))fail("PRIVATE_MATERIAL_FORBIDDEN",400);boundedPublicInput(item,depth+1);}
}
export function validateRequest(value,caller){
 boundedPublicInput(value);
 exact(value,["version","requestId","scope","tx","signatures","proof","validUntil"]);
 if(typeof caller!=="string"||!/^[-a-zA-Z0-9_.:]{1,96}$/.test(caller)||value.version!==1||typeof value.scope!=="string"||!/^[-a-zA-Z0-9_.:]{1,96}$/.test(value.scope)||!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value.requestId))fail("INVALID_REQUEST",400);
 exact(value.tx,["safe","chainId","nonce","to","data","value","operation","safeTxGas","baseGas","gasPrice","gasToken","refundReceiver"]);
 for(const field of ["safe","to","gasToken","refundReceiver"])if(!/^0x[0-9a-f]{40}$/.test(value.tx[field]))fail("INVALID_ADDRESS",400);
 for(const field of ["nonce","value","safeTxGas","baseGas","gasPrice"])if(typeof value.tx[field]!=="string"||!/^(0|[1-9][0-9]{0,77})$/.test(value.tx[field])||BigInt(value.tx[field])>=2n**256n)fail("INVALID_UINT",400);
 if(value.tx.chainId!==1||value.tx.operation!==0||!/^0x(?:[0-9a-f]{2}){4,8192}$/.test(value.tx.data)||!/^0x(?:[0-9a-f]{2}){130}$/.test(value.signatures)||typeof value.validUntil!=="string"||!/^(0|[1-9][0-9]{0,11})$/.test(value.validUntil))fail("INVALID_EXECUTION",400);
 const proof=value.proof;
 exact(proof,["type","issuerId","prediction","manifest","registry","proof","signature"]);
 if(proof.type!=="effectbind-official-safe-prediction-v1"||typeof proof.issuerId!=="string"||!/^[-a-zA-Z0-9_.:]{1,96}$/.test(proof.issuerId)||!/^[-_A-Za-z0-9]{86}$/.test(proof.signature)||[proof.prediction,proof.manifest,proof.registry,proof.proof].some(v=>!v||typeof v!=="object"||Array.isArray(v)))fail("INVALID_PROOF",400);
 // Recompute all request bindings. A submitted PASS or fingerprint has no authority.
 const binding={version:1,caller,requestId:value.requestId,scope:value.scope,chainId:value.tx.chainId,safe:value.tx.safe,nonce:value.tx.nonce,safeTxHash:proof.prediction.safeTxHash,manifest:fingerprint(proof.manifest),proof:fingerprint(proof),evidence:fingerprint(proof.prediction),protocol:proof.prediction.identityFingerprint,prediction:fingerprint(proof.prediction.effects),validUntil:value.validUntil,tx:value.tx};
 if(!/^0x[0-9a-f]{64}$/.test(binding.safeTxHash))fail("INVALID_HASH",400);
 return {binding,fingerprint:fingerprint({binding,signatures:value.signatures})};
}
export const credentialBytes=body=>Buffer.from(`EFFECTBIND_DURABLE_CREDENTIAL_V1\n${canonicalJSONString(body)}`,"utf8");
export function checkSignature(body,signature,pem){try{return verify(null,credentialBytes(body),createPublicKey(pem),Buffer.from(signature,"base64url"));}catch{return false;}}
export const correlation=()=>randomUUID();
