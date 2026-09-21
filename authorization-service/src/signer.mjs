import {lstat,readFile,realpath} from "node:fs/promises";
import path from "node:path";
import {createPrivateKey,createPublicKey,sign} from "node:crypto";
import {credentialBytes,ServiceError} from "./model.mjs";
// Provider boundary suitable for a future remote KMS; this implementation is local-test only.
export class LocalFileSigner {
 constructor(path){this.path=path;}
 async load(keyId){try{const resolved=path.resolve(this.path),info=await lstat(resolved),actual=path.resolve(await realpath(resolved));const samePath=process.platform==="win32"||actual===resolved;if(!info.isFile()||info.isSymbolicLink()||!samePath)throw new Error();if(process.platform!=="win32"&&(info.mode&0o077)!==0)throw new Error();const keys=JSON.parse(await readFile(resolved,"utf8"));if(!keys||Array.isArray(keys)||typeof keys!=="object"||Object.keys(keys).some(k=>!/^[-a-zA-Z0-9_.:]{1,96}$/.test(k)))throw new Error();const key=createPrivateKey(keys[keyId]);if(key.asymmetricKeyType!=="ed25519")throw new Error();return key;}catch{throw new ServiceError("SIGNER_UNAVAILABLE",503);}}
 async getPublicMetadata(keyId){const key=await this.load(keyId);return {keyId,publicKey:createPublicKey(key).export({type:"spki",format:"pem"})};}
 async sign(keyId,body){const key=await this.load(keyId);return sign(null,credentialBytes(body),key).toString("base64url");}
}
