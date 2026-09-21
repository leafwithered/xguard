import {readFile} from "node:fs/promises";
import {createPrivateKey,createPublicKey,sign} from "node:crypto";
import {credentialBytes,ServiceError} from "./model.mjs";
// Provider boundary suitable for a future remote KMS; this implementation is local-test only.
export class LocalFileSigner {
 constructor(path){this.path=path;}
 async getPublicMetadata(keyId){try{const keys=JSON.parse(await readFile(this.path,"utf8"));const key=createPrivateKey(keys[keyId]);if(key.asymmetricKeyType!=="ed25519")throw new Error();return {keyId,publicKey:createPublicKey(key).export({type:"spki",format:"pem"})};}catch{throw new ServiceError("SIGNER_UNAVAILABLE",503);}}
 async sign(keyId,body){try{const keys=JSON.parse(await readFile(this.path,"utf8"));const key=createPrivateKey(keys[keyId]);if(key.asymmetricKeyType!=="ed25519")throw new Error();return sign(null,credentialBytes(body),key).toString("base64url");}catch{throw new ServiceError("SIGNER_UNAVAILABLE",503);}}
}
