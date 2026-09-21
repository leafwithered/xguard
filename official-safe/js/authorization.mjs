import assert from "node:assert/strict";
import {sign,verify as verifySignature} from "node:crypto";
import {signedBytes} from "../../reference-trust/src/model.mjs";
import { fingerprint } from "../../reference-kernel/src/canonicalize.mjs";
import { evaluateAuthorization } from "../../reference-kernel/src/api.mjs";
import { ReferenceEvmConsequenceBuilder } from "../../reference-adapters/src/builder.mjs";
import { normalizeExecution } from "../../reference-adapters/src/model.mjs";
import { decodeV3ExactInputSingle } from "../../reference-adapters/src/abi.mjs";
import { generateAuthorizationProof } from "../../reference-proof/src/generator.mjs";
import { verifyAuthorizationProof } from "../../reference-verifier/src/verifier.mjs";
import { OFFICIAL, inspectOfficialUniswapProfile } from "../../reference-evidence/src/official-uniswap-v3.mjs";
import { abi, artifact, call, execData, flatten, nonce, send, txHash, ZERO } from "./rpc.mjs";

export const hexFingerprint = value => fingerprint(value).replace("sha256:","0x");
export async function safeIdentity(p,safe,guard) {
  const implementation=`0x${(await call(p,safe,"0xa619486e")).slice(-40)}`;
  const singletonCode=await p.rpc("eth_getCode",[implementation,"latest"]);
  assert.equal(singletonCode,artifact("Safe").deployedBytecode.object);
  const proxyCode=await p.rpc("eth_getCode",[safe,"latest"]);assert.equal(proxyCode,artifact("SafeProxy").deployedBytecode.object);
  const guardSlot="0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8";
  assert.equal(`0x${(await p.rpc("eth_getStorageAt",[safe,guardSlot,"latest"])).slice(-40)}`,guard);
  const fallbackSlot="0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5";
  assert.equal(BigInt(await p.rpc("eth_getStorageAt",[safe,fallbackSlot,"latest"])),0n);
  const modules=await call(p,safe,abi("getModulesPaginated(address,uint256)","0x0000000000000000000000000000000000000001",1));
  assert.equal(BigInt(`0x${modules.slice(-64)}`),0n);assert.equal(BigInt(`0x${modules.slice(66,130)}`),1n);
  assert.equal(BigInt(await call(p,safe,abi("getThreshold()"))),2n);
  return {sourceCommit:"dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be",safe,implementation,singletonCodeHash:await p.rpc("web3_sha3",[singletonCode]),proxyCodeHash:await p.rpc("web3_sha3",[proxyCode]),guard,guardCodeHash:await p.rpc("web3_sha3",[await p.rpc("eth_getCode",[guard,"latest"])]),authorizer:await call(p,guard,abi("authorizer()")),issuerEpoch:await call(p,guard,abi("issuerEpoch()")),owners:await call(p,safe,abi("getOwners()")),threshold:2,modules:[],fallback:ZERO};
}
export async function assets(p,safe,recipient=safe) {
  return {weth:await p.balance(OFFICIAL.weth,safe,"latest"),usdc:await p.balance(OFFICIAL.usdc,recipient,"latest"),allowance:await p.allowance(OFFICIAL.weth,safe,OFFICIAL.router,"latest")};
}
export const effects = (before,after) => ({input:(BigInt(before.weth)-BigInt(after.weth)).toString(),output:(BigInt(after.usdc)-BigInt(before.usdc)).toString(),allowanceBefore:before.allowance,allowanceAfter:after.allowance});

// Explicit local counterfactual: only Guard runtime is replaced, only within a reverted snapshot.
// Native Safe proxy, signatures, transaction hash, nonce and protocol execution remain real.
export async function predict({provider:p,tx,signatures,actor,guard,identity,trustedSafeIdentity}) {
  assert.ok(trustedSafeIdentity,"EXTERNAL_SAFE_IDENTITY_REQUIRED");
  assert.deepEqual(await safeIdentity(p,tx.safe,guard),trustedSafeIdentity);
  assert.equal(tx.chainId,1); assert.equal(tx.to,OFFICIAL.router); assert.equal(tx.value,"0"); assert.equal(tx.operation,0);
  assert.equal(tx.gasPrice,"0"); assert.equal(tx.gasToken,ZERO); assert.equal(tx.refundReceiver,ZERO);
  assert.equal(await nonce(p,tx.safe),tx.nonce);
  const decoded=decodeV3ExactInputSingle(tx.data);
  assert.equal(decoded.tokenIn,OFFICIAL.weth); assert.equal(decoded.tokenOut,OFFICIAL.usdc); assert.equal(decoded.fee,String(identity.selectedPool.fee)); assert.equal(decoded.sqrtPriceLimitX96,"0");
  const currentIdentity=await inspectOfficialUniswapProfile(p,"latest");
  for(const field of ["router","factory","weth","usdc"])assert.deepEqual(currentIdentity[field],identity[field]);
  assert.equal(currentIdentity.selectedPool.codeHash,identity.selectedPool.codeHash);
  const anchor=await p.block(); const originalCode=await p.rpc("eth_getCode",[guard,"latest"]);
  assert.notEqual(originalCode,"0x");
  const before=await assets(p,tx.safe,decoded.recipient); const h=await txHash(p,tx);
  const snapshot=await p.rpc("evm_snapshot"); let observation;
  try {
    await p.rpc("anvil_setCode",[guard,artifact("ShadowGuard").deployedBytecode.object]);
    const receipt=await send(p,actor,tx.safe,execData(tx,signatures));
    const trace=await p.rpc("debug_traceTransaction",[receipt.transactionHash,{tracer:"callTracer"}]);
    const calls=flatten(trace); const router=calls.filter(c=>c.type==="CALL" && c.from===tx.safe && c.to===tx.to && c.input===tx.data);
    assert.equal(receipt.status,"0x1"); assert.equal(router.length,1); assert.equal(router[0].error,undefined);
    assert.ok(flatten(router[0]).some(c=>c.to===identity.selectedPool.address));
    const after=await assets(p,tx.safe,decoded.recipient); const delta=effects(before,after);
    assert.equal(delta.input,decoded.amountIn); assert.equal(delta.output,BigInt(router[0].output).toString());
    assert.ok(BigInt(delta.output)>=BigInt(decoded.amountOutMinimum)); assert.equal(after.allowance,"0");
    assert.equal(await nonce(p,tx.safe),(BigInt(tx.nonce)+1n).toString());
    const compact=flatten(router[0]).map(c=>({type:c.type,from:c.from,to:c.to,input:c.input,output:c.output??"0x",error:c.error??null}));
    observation={mode:"LOCAL_SNAPSHOT_GUARD_CODE_OVERRIDE_REVERTED",anchor,tx,safeTxHash:h,guard,safeIdentity:trustedSafeIdentity,guardCodeHash:await p.rpc("web3_sha3",[originalCode]),identityFingerprint:fingerprint(identity),before,after,effects:delta,routerTrace:compact,traceFingerprint:fingerprint(compact)};
  } finally {
    assert.equal(await p.rpc("evm_revert",[snapshot]),true);
    assert.equal(await p.rpc("eth_getCode",[guard,"latest"]),originalCode);
    assert.deepEqual(await p.block(),anchor); assert.deepEqual(await assets(p,tx.safe,decoded.recipient),before); assert.equal(await nonce(p,tx.safe),tx.nonce);
  }
  return observation;
}

export function rebuild(prediction,manifest,registry,identity) {
  const tx=prediction.tx; const d=decodeV3ExactInputSingle(tx.data); const e=prediction.effects;
  const execution=normalizeExecution({executionType:"xguard-evm-execution-v0.1",chainId:tx.chainId,subject:tx.safe,action:"SWAP",rootCallId:"call-000",calls:[{callId:"call-000",parentCallId:null,order:0,to:tx.to,value:tx.value,data:tx.data,callType:"CALL"}]});
  const evidence={evidenceType:"xguard-reference-execution-evidence-v0.1",executionFingerprintRef:fingerprint(execution),calls:[{callId:"call-000",runtimeCodeHash:identity.router.codeHash,adapterId:"org.xguard.profile.swap-exact-in-v3",adapterVersion:"0.1.0",coverageStatus:"COMPLETE",balanceDeltas:[{order:0,direction:"OUTFLOW",asset:d.tokenIn,rawAmount:e.input,from:tx.safe,to:identity.selectedPool.address},{order:1,direction:"INFLOW",asset:d.tokenOut,rawAmount:e.output,from:identity.selectedPool.address,to:d.recipient}],allowanceObservations:[{order:0,owner:tx.safe,asset:d.tokenIn,spender:tx.to,beforeRawAmount:e.allowanceBefore,afterRawAmount:e.allowanceAfter}],permit2Observations:[],provenance:"LOCAL_ANVIL_EXECUTION"}]};
  const inputs={manifest,proposedExecution:execution,executionEvidence:evidence,semanticRegistry:registry,evaluationContext:{chainId:tx.chainId,subject:tx.safe,evaluatedAtUnixSeconds:prediction.anchor.timestamp},sequenceIdentifier:prediction.safeTxHash};
  const result=evaluateAuthorization({...inputs,stateContext:evidence,consequenceBuilder:new ReferenceEvmConsequenceBuilder(registry.entries)});
  return {inputs,result,decision:result.containment.semanticResult};
}
const PROOF_DOMAIN="EFFECTBIND_OFFICIAL_SAFE_PREDICTION_V1";
export function signProof(body,privateKey) { return {...body,signature:sign(null,signedBytes(PROOF_DOMAIN,body),privateKey).toString("base64url")}; }
export function prove(prediction,manifest,registry,identity,{issuerId,privateKey}={}) {
  const evaluation=rebuild(prediction,manifest,registry,identity);
  if(evaluation.decision!=="PASS")throw new Error(`NOT_PASS:${evaluation.decision}`);
  assert.ok(issuerId && privateKey?.asymmetricKeyType==="ed25519","PROOF_ISSUER_REQUIRED");
  return signProof({type:"effectbind-official-safe-prediction-v1",issuerId,prediction,manifest,registry,proof:generateAuthorizationProof(evaluation.inputs)},privateKey);
}
// No caller-supplied VALID flag: replay exact signed Safe execution, rebuild and compare proof inputs.
export async function verify(envelope,options) {
  try {
    const {signature,...body}=envelope;const issuer=options.trustedIssuers?.get(body.issuerId);
    assert.ok(issuer && !issuer.revoked && issuer.publicKey.asymmetricKeyType==="ed25519","UNTRUSTED_ISSUER");
    assert.equal(issuer.authorizer,`0x${options.trustedSafeIdentity.authorizer.slice(-40)}`);
    assert.equal(issuer.profileId,options.identity.profileId);
    assert.match(signature,/^[A-Za-z0-9_-]{86}$/u);
    assert.ok(verifySignature(null,signedBytes(PROOF_DOMAIN,body),issuer.publicKey,Buffer.from(signature,"base64url")),"PROOF_SIGNATURE");
    assert.equal(envelope.type,"effectbind-official-safe-prediction-v1");
    assert.equal(fingerprint(envelope.manifest),options.manifestFingerprint); assert.equal(fingerprint(envelope.registry),options.registryFingerprint);
    const independentlyPredicted=await predict(options);
    assert.deepEqual(independentlyPredicted,envelope.prediction);
    const evaluation=rebuild(independentlyPredicted,envelope.manifest,envelope.registry,options.identity);
    assert.equal(evaluation.decision,"PASS"); assert.deepEqual(envelope.proof,generateAuthorizationProof(evaluation.inputs));
    const verdict=verifyAuthorizationProof(envelope.proof,{verificationTimeUnixSeconds:independentlyPredicted.anchor.timestamp});
    assert.equal(verdict.status,"VALID"); return {status:"VALID",decision:"PASS"};
  } catch(error) { return {status:"INVALID",decision:"UNDETERMINED",reason:error.message}; }
}
export async function registration(envelope,options) {
  const verified=await verify(envelope,options); if(verified.status!=="VALID")throw new Error(`INVALID:${verified.reason}`);
  const {prediction:p,manifest}=envelope; const now=BigInt(p.anchor.timestamp);
  const deadline=BigInt(decodeV3ExactInputSingle(p.tx.data).deadline);
  const until=[now+60n,BigInt(manifest.validity.validUntil),deadline].reduce((a,b)=>a<b?a:b);
  assert.ok(until>now,"NO_REMAINING_VALIDITY");
  const epoch=BigInt(p.safeIdentity.issuerEpoch).toString();
  const credential=[hexFingerprint({proof:envelope,safeTxHash:p.safeTxHash}),hexFingerprint(envelope),hexFingerprint(manifest),hexFingerprint(p),hexFingerprint({uniswap:options.identity,safe:p.safeIdentity}),hexFingerprint(p.effects),p.tx.nonce,now.toString(),until.toString(),epoch,1];
  return {credential,data:abi("register(address,uint256,bytes32,uint8,(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint256,uint256,uint256,uint256,uint8))",p.tx.safe,p.tx.chainId,p.safeTxHash,1,`(${credential.join(",")})`)};
}
