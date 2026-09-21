import assert from "node:assert/strict";
import {randomUUID} from "node:crypto";
import {fingerprint} from "../../reference-kernel/src/canonicalize.mjs";
import {treasuryManifest} from "../../reference-adapters/examples/fixtures.mjs";
import {startAnvil,JsonRpcEvmEvidenceProvider,encodeV3ExactInputSingle} from "../../reference-evidence/src/provider.mjs";
import {OFFICIAL,inspectOfficialUniswapProfile} from "../../reference-evidence/src/official-uniswap-v3.mjs";
import {abi,call,createSafe,deploy,execData,nonce,send,signTransaction,transaction} from "../../official-safe/js/rpc.mjs";
import {predict,prove,safeIdentity} from "../../official-safe/js/authorization.mjs";
export async function forkFixture(){
 let url;const configured=process.env.EFFECTBIND_ETHEREUM_RPC_URL??process.env.EFFECTBIND_RPC_URL;
 for(const candidate of configured?[configured]:process.env.EFFECTBIND_ALLOW_PUBLIC_RPC==="1"?["https://eth.drpc.org","https://ethereum.publicnode.com","https://rpc.flashbots.net"]:[]){try{const r=await fetch(candidate,{method:"POST",signal:AbortSignal.timeout(10000),headers:{"content-type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"eth_getBlockByNumber",params:["0x1312d00",false]})});if((await r.json()).result?.hash==="0xd24fd73f794058a3807db926d8898c6481e902b7edb91ce0d479d6760f276183"){url=candidate;break;}}catch{}}
 assert.ok(url,"ARCHIVE_RPC_UNAVAILABLE");const anvil=await startAnvil({chainId:1,fork:{url,block:"20000000"}});await anvil.ready;
 const p=new JsonRpcEvmEvidenceProvider({rpcUrl:anvil.url});await p.rpc("anvil_setBlockTimestampInterval",[1]);
 const identity=await inspectOfficialUniswapProfile(p,"0x1312d00");const [actor,second,authorizer,other]=await p.rpc("eth_accounts");const owners=[actor,second];
 const singleton=await deploy(p,actor,"Safe"),factory=await deploy(p,actor,"SafeProxyFactory");let salt=100;
 const execute=async tx=>send(p,actor,tx.safe,execData(tx,await signTransaction(p,tx,owners)));
 async function prepare(scope){
 const safe=await createSafe(p,actor,singleton,factory,owners,salt++);const amount="10000000000000000";
 assert.equal((await send(p,actor,safe,"0x","1000000000000000000")).status,"0x1");
 assert.equal((await execute(transaction(safe,await nonce(p,safe),OFFICIAL.weth,"0xd0e30db0",amount))).status,"0x1");
 assert.equal((await execute(transaction(safe,await nonce(p,safe),OFFICIAL.weth,abi("approve(address,uint256)",OFFICIAL.router,amount)))).status,"0x1");
 const guard=await deploy(p,actor,"EffectBindGuard",abi("constructor(address,address)",safe,authorizer).slice(10));
 assert.equal((await execute(transaction(safe,await nonce(p,safe),safe,abi("setGuard(address)",guard)))).status,"0x1");
 const timestamp=(await p.block()).timestamp,token=address=>({assetType:"TOKEN",address}),accountScope={type:"AUTHORIZING_SUBJECT"};
 const manifest={...treasuryManifest(),authorizationId:`auth.service.${scope}`,chainScope:{type:"EVM_CHAIN_ID",chainId:1},subject:safe,rootTargetScope:{mode:"ONLY",targets:[OFFICIAL.router]},recipientScope:{mode:"ONLY",recipients:[safe]},assetOutflowScope:{mode:"CLOSED",accountScope,allowedAssets:[token(OFFICIAL.weth)]},approvalPolicy:{mode:"CLOSED_SET",approvals:[{owner:safe,asset:token(OFFICIAL.weth),spender:OFFICIAL.router,maxRawAmount:amount}]},allowanceChangePolicy:{rules:[{type:"FORBID_INCREASE",owner:safe,asset:token(OFFICIAL.weth),spender:OFFICIAL.router},{type:"REQUIRE_ZERO_POST_ALLOWANCE",owner:safe,asset:token(OFFICIAL.weth),spender:OFFICIAL.router}]},constraints:[{type:"MAX_ASSET_OUTFLOW",accountScope,asset:token(OFFICIAL.weth),rawAmount:amount},{type:"MIN_ASSET_INFLOW",accountScope,asset:token(OFFICIAL.usdc),rawAmount:"1"}],validity:{validAfter:timestamp,validUntil:(BigInt(timestamp)+10000n).toString()}};
 const registry={registryType:"xguard-semantic-profile-registry-v0.1",registryVersion:"0.1.0",entries:[{chainId:1,target:OFFICIAL.router,runtimeCodeHash:identity.router.codeHash,profile:"SWAP_EXACT_IN_V01",adapterId:"org.xguard.profile.swap-exact-in-v3",adapterVersion:"0.1.0",assurance:"REFERENCE_PINNED_EXACT",coverage:"COMPLETE"}]};
 const cfg={rpcUrl:anvil.url,actor,guard,identity,trustedSafeIdentity:await safeIdentity(p,safe,guard),manifestFingerprint:fingerprint(manifest),registryFingerprint:fingerprint(registry)};
 return {scope,safe,guard,manifest,registry,cfg,amount};
 }
 async function request(f,keyId,privateKey){
 f.cfg.trustedSafeIdentity=await safeIdentity(p,f.safe,f.guard);
 const now=(await p.block()).timestamp;const data=encodeV3ExactInputSingle({tokenIn:OFFICIAL.weth,tokenOut:OFFICIAL.usdc,fee:"500",recipient:f.safe,deadline:(BigInt(now)+1000n).toString(),amountIn:f.amount,amountOutMinimum:"1"});
 const tx=transaction(f.safe,await nonce(p,f.safe),OFFICIAL.router,data),signatures=await signTransaction(p,tx,owners);
 const prediction=await predict({...f.cfg,provider:p,tx,signatures});const proof=prove(prediction,f.manifest,f.registry,identity,{issuerId:keyId,privateKey});
 return {version:1,requestId:randomUUID(),scope:f.scope,tx,signatures,proof,validUntil:(BigInt(now)+60n).toString()};
 }
 async function refill(f){assert.equal((await execute(transaction(f.safe,await nonce(p,f.safe),f.safe,abi("setGuard(address)",`0x${"0".repeat(40)}`)))).status,"0x1");assert.equal((await execute(transaction(f.safe,await nonce(p,f.safe),OFFICIAL.weth,"0xd0e30db0",f.amount))).status,"0x1");assert.equal((await execute(transaction(f.safe,await nonce(p,f.safe),OFFICIAL.weth,abi("approve(address,uint256)",OFFICIAL.router,f.amount)))).status,"0x1");assert.equal((await execute(transaction(f.safe,await nonce(p,f.safe),f.safe,abi("setGuard(address)",f.guard)))).status,"0x1");}
 return {anvil,p,identity,actor,authorizer,other,owners,prepare,request,execute,refill};
}
