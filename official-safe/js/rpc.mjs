import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolveTool } from "../../scripts/foundry-tools.mjs";
export const ZERO = `0x${"0".repeat(40)}`;
const cast = resolveTool("cast");
export const abi = (sig,...args) => execFileSync(cast,["calldata",sig,...args.map(String)],{encoding:"utf8",windowsHide:true}).trim().toLowerCase();
export const artifact = name => JSON.parse(readFileSync(new URL(`../out/${name}.sol/${name}.json`,import.meta.url),"utf8"));
export const args = t => [t.to,t.value,t.data,t.operation,t.safeTxGas,t.baseGas,t.gasPrice,t.gasToken,t.refundReceiver];
export const transaction = (safe,nonce,to,data,value="0") => ({safe,chainId:1,nonce:String(nonce),to,data,value,operation:0,safeTxGas:"0",baseGas:"0",gasPrice:"0",gasToken:ZERO,refundReceiver:ZERO});
export const hashData = t => abi("getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)",...args(t),t.nonce);
export const execData = (t,sigs) => abi("execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",...args(t),sigs);
export async function call(p,to,data,tag="latest") { return p.rpc("eth_call",[{to,data},tag]); }
export async function txHash(p,t) { return call(p,t.safe,hashData(t)); }
export async function send(p,from,to,data,value="0") {
  const request={from,data,value:`0x${BigInt(value).toString(16)}`,gas:"0xb71b00"}; if(to) request.to=to;
  const hash=await p.rpc("eth_sendTransaction",[request]);
  for(let i=0;i<200;i++){const r=await p.rpc("eth_getTransactionReceipt",[hash]);if(r)return r;await new Promise(r=>setTimeout(r,25));}
  throw new Error("RECEIPT_TIMEOUT");
}
export async function deploy(p,actor,name,constructor="") {
  const r=await send(p,actor,null,artifact(name).bytecode.object+constructor);
  if(r.status!=="0x1")throw new Error(`DEPLOY_FAILED:${name}`); return r.contractAddress;
}
export async function signTransaction(p,t,owners) {
  const fields=[["to","address"],["value","uint256"],["data","bytes"],["operation","uint8"],["safeTxGas","uint256"],["baseGas","uint256"],["gasPrice","uint256"],["gasToken","address"],["refundReceiver","address"],["nonce","uint256"]];
  const typed={types:{EIP712Domain:[{name:"chainId",type:"uint256"},{name:"verifyingContract",type:"address"}],SafeTx:fields.map(([name,type])=>({name,type}))},primaryType:"SafeTx",domain:{chainId:t.chainId,verifyingContract:t.safe},message:Object.fromEntries(fields.map(([name])=>[name,t[name]]))};
  const sigs=[];for(const owner of [...owners].sort())sigs.push((await p.rpc("eth_signTypedData_v4",[owner,JSON.stringify(typed)])).slice(2)); return `0x${sigs.join("")}`;
}
export async function createSafe(p,actor,singleton,factory,owners,salt) {
  const setup=abi("setup(address[],uint256,address,bytes,address,address,uint256,address)",`[${owners.join(",")}]`,2,ZERO,"0x",ZERO,ZERO,0,ZERO);
  const data=abi("createProxyWithNonce(address,bytes,uint256)",singleton,setup,salt);
  const predicted=`0x${(await call(p,factory,data)).slice(-40)}`;
  const r=await send(p,actor,factory,data);if(r.status!=="0x1")throw new Error("CREATE_SAFE_FAILED");return predicted;
}
export const nonce=async(p,safe)=>BigInt(await call(p,safe,abi("nonce()"))).toString();
export function flatten(trace,out=[]) { out.push(trace);for(const c of trace.calls??[])flatten(c,out);return out; }
