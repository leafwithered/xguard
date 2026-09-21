// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.24;
import {EffectBindGuard, Safe, SafeProxyFactory, Enum} from "../src/EffectBindGuard.sol";

interface Vm {
    function addr(uint256) external returns(address);
    function sign(uint256,bytes32) external returns(uint8,bytes32,bytes32);
    function warp(uint256) external;
    function chainId(uint256) external;
    function prank(address) external;
}
contract Target {
    uint256 public count;
    function hit() external { ++count; }
    function fail() external pure { revert("INNER"); }
    function reenter(address safe, bytes calldata payload) external {
        (bool ok,) = safe.call(payload); require(!ok,"REENTERED"); ++count;
    }
}
contract OfficialSafeTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    Safe safe;
    EffectBindGuard guard;
    Target target;
    uint256 constant KEY_A = 123;
    uint256 constant KEY_B = 456;
    struct Tx { address to; uint256 value; bytes data; Enum.Operation op; uint256 gas; uint256 base; uint256 price; address token; address payable refund; uint256 nonce; }
    function setUp() public {
        Safe singleton = new Safe(); SafeProxyFactory factory = new SafeProxyFactory();
        address[] memory owners = new address[](2); owners[0]=vm.addr(KEY_A); owners[1]=vm.addr(KEY_B);
        bytes memory setup = abi.encodeCall(Safe.setup,(owners,2,address(0),bytes(""),address(0),address(0),0,payable(address(0))));
        safe = Safe(payable(address(factory.createProxyWithNonce(address(singleton),setup,1))));
        target = new Target(); guard = new EffectBindGuard(safe,address(this));
        Tx memory install = txFor(address(safe),abi.encodeWithSignature("setGuard(address)",address(guard)));
        require(execute(install,signatures(hash(install))),"INSTALL");
    }
    function txFor(address to,bytes memory data) internal view returns(Tx memory t) { t.to=to; t.data=data; t.nonce=safe.nonce(); }
    function normal() internal view returns(Tx memory) { return txFor(address(target),abi.encodeCall(Target.hit,())); }
    function hash(Tx memory t) internal view returns(bytes32) { return safe.getTransactionHash(t.to,t.value,t.data,t.op,t.gas,t.base,t.price,t.token,t.refund,t.nonce); }
    function signatures(bytes32 h) internal returns(bytes memory) {
        (uint8 va,bytes32 ra,bytes32 sa)=vm.sign(KEY_A,h); (uint8 vb,bytes32 rb,bytes32 sb)=vm.sign(KEY_B,h);
        return vm.addr(KEY_A)<vm.addr(KEY_B) ? abi.encodePacked(ra,sa,va,rb,sb,vb) : abi.encodePacked(rb,sb,vb,ra,sa,va);
    }
    function payload(Tx memory t,bytes memory sig) internal pure returns(bytes memory) { return abi.encodeCall(Safe.execTransaction,(t.to,t.value,t.data,t.op,t.gas,t.base,t.price,t.token,t.refund,sig)); }
    function execute(Tx memory t,bytes memory sig) internal returns(bool) { (bool ok,)=address(safe).call(payload(t,sig)); return ok; }
    function credential(Tx memory t) internal view returns(EffectBindGuard.Credential memory c) {
        bytes32 h=hash(t); c=EffectBindGuard.Credential(h,h,h,h,h,h,t.nonce,block.timestamp,block.timestamp+100,guard.issuerEpoch(),EffectBindGuard.Status.AUTHORIZED);
    }
    function authorize(Tx memory t) internal { guard.register(address(safe),block.chainid,hash(t),1,credential(t)); }
    function blocked(Tx memory t,bytes memory sig) internal { uint256 n=safe.nonce(); uint256 count=target.count(); require(!execute(t,sig),"FALSE_EXECUTE"); require(safe.nonce()==n && target.count()==count && guard.pending()==0,"ROLLBACK"); }
    function testOfficialVersionAndThreshold() public view { require(keccak256(bytes(safe.VERSION()))==keccak256("1.5.0") && safe.getThreshold()==2,"IDENTITY"); }
    function testPositiveNonceConsumptionAndReplay() public { Tx memory t=normal(); authorize(t); bytes32 h=hash(t); require(execute(t,signatures(h)),"EXEC"); require(safe.nonce()==t.nonce+1 && target.count()==1 && guard.status(h)==EffectBindGuard.Status.FINALIZED_SUCCESS && guard.pending()==0,"FINAL"); blocked(t,signatures(h)); t.nonce=safe.nonce(); blocked(t,signatures(hash(t))); }
    function testMissingCredential() public { Tx memory t=normal(); blocked(t,signatures(hash(t))); }
    function testOneSignature() public { Tx memory t=normal(); authorize(t); bytes memory sig=signatures(hash(t)); assembly { mstore(sig,65) } blocked(t,sig); }
    function testCorruptSignature() public { Tx memory t=normal(); authorize(t); bytes memory sig=signatures(hash(t)); sig[0]=bytes1(uint8(sig[0])^1); blocked(t,sig); }
    function testWrongSignatureOrder() public { Tx memory t=normal(); authorize(t); bytes memory sig=signatures(hash(t)); for(uint i;i<65;++i) { bytes1 b=sig[i]; sig[i]=sig[i+65]; sig[i+65]=b; } blocked(t,sig); }
    function testWrongSigner() public { Tx memory t=normal(); authorize(t); (uint8 v,bytes32 r,bytes32 s)=vm.sign(789,hash(t)); blocked(t,abi.encodePacked(r,s,v,r,s,v)); }
    function testTenSafeTransactionMutations() public { Tx memory t=normal(); authorize(t); for(uint i;i<10;++i) { Tx memory m=normal(); if(i==0)m.to=address(7); if(i==1)m.value=1; if(i==2)m.data=hex"deadbeef"; if(i==3)m.op=Enum.Operation.DelegateCall; if(i==4)m.gas=1; if(i==5)m.base=1; if(i==6)m.price=1; if(i==7)m.token=address(8); if(i==8)m.refund=payable(address(9)); if(i==9)m.nonce++; require(hash(m)!=hash(t),"HASH"); blocked(m,signatures(hash(m))); } }
    function testExpired() public { Tx memory t=normal(); authorize(t); vm.warp(block.timestamp+101); blocked(t,signatures(hash(t))); }
    function testNotYetValid() public { Tx memory t=normal(); EffectBindGuard.Credential memory c=credential(t); c.validAfter+=10; guard.register(address(safe),block.chainid,hash(t),1,c); blocked(t,signatures(hash(t))); }
    function testNonceMismatchInCredential() public { Tx memory t=normal(); EffectBindGuard.Credential memory c=credential(t); c.nonce++; guard.register(address(safe),block.chainid,hash(t),1,c); blocked(t,signatures(hash(t))); }
    function testRevoked() public { Tx memory t=normal(); authorize(t); guard.revoke(hash(t)); blocked(t,signatures(hash(t))); }
    function testWrongChainAtExecution() public { Tx memory t=normal(); authorize(t); vm.chainId(block.chainid+1); blocked(t,signatures(hash(t))); }
    function testRegistrationGuards() public { Tx memory t=normal(); EffectBindGuard.Credential memory c=credential(t); (bool ok,)=address(guard).call(abi.encodeCall(guard.register,(address(7),block.chainid,hash(t),1,c))); require(!ok); (ok,)=address(guard).call(abi.encodeCall(guard.register,(address(safe),block.chainid+1,hash(t),1,c))); require(!ok); for(uint8 d=0;d<4;++d) if(d!=1) { (ok,)=address(guard).call(abi.encodeCall(guard.register,(address(safe),block.chainid,hash(t),d,c))); require(!ok); } bytes memory unauthorized=abi.encodeCall(guard.register,(address(safe),block.chainid,hash(t),1,c)); vm.prank(address(7)); (ok,)=address(guard).call(unauthorized); require(!ok); }
    function testWrongIssuerEpochRegistrationRejected() public { Tx memory t=normal(); EffectBindGuard.Credential memory c=credential(t); c.issuerEpoch++; (bool ok,)=address(guard).call(abi.encodeCall(guard.register,(address(safe),block.chainid,hash(t),1,c))); require(!ok,"EPOCH_ACCEPTED"); }
    function testOperationCannotBeAuthorized() public { Tx memory t=normal();t.op=Enum.Operation.DelegateCall;t.nonce=safe.nonce()-1;authorize(t);vm.prank(address(safe));(bool ok,)=address(guard).call(abi.encodeCall(guard.checkTransaction,(t.to,t.value,t.data,t.op,t.gas,t.base,t.price,t.token,t.refund,bytes(""),address(0))));require(!ok,"OPERATION_ACCEPTED"); }
    function testIssuerReplacementInvalidatesOutstanding() public { Tx memory t=normal(); authorize(t); Tx memory recover=txFor(address(safe),abi.encodeWithSignature("setGuard(address)",address(0))); require(execute(recover,signatures(hash(recover)))); Tx memory rotate=txFor(address(guard),abi.encodeCall(guard.replaceAuthorizer,(address(7)))); require(execute(rotate,signatures(hash(rotate)))); require(guard.issuerEpoch()==2 && guard.authorizer()==address(7)); (bool ok,)=address(guard).call(abi.encodeCall(guard.register,(address(safe),block.chainid,hash(t),1,credential(t)))); require(!ok); Tx memory install=txFor(address(safe),abi.encodeWithSignature("setGuard(address)",address(guard))); require(execute(install,signatures(hash(install)))); blocked(t,signatures(hash(t))); }
    function testInnerFailureFinalizedWithoutReplay() public { Tx memory t=txFor(address(target),abi.encodeCall(Target.fail,())); t.gas=100000; authorize(t); require(execute(t,signatures(hash(t)))); require(guard.status(hash(t))==EffectBindGuard.Status.FINALIZED_FAILURE && guard.pending()==0 && safe.nonce()==t.nonce+1); t.nonce++; blocked(t,signatures(hash(t))); }
    function testOuterRollbackRestoresCredential() public { Tx memory t=txFor(address(target),abi.encodeCall(Target.fail,())); authorize(t); blocked(t,signatures(hash(t))); require(guard.status(hash(t))==EffectBindGuard.Status.AUTHORIZED); }
    function testRealSignatureReentrancyBlocked() public { Tx memory nested=normal(); nested.nonce++; authorize(nested); Tx memory outer=txFor(address(target),abi.encodeCall(Target.reenter,(address(safe),payload(nested,signatures(hash(nested)))))); authorize(outer); require(execute(outer,signatures(hash(outer)))); require(target.count()==1 && safe.nonce()==outer.nonce+1 && guard.status(hash(nested))==EffectBindGuard.Status.AUTHORIZED); }
    function testRecoveryAndStillOperational() public { Tx memory t=txFor(address(safe),abi.encodeWithSignature("setGuard(address)",address(0))); require(execute(t,signatures(hash(t)))); Tx memory next=normal(); require(execute(next,signatures(hash(next))) && target.count()==1); }
    function testRecoveryStillNeedsOwners() public { Tx memory t=txFor(address(safe),abi.encodeWithSignature("setGuard(address)",address(0))); blocked(t,hex""); }
    function testAuthorityRecoveryMutationsEvenWithCredential() public { bytes[] memory data=new bytes[](9); data[0]=abi.encodeWithSignature("setGuard(address)",address(7)); data[1]=abi.encodeWithSignature("setModuleGuard(address)",address(7)); data[2]=abi.encodeWithSignature("enableModule(address)",address(7)); data[3]=abi.encodeWithSignature("disableModule(address,address)",address(1),address(7)); data[4]=abi.encodeWithSignature("changeThreshold(uint256)",1); data[5]=abi.encodePacked(abi.encodeWithSignature("setGuard(address)",address(0)),hex"00"); data[6]=abi.encodeWithSignature("addOwnerWithThreshold(address,uint256)",address(7),1); data[7]=abi.encodeWithSignature("removeOwner(address,address,uint256)",address(1),address(7),1); data[8]=abi.encodeWithSignature("swapOwner(address,address,address)",address(1),address(7),address(8)); for(uint i;i<data.length;++i) { Tx memory t=txFor(address(safe),data[i]); authorize(t); blocked(t,signatures(hash(t))); } }
    function testRecoveryWrongValueOperationTargetAndRefund() public { for(uint i;i<4;++i) { Tx memory t=txFor(address(safe),abi.encodeWithSignature("setGuard(address)",address(0))); if(i==0)t.value=1; if(i==1)t.op=Enum.Operation.DelegateCall; if(i==2)t.to=address(target); if(i==3)t.price=1; blocked(t,signatures(hash(t))); } }
    function testModuleFreeActivationAndFutureEnableBlocked() public { (address[] memory modules,address next)=safe.getModulesPaginated(address(1),1); require(modules.length==0 && next==address(1)); Tx memory t=txFor(address(safe),abi.encodeWithSignature("enableModule(address)",address(target))); authorize(t); blocked(t,signatures(hash(t))); }
    function testModulePresentRejectedAtConstruction() public { Tx memory recoveryTx=txFor(address(safe),abi.encodeWithSignature("setGuard(address)",address(0))); require(execute(recoveryTx,signatures(hash(recoveryTx)))); Tx memory enable=txFor(address(safe),abi.encodeWithSignature("enableModule(address)",address(target))); require(execute(enable,signatures(hash(enable)))); try new EffectBindGuard(safe,address(this)) { revert("MODULE_BYPASS"); } catch {} }
    function testWrongSafeCallbackAndPostBinding() public { (bool ok,)=address(guard).call(abi.encodeCall(guard.checkAfterExecution,(bytes32(uint256(1)),true))); require(!ok); vm.prank(address(safe)); (ok,)=address(guard).call(abi.encodeCall(guard.checkAfterExecution,(bytes32(uint256(1)),true))); require(!ok); }
    function testCredentialIdCannotBeReused() public { Tx memory a=normal(); authorize(a); EffectBindGuard.Credential memory c=credential(a); Tx memory b=txFor(address(target),abi.encodeCall(Target.fail,())); (bool ok,)=address(guard).call(abi.encodeCall(guard.register,(address(safe),block.chainid,hash(b),1,c))); require(!ok); }
    function testZeroProofBindingRejected() public { Tx memory t=normal(); EffectBindGuard.Credential memory c=credential(t); c.proof=0; (bool ok,)=address(guard).call(abi.encodeCall(guard.register,(address(safe),block.chainid,hash(t),1,c))); require(!ok); }
    function testModuleEnabledBetweenDeployAndInstallBlocksActivation() public {
        Tx memory r=txFor(address(safe),abi.encodeWithSignature("setGuard(address)",address(0))); require(execute(r,signatures(hash(r))));
        EffectBindGuard fresh=new EffectBindGuard(safe,address(this));
        Tx memory e=txFor(address(safe),abi.encodeWithSignature("enableModule(address)",address(target))); require(execute(e,signatures(hash(e))));
        Tx memory install=txFor(address(safe),abi.encodeWithSignature("setGuard(address)",address(fresh))); blocked(install,signatures(hash(install)));
    }
    function testFuzzMaterialSafeHashMutation(uint256 seed,address a,uint256 x,bytes32 d) public view {
        Tx memory t=normal();bytes32 original=hash(t);uint8 mode=uint8(seed%10);
        if(mode==0)t.to=a==t.to?address(uint160(uint256(uint160(a))+1)):a;
        if(mode==1)t.value=x==t.value?x+1:x;
        if(mode==2)t.data=abi.encodePacked(d);
        if(mode==3)t.op=Enum.Operation.DelegateCall;
        if(mode==4)t.gas=x==0?1:x;
        if(mode==5)t.base=x==0?1:x;
        if(mode==6)t.price=x==0?1:x;
        if(mode==7)t.token=a==address(0)?address(1):a;
        if(mode==8)t.refund=payable(a==address(0)?address(1):a);
        if(mode==9)t.nonce=x==t.nonce?x+1:x;
        require(hash(t)!=original,"HASH_ALIAS");
    }
    function testFuzzRecoveryMutationNeverBypasses(uint256 seed) public {
        Tx memory t=txFor(address(safe),abi.encodeWithSignature("setGuard(address)",address(0)));uint8 mode=uint8(seed%9);
        if(mode==0)t.to=address(target);if(mode==1)t.value=seed|1;if(mode==2)t.op=Enum.Operation.DelegateCall;
        if(mode==3)t.data=abi.encodeWithSignature("setGuard(address)",address(uint160(seed|1)));if(mode==4)t.data=abi.encodePacked(t.data,bytes1(0));
        if(mode==5)t.base=seed|1;if(mode==6)t.price=seed|1;
        if(mode==7)t.token=address(uint160(seed|1));if(mode==8)t.refund=payable(address(uint160(seed|1)));
        blocked(t,signatures(hash(t)));
    }
}
