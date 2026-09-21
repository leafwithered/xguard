// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.24;

import {EffectBindGuard, Safe, SafeProxyFactory, Enum} from "../src/EffectBindGuard.sol";

contract AuditTarget {
    uint256 public calls;
    function hit() external { ++calls; }
}

contract EffectBindStatefulHandler {
    Safe public safe;
    EffectBindGuard public guard;
    AuditTarget public target;
    bool public configured;
    uint256 public sequence;
    uint256 public unauthorizedExecutions;
    uint256 public doubleConsumptions;
    uint256 public terminalReactivations;
    uint256 public nonceRollbackViolations;
    uint256 public recoveryBypasses;

    struct Tx { address to; uint256 value; bytes data; Enum.Operation op; uint256 gas; uint256 base; uint256 price; address token; address payable refund; }

    function configure(Safe safe_,EffectBindGuard guard_,AuditTarget target_) external {
        require(!configured); safe=safe_; guard=guard_; target=target_; configured=true;
    }
    function _sig() internal view returns(bytes memory) { return abi.encodePacked(bytes32(uint256(uint160(address(this)))),bytes32(0),uint8(1)); }
    function _hash(Tx memory t,uint256 nonce_) internal view returns(bytes32) { return safe.getTransactionHash(t.to,t.value,t.data,t.op,t.gas,t.base,t.price,t.token,t.refund,nonce_); }
    function _exec(Tx memory t) internal returns(bool) {
        (bool ok,bytes memory result)=address(safe).call(abi.encodeCall(Safe.execTransaction,(t.to,t.value,t.data,t.op,t.gas,t.base,t.price,t.token,t.refund,_sig())));
        return ok && result.length==32 && abi.decode(result,(bool));
    }
    function _normal() internal view returns(Tx memory t) { t.to=address(target);t.data=abi.encodeCall(AuditTarget.hit,()); }
    function _credential(bytes32 h,uint256 nonce_,bytes32 id) internal view returns(EffectBindGuard.Credential memory c) {
        if(id==0)id=bytes32(uint256(1));
        c=EffectBindGuard.Credential(id,h,h,h,h,h,nonce_,block.timestamp,block.timestamp+1000,guard.issuerEpoch(),EffectBindGuard.Status.AUTHORIZED);
    }
    function _register(Tx memory t,uint256 nonce_,bytes32 id) internal returns(bytes32 h) {
        h=_hash(t,nonce_);guard.register(address(safe),block.chainid,h,1,_credential(h,nonce_,id));
    }
    function install() external { require(configured);Tx memory t;t.to=address(safe);t.data=abi.encodeWithSignature("setGuard(address)",address(guard));require(_exec(t)); }

    function unauthorized(uint256) external {
        Tx memory t=_normal();uint256 beforeCalls=target.calls();uint256 beforeNonce=safe.nonce();bool ok=_exec(t);
        if(ok||target.calls()!=beforeCalls)++unauthorizedExecutions;
        if(safe.nonce()!=beforeNonce)++nonceRollbackViolations;
    }
    function authorizeAndExecute(uint256 seed) external {
        Tx memory t=_normal();uint256 n=safe.nonce();bytes32 h=_register(t,n,keccak256(abi.encode(seed,sequence++)));
        uint256 beforeCalls=target.calls();bool ok=_exec(t);if(!ok||target.calls()!=beforeCalls+1)++unauthorizedExecutions;
        EffectBindGuard.Status finalStatus=guard.status(h);if(finalStatus!=EffectBindGuard.Status.FINALIZED_SUCCESS)++terminalReactivations;
        uint256 afterCalls=target.calls();if(_exec(t)||target.calls()!=afterCalls)++doubleConsumptions;
        if(guard.status(h)!=finalStatus)++terminalReactivations;
    }
    function revokeThenExecute(uint256 seed) external {
        Tx memory t=_normal();uint256 n=safe.nonce();bytes32 h=_register(t,n,keccak256(abi.encode("revoke",seed,sequence++)));guard.revoke(h);
        uint256 beforeCalls=target.calls();uint256 beforeNonce=safe.nonce();if(_exec(t)||target.calls()!=beforeCalls)++unauthorizedExecutions;
        if(safe.nonce()!=beforeNonce)++nonceRollbackViolations;if(guard.status(h)!=EffectBindGuard.Status.REVOKED)++terminalReactivations;
    }
    function mutatedRecovery(uint256 seed) external {
        Tx memory t;t.to=address(safe);t.data=abi.encodeWithSignature("setGuard(address)",address(0));
        uint256 mode=seed%6;if(mode==0)t.to=address(target);if(mode==1)t.value=1;if(mode==2)t.op=Enum.Operation.DelegateCall;if(mode==3)t.data=abi.encodeWithSignature("setGuard(address)",address(uint160(seed|1)));if(mode==4)t.data=abi.encodePacked(t.data,bytes1(0));if(mode==5)t.price=1;
        uint256 beforeNonce=safe.nonce();if(_exec(t)||address(safe).code.length==0)++recoveryBypasses;
        if(safe.nonce()!=beforeNonce)++nonceRollbackViolations;
    }
}

contract EffectBindSecurityInvariantTest {
    struct FuzzSelector { address addr; bytes4[] selectors; }
    struct FuzzArtifactSelector { string artifact; bytes4[] selectors; }
    struct FuzzInterface { address addr; string[] artifacts; }
    EffectBindStatefulHandler handler;
    address[] private auditTargets;
    function setUp() public {
        handler=new EffectBindStatefulHandler();Safe singleton=new Safe();SafeProxyFactory factory=new SafeProxyFactory();
        address[] memory owners=new address[](1);owners[0]=address(handler);
        bytes memory setup=abi.encodeCall(Safe.setup,(owners,1,address(0),bytes(""),address(0),address(0),0,payable(address(0))));
        Safe safe=Safe(payable(address(factory.createProxyWithNonce(address(singleton),setup,777))));AuditTarget target=new AuditTarget();EffectBindGuard guard=new EffectBindGuard(safe,address(handler));
        handler.configure(safe,guard,target);handler.install();auditTargets.push(address(handler));
    }
    function targetContracts() external view returns(address[] memory) { return auditTargets; }
    function targetArtifactSelectors() external pure returns(FuzzArtifactSelector[] memory values) { return values; }
    function targetArtifacts() external pure returns(string[] memory values) { return values; }
    function excludeArtifacts() external pure returns(string[] memory values) { return values; }
    function targetSenders() external pure returns(address[] memory values) { return values; }
    function excludeSenders() external pure returns(address[] memory values) { return values; }
    function excludeContracts() external pure returns(address[] memory values) { return values; }
    function targetInterfaces() external pure returns(FuzzInterface[] memory values) { return values; }
    function targetSelectors() external pure returns(FuzzSelector[] memory values) { return values; }
    function excludeSelectors() external pure returns(FuzzSelector[] memory values) { return values; }
    function invariant_unauthorizedInnerExecutionCountIsZero() public view { require(handler.unauthorizedExecutions()==0); }
    function invariant_doubleCredentialConsumptionCountIsZero() public view { require(handler.doubleConsumptions()==0); }
    function invariant_terminalCredentialCannotReactivate() public view { require(handler.terminalReactivations()==0); }
    function invariant_guardRejectionRestoresNonce() public view { require(handler.nonceRollbackViolations()==0); }
    function invariant_recoveryBypassCountIsZero() public view { require(handler.recoveryBypasses()==0); }
}
