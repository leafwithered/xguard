// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.24;

import {ITransactionGuard} from "../src/ITransactionGuard.sol";
import {XGuardExperimentalSafeGuard} from "../src/XGuardExperimentalSafeGuard.sol";
import {
    FalseLikeTarget,
    HarnessTransaction,
    ReentrantTarget,
    RevertingTarget,
    SafeExecutionHarness,
    SuccessTarget
} from "./SafeExecutionHarness.sol";

interface Vm {
    function warp(uint256 timestamp) external;
    function chainId(uint256 newChainId) external;
    function prank(address caller) external;
    function expectRevert(bytes4 revertData) external;
    function expectPartialRevert(bytes4 revertData) external;
}

contract XGuardExperimentalSafeGuardTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    SafeExecutionHarness private safe;
    XGuardExperimentalSafeGuard private guard;
    SuccessTarget private successTarget;

    function setUp() public {
        vm.warp(1_000);
        safe = new SafeExecutionHarness();
        guard = new XGuardExperimentalSafeGuard(address(safe), address(this));
        safe.installGuard(address(guard));
        successTarget = new SuccessTarget();
    }

    function testInterfaceConformanceAndOfficialInterfaceIdComposition() public view {
        bytes4 composed = ITransactionGuard.checkTransaction.selector ^ ITransactionGuard.checkAfterExecution.selector;
        _assertEqBytes4(composed, bytes4(0xe6d7a83a), "transaction guard interface selector composition");
        _assertEqBytes4(
            guard.ITRANSACTION_GUARD_INTERFACE_ID(), bytes4(0xe6d7a83a), "published transaction guard ID"
        );
        _assertTrue(guard.supportsInterface(0xe6d7a83a), "transaction guard interface unsupported");
        _assertTrue(guard.supportsInterface(0x01ffc9a7), "IERC165 unsupported");
        _assertFalse(guard.supportsInterface(0xffffffff), "random interface unexpectedly supported");
        _assertTrue(ITransactionGuard.checkTransaction.selector != bytes4(0), "checkTransaction selector missing");
        _assertTrue(ITransactionGuard.checkAfterExecution.selector != bytes4(0), "checkAfterExecution selector missing");
    }

    function testCorrectCredentialConsumesAndClearsPending() public {
        HarnessTransaction memory transaction = _successTransaction();
        uint256 transactionNonce = safe.nonce();
        bytes32 safeTxHash = _hash(transaction, transactionNonce);
        _assertStatus(safeTxHash, XGuardExperimentalSafeGuard.CredentialStatus.NONE);
        guard.authorizeCredential(_credential(safeTxHash, transactionNonce));
        _assertStatus(safeTxHash, XGuardExperimentalSafeGuard.CredentialStatus.ACTIVE);
        (bool success, bytes32 observedHash) = safe.execute(transaction, false);
        _assertTrue(success, "target should succeed");
        _assertEq(observedHash, safeTxHash, "Safe-produced hash mismatch");
        _assertEq(safe.nonce(), transactionNonce + 1, "Safe nonce did not increment");
        _assertStatus(safeTxHash, XGuardExperimentalSafeGuard.CredentialStatus.CONSUMED);
        _assertEq(guard.pendingSafeTxHash(), bytes32(0), "pending hash not cleared");
        _assertEq(successTarget.calls(), 1, "target was not called exactly once");
    }

    function testGuardUsesPostIncrementNonceMinusOne() public {
        HarnessTransaction memory transaction = _successTransaction();
        uint256 transactionNonce = safe.nonce();
        bytes32 safeTxHash = _hash(transaction, transactionNonce);
        guard.authorizeCredential(_credential(safeTxHash, transactionNonce));
        safe.precheckOnly(transaction);
        _assertEq(safe.nonce(), transactionNonce + 1, "harness did not model pre-callback increment");
        _assertStatus(safeTxHash, XGuardExperimentalSafeGuard.CredentialStatus.CONSUMED);
        safe.postOnly(safeTxHash, true);
    }

    function testHashReturnedByHarnessMatchesHashRequestedByGuard() public {
        HarnessTransaction memory transaction = _successTransaction();
        bytes32 expected = _hash(transaction, safe.nonce());
        guard.authorizeCredential(_credential(expected, safe.nonce()));
        (, bytes32 observed) = safe.execute(transaction, false);
        _assertEq(observed, expected, "Guard and harness transaction identity diverged");
    }

    function testOnlyConfiguredSafeCanCallCheckTransaction() public {
        HarnessTransaction memory transaction = _successTransaction();
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.UnauthorizedSafeCaller.selector);
        guard.checkTransaction(
            transaction.to,
            transaction.value,
            transaction.data,
            transaction.operation,
            transaction.safeTxGas,
            transaction.baseGas,
            transaction.gasPrice,
            transaction.gasToken,
            transaction.refundReceiver,
            "",
            address(this)
        );
    }

    function testOnlyConfiguredSafeCanCallAfterExecution() public {
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.UnauthorizedSafeCaller.selector);
        guard.checkAfterExecution(bytes32(uint256(1)), true);
    }

    function testDelegatecallIsRejected() public {
        HarnessTransaction memory transaction = _successTransaction();
        transaction.operation = 1;
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.UnsupportedOperation.selector);
        safe.execute(transaction, false);
    }

    function testWrongCalldataCannotReuseCredential() public {
        HarnessTransaction memory transaction = _successTransaction();
        _authorize(transaction);
        transaction.data = abi.encodeCall(successTarget.run, ());
        transaction.data = bytes.concat(transaction.data, hex"00");
        _expectExecutionBlocked(transaction);
    }

    function testWrongTargetCannotReuseCredential() public {
        HarnessTransaction memory transaction = _successTransaction();
        _authorize(transaction);
        transaction.to = address(new SuccessTarget());
        _expectExecutionBlocked(transaction);
    }

    function testWrongValueCannotReuseCredential() public {
        HarnessTransaction memory transaction = _successTransaction();
        _authorize(transaction);
        transaction.value = 1;
        _expectExecutionBlocked(transaction);
    }

    function testChangedGasAndRefundFieldsCannotReuseCredential() public {
        HarnessTransaction memory baseline = _successTransaction();
        _authorize(baseline);

        HarnessTransaction memory changed = baseline;
        changed.safeTxGas += 1;
        _expectExecutionBlocked(changed);
        changed = baseline;
        changed.baseGas += 1;
        _expectExecutionBlocked(changed);
        changed = baseline;
        changed.gasPrice += 1;
        _expectExecutionBlocked(changed);
        changed = baseline;
        changed.gasToken = address(0x1234);
        _expectExecutionBlocked(changed);
        changed = baseline;
        changed.refundReceiver = payable(address(0x5678));
        _expectExecutionBlocked(changed);
    }

    function testCredentialNonceMustEqualSafeTransactionNonce() public {
        HarnessTransaction memory transaction = _successTransaction();
        uint256 transactionNonce = safe.nonce();
        bytes32 safeTxHash = _hash(transaction, transactionNonce);
        guard.authorizeCredential(_credential(safeTxHash, transactionNonce + 1));
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.CredentialNonceMismatch.selector);
        safe.execute(transaction, false);
    }

    function testSecondSafeCannotUseGuard() public {
        SafeExecutionHarness otherSafe = new SafeExecutionHarness();
        otherSafe.installGuard(address(guard));
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.UnauthorizedSafeCaller.selector);
        otherSafe.execute(_successTransaction(), false);
    }

    function testFutureCredentialIsBlocked() public {
        HarnessTransaction memory transaction = _successTransaction();
        uint256 transactionNonce = safe.nonce();
        bytes32 safeTxHash = _hash(transaction, transactionNonce);
        XGuardExperimentalSafeGuard.RuntimeCredentialInput memory input = _credential(safeTxHash, transactionNonce);
        input.validAfter = block.timestamp + 1;
        input.validUntil = block.timestamp + 10;
        guard.authorizeCredential(input);
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.CredentialNotYetValid.selector);
        safe.execute(transaction, false);
    }

    function testExpiredCredentialIsBlocked() public {
        HarnessTransaction memory transaction = _successTransaction();
        uint256 transactionNonce = safe.nonce();
        bytes32 safeTxHash = _hash(transaction, transactionNonce);
        XGuardExperimentalSafeGuard.RuntimeCredentialInput memory input = _credential(safeTxHash, transactionNonce);
        input.validAfter = block.timestamp - 10;
        input.validUntil = block.timestamp - 1;
        guard.authorizeCredential(input);
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.CredentialExpired.selector);
        safe.execute(transaction, false);
    }

    function testRevokedCredentialCannotExecuteOrReactivate() public {
        HarnessTransaction memory transaction = _successTransaction();
        (bytes32 safeTxHash,) = _authorize(transaction);
        guard.revokeCredential(safeTxHash);
        _assertStatus(safeTxHash, XGuardExperimentalSafeGuard.CredentialStatus.REVOKED);
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.CredentialNotActive.selector);
        safe.execute(transaction, false);
        uint256 revokedNonce = safe.nonce();
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.CredentialAlreadyExists.selector);
        guard.authorizeCredential(_credential(safeTxHash, revokedNonce));
    }

    function testConsumedCredentialCannotReplayOrReactivate() public {
        HarnessTransaction memory transaction = _successTransaction();
        (bytes32 safeTxHash,) = _authorize(transaction);
        safe.precheckOnly(transaction);
        safe.postOnly(safeTxHash, true);
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.CredentialNotActive.selector);
        safe.checkWithoutIncrement(transaction);
        uint256 consumedNonce = safe.nonce() - 1;
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.CredentialAlreadyExists.selector);
        guard.authorizeCredential(_credential(safeTxHash, consumedNonce));
    }

    function testOnlyRuntimeAuthorizerCanRegisterAndRevoke() public {
        HarnessTransaction memory transaction = _successTransaction();
        bytes32 safeTxHash = _hash(transaction, safe.nonce());
        XGuardExperimentalSafeGuard.RuntimeCredentialInput memory input = _credential(safeTxHash, safe.nonce());
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.UnauthorizedRuntimeAuthorizer.selector);
        vm.prank(address(0xBEEF));
        guard.authorizeCredential(input);
        guard.authorizeCredential(input);
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.UnauthorizedRuntimeAuthorizer.selector);
        vm.prank(address(0xBEEF));
        guard.revokeCredential(safeTxHash);
    }

    function testCredentialRegistrationConstraints() public {
        HarnessTransaction memory transaction = _successTransaction();
        bytes32 safeTxHash = _hash(transaction, safe.nonce());
        XGuardExperimentalSafeGuard.RuntimeCredentialInput memory input = _credential(safeTxHash, safe.nonce());

        input.safeAddress = address(0xBAD);
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.InvalidCredentialSafe.selector);
        guard.authorizeCredential(input);
        input = _credential(safeTxHash, safe.nonce());
        input.chainId = block.chainid + 1;
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.InvalidCredentialChain.selector);
        guard.authorizeCredential(input);
        input = _credential(bytes32(0), safe.nonce());
        vm.expectRevert(XGuardExperimentalSafeGuard.ZeroSafeTxHash.selector);
        guard.authorizeCredential(input);
        input = _credential(safeTxHash, safe.nonce());
        input.validAfter = 2_000;
        input.validUntil = 1_999;
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.InvalidValidity.selector);
        guard.authorizeCredential(input);
        input = _credential(safeTxHash, safe.nonce());
        guard.authorizeCredential(input);
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.CredentialAlreadyExists.selector);
        guard.authorizeCredential(input);
    }

    function testChainBindingChangesSafeProducedHashAndRegistrationRejectsMismatch() public {
        HarnessTransaction memory transaction = _successTransaction();
        bytes32 originalHash = _hash(transaction, safe.nonce());
        uint256 originalChain = block.chainid;
        vm.chainId(originalChain + 1);
        bytes32 changedHash = _hash(transaction, safe.nonce());
        _assertTrue(changedHash != originalHash, "harness hash did not bind chain");
        XGuardExperimentalSafeGuard.RuntimeCredentialInput memory input = _credential(changedHash, safe.nonce());
        input.chainId = block.chainid - 1;
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.InvalidCredentialChain.selector);
        guard.authorizeCredential(input);
    }

    function testReentrantSafeExecutionIsBlockedWhileOuterExecutionCompletes() public {
        ReentrantTarget target = new ReentrantTarget(safe);
        HarnessTransaction memory transaction = _transaction(address(target), abi.encodeCall(target.attack, ()));
        (bytes32 safeTxHash,) = _authorize(transaction);
        (bool success,) = safe.execute(transaction, false);
        _assertTrue(success, "outer target should catch blocked reentry");
        _assertTrue(target.reentryBlocked(), "nested Safe execution was not blocked");
        _assertStatus(safeTxHash, XGuardExperimentalSafeGuard.CredentialStatus.CONSUMED);
        _assertEq(guard.pendingSafeTxHash(), bytes32(0), "outer post callback did not clear pending");
    }

    function testPostCallbackMustMatchPendingHash() public {
        HarnessTransaction memory transaction = _successTransaction();
        (bytes32 safeTxHash,) = _authorize(transaction);
        safe.precheckOnly(transaction);
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.PostExecutionHashMismatch.selector);
        safe.postOnly(bytes32(uint256(safeTxHash) ^ 1), true);
        _assertEq(guard.pendingSafeTxHash(), safeTxHash, "mismatched callback cleared pending");
        safe.postOnly(safeTxHash, true);
        _assertEq(guard.pendingSafeTxHash(), bytes32(0), "matching callback did not clear pending");
    }

    function testPostCallbackRequiresPendingTransaction() public {
        vm.expectRevert(XGuardExperimentalSafeGuard.MissingPendingExecution.selector);
        safe.postOnly(bytes32(uint256(1)), true);
    }

    function testInnerTargetFailureLeavesCredentialConsumedWhenOuterCompletes() public {
        RevertingTarget target = new RevertingTarget();
        HarnessTransaction memory transaction = _transaction(address(target), abi.encodeCall(target.run, ()));
        (bytes32 safeTxHash,) = _authorize(transaction);
        (bool success,) = safe.execute(transaction, false);
        _assertFalse(success, "reverting target unexpectedly succeeded");
        _assertStatus(safeTxHash, XGuardExperimentalSafeGuard.CredentialStatus.CONSUMED);
        _assertEq(guard.pendingSafeTxHash(), bytes32(0), "failure post callback did not clear pending");
    }

    function testFalseLikeReturnIsEvmCallSuccessNotSemanticPostcondition() public {
        FalseLikeTarget target = new FalseLikeTarget();
        HarnessTransaction memory transaction = _transaction(address(target), abi.encodeCall(target.run, ()));
        (bytes32 safeTxHash,) = _authorize(transaction);
        (bool success,) = safe.execute(transaction, false);
        _assertTrue(success, "non-reverting false-like return is an EVM call success");
        _assertStatus(safeTxHash, XGuardExperimentalSafeGuard.CredentialStatus.CONSUMED);
    }

    function testOuterRevertRollsBackNonceCredentialAndPendingState() public {
        RevertingTarget target = new RevertingTarget();
        HarnessTransaction memory transaction = _transaction(address(target), abi.encodeCall(target.run, ()));
        (bytes32 safeTxHash, uint256 nonceBefore) = _authorize(transaction);
        vm.expectRevert(SafeExecutionHarness.OuterExecutionReverted.selector);
        safe.execute(transaction, true);
        _assertEq(safe.nonce(), nonceBefore, "outer revert did not roll back Safe nonce");
        _assertStatus(safeTxHash, XGuardExperimentalSafeGuard.CredentialStatus.ACTIVE);
        _assertEq(guard.pendingSafeTxHash(), bytes32(0), "outer revert did not roll back pending state");
    }

    function testExactSetGuardZeroRecoveryNeedsNoCredentialAndCompletesPostCallback() public {
        HarnessTransaction memory recovery = _recoveryTransaction(abi.encodeCall(safe.setGuard, (address(0))));
        (bool success,) = safe.execute(recovery, false);
        _assertTrue(success, "exact recovery self-call failed");
        _assertEq(safe.guard(), address(0), "recovery did not remove guard");
        _assertEq(guard.pendingSafeTxHash(), bytes32(0), "recovery post callback did not clear pending");
    }

    function testSetGuardNonzeroIsNotRecovery() public {
        _expectExecutionBlocked(_recoveryTransaction(abi.encodeCall(safe.setGuard, (address(0x1234)))));
    }

    function testSetGuardZeroWithTrailingBytesIsNotRecovery() public {
        bytes memory malformed = bytes.concat(abi.encodeCall(safe.setGuard, (address(0))), hex"00");
        _expectExecutionBlocked(_recoveryTransaction(malformed));
    }

    function testWrongSelectorIsNotRecovery() public {
        bytes memory wrong = abi.encodeWithSelector(bytes4(keccak256("setFallbackHandler(address)")), address(0));
        _expectExecutionBlocked(_recoveryTransaction(wrong));
    }

    function testRecoveryRequiresSafeSelfCall() public {
        HarnessTransaction memory recovery = _recoveryTransaction(abi.encodeCall(safe.setGuard, (address(0))));
        recovery.to = address(successTarget);
        _expectExecutionBlocked(recovery);
    }

    function testRecoveryRequiresZeroValue() public {
        HarnessTransaction memory recovery = _recoveryTransaction(abi.encodeCall(safe.setGuard, (address(0))));
        recovery.value = 1;
        _expectExecutionBlocked(recovery);
    }

    function testRecoveryRejectsDelegatecall() public {
        HarnessTransaction memory recovery = _recoveryTransaction(abi.encodeCall(safe.setGuard, (address(0))));
        recovery.operation = 1;
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.UnsupportedOperation.selector);
        safe.execute(recovery, false);
    }

    function testArbitrarySafeSelfCallIsNotRecovery() public {
        _expectExecutionBlocked(_recoveryTransaction(abi.encodeCall(safe.noOp, ())));
    }

    function testDemoExactCredentialExecutionReplayBlockAndOwnerRecovery() public {
        HarnessTransaction memory transaction = _successTransaction();
        (bytes32 safeTxHash,) = _authorize(transaction);
        (bool success,) = safe.execute(transaction, false);
        _assertTrue(success, "demo execution failed");
        _assertStatus(safeTxHash, XGuardExperimentalSafeGuard.CredentialStatus.CONSUMED);

        // Repeating the calldata at the next Safe nonce produces a different Safe hash and blocks.
        _expectExecutionBlocked(transaction);

        HarnessTransaction memory recovery = _recoveryTransaction(abi.encodeCall(safe.setGuard, (address(0))));
        (success,) = safe.execute(recovery, false);
        _assertTrue(success, "demo recovery failed");
        _assertEq(safe.guard(), address(0), "demo recovery left guard installed");
    }

    function _authorize(HarnessTransaction memory transaction) internal returns (bytes32 safeTxHash, uint256 transactionNonce) {
        transactionNonce = safe.nonce();
        safeTxHash = _hash(transaction, transactionNonce);
        guard.authorizeCredential(_credential(safeTxHash, transactionNonce));
    }

    function _credential(bytes32 safeTxHash, uint256 safeNonce)
        internal
        view
        returns (XGuardExperimentalSafeGuard.RuntimeCredentialInput memory)
    {
        return XGuardExperimentalSafeGuard.RuntimeCredentialInput({
            safeAddress: address(safe),
            chainId: block.chainid,
            safeTxHash: safeTxHash,
            safeNonce: safeNonce,
            proofFingerprint: keccak256("P0_3_PROOF_FINGERPRINT"),
            manifestFingerprint: keccak256("MANIFEST_FINGERPRINT"),
            authorizationAttestationFingerprint: keccak256("AUTHORIZATION_ATTESTATION_FINGERPRINT"),
            evidenceAttestationFingerprint: keccak256("EVIDENCE_ATTESTATION_FINGERPRINT"),
            runtimeTrustConfigFingerprint: keccak256("RUNTIME_TRUST_CONFIG_FINGERPRINT"),
            sequenceIdentifierHash: keccak256("SEQUENCE_IDENTIFIER"),
            validAfter: block.timestamp - 1,
            validUntil: block.timestamp + 100
        });
    }

    function _successTransaction() internal view returns (HarnessTransaction memory) {
        return _transaction(address(successTarget), abi.encodeCall(successTarget.run, ()));
    }

    function _transaction(address to, bytes memory data) internal pure returns (HarnessTransaction memory) {
        return HarnessTransaction({
            to: to,
            value: 0,
            data: data,
            operation: 0,
            safeTxGas: 100_000,
            baseGas: 21_000,
            gasPrice: 0,
            gasToken: address(0),
            refundReceiver: payable(address(0))
        });
    }

    function _recoveryTransaction(bytes memory data) internal view returns (HarnessTransaction memory) {
        return _transaction(address(safe), data);
    }

    function _hash(HarnessTransaction memory transaction, uint256 transactionNonce) internal view returns (bytes32) {
        return safe.transactionHash(transaction, transactionNonce);
    }

    function _expectExecutionBlocked(HarnessTransaction memory transaction) internal {
        vm.expectPartialRevert(XGuardExperimentalSafeGuard.CredentialNotActive.selector);
        safe.execute(transaction, false);
    }

    function _assertStatus(bytes32 safeTxHash, XGuardExperimentalSafeGuard.CredentialStatus expected) internal view {
        require(guard.credentialStatus(safeTxHash) == expected, "credential status mismatch");
    }

    function _assertTrue(bool value, string memory message) internal pure {
        require(value, message);
    }

    function _assertFalse(bool value, string memory message) internal pure {
        require(!value, message);
    }

    function _assertEq(bytes32 left, bytes32 right, string memory message) internal pure {
        require(left == right, message);
    }

    function _assertEqBytes4(bytes4 left, bytes4 right, string memory message) internal pure {
        require(left == right, message);
    }

    function _assertEq(address left, address right, string memory message) internal pure {
        require(left == right, message);
    }

    function _assertEq(uint256 left, uint256 right, string memory message) internal pure {
        require(left == right, message);
    }
}
