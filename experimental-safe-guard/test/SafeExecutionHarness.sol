// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.24;

import {IERC165, ITransactionGuard} from "../src/ITransactionGuard.sol";
import {IXGuardSafe} from "../src/IXGuardSafe.sol";

struct HarnessTransaction {
    address to;
    uint256 value;
    bytes data;
    uint8 operation;
    uint256 safeTxGas;
    uint256 baseGas;
    uint256 gasPrice;
    address gasToken;
    address payable refundReceiver;
}

/// @notice SAFE_CALLBACK_COMPATIBILITY_HARNESS, not official Safe source or a Safe implementation.
/// @dev It models the transaction-guard callback ordering needed by these local tests.
contract SafeExecutionHarness is IXGuardSafe {
    error GuardAlreadyInstalled();
    error GuardInterfaceUnsupported();
    error OnlySelf();
    error UnsupportedHarnessOperation(uint8 operation);
    error OuterExecutionReverted();

    uint256 public override nonce;
    address public guard;

    receive() external payable {}

    function installGuard(address guard_) external {
        if (guard != address(0)) revert GuardAlreadyInstalled();
        if (guard_ != address(0) && !IERC165(guard_).supportsInterface(0xe6d7a83a)) revert GuardInterfaceUnsupported();
        guard = guard_;
    }

    function setGuard(address guard_) external {
        if (msg.sender != address(this)) revert OnlySelf();
        if (guard_ != address(0) && !IERC165(guard_).supportsInterface(0xe6d7a83a)) revert GuardInterfaceUnsupported();
        guard = guard_;
    }

    function noOp() external {}

    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 transactionNonce
    ) external view override returns (bytes32) {
        return keccak256(
            abi.encode(
                "SAFE_CALLBACK_COMPATIBILITY_HARNESS_V01",
                address(this),
                block.chainid,
                to,
                value,
                keccak256(data),
                operation,
                safeTxGas,
                baseGas,
                gasPrice,
                gasToken,
                refundReceiver,
                transactionNonce
            )
        );
    }

    function transactionHash(HarnessTransaction calldata transaction, uint256 transactionNonce)
        external
        view
        returns (bytes32)
    {
        return this.getTransactionHash(
            transaction.to,
            transaction.value,
            transaction.data,
            transaction.operation,
            transaction.safeTxGas,
            transaction.baseGas,
            transaction.gasPrice,
            transaction.gasToken,
            transaction.refundReceiver,
            transactionNonce
        );
    }

    function execute(HarnessTransaction calldata transaction, bool revertOuterOnFailure)
        external
        payable
        returns (bool success, bytes32 safeTxHash)
    {
        address guardAtStart = guard;
        uint256 transactionNonce = nonce;
        safeTxHash = this.getTransactionHash(
            transaction.to,
            transaction.value,
            transaction.data,
            transaction.operation,
            transaction.safeTxGas,
            transaction.baseGas,
            transaction.gasPrice,
            transaction.gasToken,
            transaction.refundReceiver,
            transactionNonce
        );

        // Safe derives the transaction hash with N and increments nonce before checkTransaction.
        nonce = transactionNonce + 1;
        if (guardAtStart != address(0)) _checkTransaction(guardAtStart, transaction);

        if (transaction.operation == 0) {
            (success,) = transaction.to.call{value: transaction.value}(transaction.data);
        } else if (transaction.operation == 1) {
            (success,) = transaction.to.delegatecall(transaction.data);
        } else {
            revert UnsupportedHarnessOperation(transaction.operation);
        }

        // A Safe can retain the pre-execution guard address for its post callback even when
        // this transaction is the exact setGuard(address(0)) recovery self-call.
        if (guardAtStart != address(0)) ITransactionGuard(guardAtStart).checkAfterExecution(safeTxHash, success);
        if (!success && revertOuterOnFailure) revert OuterExecutionReverted();
    }

    function precheckOnly(HarnessTransaction calldata transaction) external returns (bytes32 safeTxHash) {
        uint256 transactionNonce = nonce;
        safeTxHash = this.getTransactionHash(
            transaction.to,
            transaction.value,
            transaction.data,
            transaction.operation,
            transaction.safeTxGas,
            transaction.baseGas,
            transaction.gasPrice,
            transaction.gasToken,
            transaction.refundReceiver,
            transactionNonce
        );
        nonce = transactionNonce + 1;
        _checkTransaction(guard, transaction);
    }

    function checkWithoutIncrement(HarnessTransaction calldata transaction) external {
        _checkTransaction(guard, transaction);
    }

    function postOnly(bytes32 safeTxHash, bool success) external {
        ITransactionGuard(guard).checkAfterExecution(safeTxHash, success);
    }

    function _checkTransaction(address guard_, HarnessTransaction calldata transaction) internal {
        ITransactionGuard(guard_).checkTransaction(
            transaction.to,
            transaction.value,
            transaction.data,
            transaction.operation,
            transaction.safeTxGas,
            transaction.baseGas,
            transaction.gasPrice,
            transaction.gasToken,
            transaction.refundReceiver,
            bytes("SAFE_SIGNATURES_ALREADY_CHECKED_BY_HARNESS_BOUNDARY"),
            msg.sender
        );
    }
}

contract SuccessTarget {
    uint256 public calls;

    function run() external returns (bool) {
        calls += 1;
        return true;
    }
}

contract RevertingTarget {
    error TargetReverted();

    function run() external pure {
        revert TargetReverted();
    }
}

contract FalseLikeTarget {
    function run() external pure returns (bool) {
        return false;
    }
}

contract ReentrantTarget {
    SafeExecutionHarness public immutable safe;
    bool public reentryBlocked;

    constructor(SafeExecutionHarness safe_) {
        safe = safe_;
    }

    function attack() external {
        HarnessTransaction memory inner = HarnessTransaction({
            to: address(this),
            value: 0,
            data: abi.encodeCall(this.noOp, ()),
            operation: 0,
            safeTxGas: 1,
            baseGas: 1,
            gasPrice: 0,
            gasToken: address(0),
            refundReceiver: payable(address(0))
        });
        try safe.execute(inner, false) {
            reentryBlocked = false;
        } catch {
            reentryBlocked = true;
        }
    }

    function noOp() external {}
}
