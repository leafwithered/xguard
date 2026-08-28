// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.24;

import {IERC165, ITransactionGuard} from "./ITransactionGuard.sol";
import {IXGuardSafe} from "./IXGuardSafe.sol";

/// @notice Local-only experimental bridge from an off-chain XGuard decision to one exact Safe transaction.
/// @dev The trusted runtime authorizer is a deliberate trust boundary. This contract does not verify semantic proofs.
contract XGuardExperimentalSafeGuard is IERC165, ITransactionGuard {
    bytes4 public constant ITRANSACTION_GUARD_INTERFACE_ID = 0xe6d7a83a;
    bytes4 public constant IERC165_INTERFACE_ID = 0x01ffc9a7;
    uint8 public constant CALL = 0;
    uint8 public constant DELEGATECALL = 1;
    bytes4 public constant SET_GUARD_SELECTOR = bytes4(keccak256("setGuard(address)"));

    enum CredentialStatus {
        NONE,
        ACTIVE,
        CONSUMED,
        REVOKED
    }

    struct RuntimeCredentialInput {
        address safeAddress;
        uint256 chainId;
        bytes32 safeTxHash;
        uint256 safeNonce;
        bytes32 proofFingerprint;
        bytes32 manifestFingerprint;
        bytes32 authorizationAttestationFingerprint;
        bytes32 evidenceAttestationFingerprint;
        bytes32 runtimeTrustConfigFingerprint;
        bytes32 sequenceIdentifierHash;
        uint256 validAfter;
        uint256 validUntil;
    }

    struct RuntimeCredential {
        address safeAddress;
        uint256 chainId;
        bytes32 safeTxHash;
        uint256 safeNonce;
        bytes32 proofFingerprint;
        bytes32 manifestFingerprint;
        bytes32 authorizationAttestationFingerprint;
        bytes32 evidenceAttestationFingerprint;
        bytes32 runtimeTrustConfigFingerprint;
        bytes32 sequenceIdentifierHash;
        uint256 validAfter;
        uint256 validUntil;
        CredentialStatus status;
    }

    error ZeroAddress();
    error UnauthorizedSafeCaller(address caller);
    error UnauthorizedRuntimeAuthorizer(address caller);
    error UnsupportedOperation(uint8 operation);
    error InvalidCredentialSafe(address supplied);
    error InvalidCredentialChain(uint256 supplied);
    error ZeroSafeTxHash();
    error InvalidValidity(uint256 validAfter, uint256 validUntil);
    error CredentialAlreadyExists(bytes32 safeTxHash);
    error CredentialNotActive(bytes32 safeTxHash, CredentialStatus status);
    error CredentialSafeMismatch(address supplied);
    error CredentialChainMismatch(uint256 supplied);
    error CredentialNonceMismatch(uint256 supplied, uint256 expected);
    error CredentialNotYetValid(uint256 validAfter);
    error CredentialExpired(uint256 validUntil);
    error SafeNonceUnavailable();
    error ReentrantSafeExecution(bytes32 pendingSafeTxHash);
    error MissingPendingExecution();
    error PostExecutionHashMismatch(bytes32 supplied, bytes32 expected);

    event CredentialAuthorized(
        bytes32 indexed safeTxHash,
        uint256 safeNonce,
        bytes32 indexed proofFingerprint,
        bytes32 indexed sequenceIdentifierHash,
        uint256 validAfter,
        uint256 validUntil
    );
    event CredentialRevoked(bytes32 indexed safeTxHash);
    event CredentialConsumed(bytes32 indexed safeTxHash, uint256 safeNonce);
    event ExecutionObserved(bytes32 indexed safeTxHash, bool success);

    address public immutable safe;
    address public immutable runtimeAuthorizer;
    bytes32 public pendingSafeTxHash;

    mapping(bytes32 safeTxHash => RuntimeCredential credential) private _credentials;

    constructor(address safe_, address runtimeAuthorizer_) {
        if (safe_ == address(0) || runtimeAuthorizer_ == address(0)) revert ZeroAddress();
        safe = safe_;
        runtimeAuthorizer = runtimeAuthorizer_;
    }

    modifier onlySafe() {
        if (msg.sender != safe) revert UnauthorizedSafeCaller(msg.sender);
        _;
    }

    modifier onlyRuntimeAuthorizer() {
        if (msg.sender != runtimeAuthorizer) revert UnauthorizedRuntimeAuthorizer(msg.sender);
        _;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == ITRANSACTION_GUARD_INTERFACE_ID || interfaceId == IERC165_INTERFACE_ID;
    }

    function authorizeCredential(RuntimeCredentialInput calldata input) external onlyRuntimeAuthorizer {
        if (input.safeAddress != safe) revert InvalidCredentialSafe(input.safeAddress);
        if (input.chainId != block.chainid) revert InvalidCredentialChain(input.chainId);
        if (input.safeTxHash == bytes32(0)) revert ZeroSafeTxHash();
        if (input.validUntil < input.validAfter) revert InvalidValidity(input.validAfter, input.validUntil);
        if (_credentials[input.safeTxHash].status != CredentialStatus.NONE) revert CredentialAlreadyExists(input.safeTxHash);

        _credentials[input.safeTxHash] = RuntimeCredential({
            safeAddress: input.safeAddress,
            chainId: input.chainId,
            safeTxHash: input.safeTxHash,
            safeNonce: input.safeNonce,
            proofFingerprint: input.proofFingerprint,
            manifestFingerprint: input.manifestFingerprint,
            authorizationAttestationFingerprint: input.authorizationAttestationFingerprint,
            evidenceAttestationFingerprint: input.evidenceAttestationFingerprint,
            runtimeTrustConfigFingerprint: input.runtimeTrustConfigFingerprint,
            sequenceIdentifierHash: input.sequenceIdentifierHash,
            validAfter: input.validAfter,
            validUntil: input.validUntil,
            status: CredentialStatus.ACTIVE
        });

        emit CredentialAuthorized(
            input.safeTxHash,
            input.safeNonce,
            input.proofFingerprint,
            input.sequenceIdentifierHash,
            input.validAfter,
            input.validUntil
        );
    }

    function revokeCredential(bytes32 safeTxHash) external onlyRuntimeAuthorizer {
        RuntimeCredential storage storedCredential = _credentials[safeTxHash];
        if (storedCredential.status != CredentialStatus.ACTIVE) {
            revert CredentialNotActive(safeTxHash, storedCredential.status);
        }
        storedCredential.status = CredentialStatus.REVOKED;
        emit CredentialRevoked(safeTxHash);
    }

    function credential(bytes32 safeTxHash) external view returns (RuntimeCredential memory) {
        return _credentials[safeTxHash];
    }

    function credentialStatus(bytes32 safeTxHash) external view returns (CredentialStatus) {
        return _credentials[safeTxHash].status;
    }

    function checkTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes calldata signatures,
        address msgSender
    ) external override onlySafe {
        if (pendingSafeTxHash != bytes32(0)) revert ReentrantSafeExecution(pendingSafeTxHash);
        if (operation != CALL) revert UnsupportedOperation(operation);

        uint256 currentSafeNonce = IXGuardSafe(msg.sender).nonce();
        if (currentSafeNonce == 0) revert SafeNonceUnavailable();
        uint256 transactionNonce = currentSafeNonce - 1;
        bytes32 safeTxHash = IXGuardSafe(msg.sender).getTransactionHash(
            to,
            value,
            data,
            operation,
            safeTxGas,
            baseGas,
            gasPrice,
            gasToken,
            refundReceiver,
            transactionNonce
        );

        if (!_isExactDisableGuardRecovery(to, value, data, operation)) {
            RuntimeCredential storage runtimeCredential = _credentials[safeTxHash];
            if (runtimeCredential.status != CredentialStatus.ACTIVE) {
                revert CredentialNotActive(safeTxHash, runtimeCredential.status);
            }
            if (runtimeCredential.safeAddress != msg.sender) revert CredentialSafeMismatch(runtimeCredential.safeAddress);
            if (runtimeCredential.chainId != block.chainid) revert CredentialChainMismatch(runtimeCredential.chainId);
            if (runtimeCredential.safeNonce != transactionNonce) {
                revert CredentialNonceMismatch(runtimeCredential.safeNonce, transactionNonce);
            }
            if (block.timestamp < runtimeCredential.validAfter) revert CredentialNotYetValid(runtimeCredential.validAfter);
            if (block.timestamp > runtimeCredential.validUntil) revert CredentialExpired(runtimeCredential.validUntil);

            runtimeCredential.status = CredentialStatus.CONSUMED;
            emit CredentialConsumed(safeTxHash, transactionNonce);
        }

        pendingSafeTxHash = safeTxHash;

        // Safe has already checked its owner signatures. The guard deliberately neither parses
        // signatures nor treats the executor/relayer as an XGuard authorization authority.
        signatures;
        msgSender;
    }

    function checkAfterExecution(bytes32 txHash, bool success) external override onlySafe {
        bytes32 pending = pendingSafeTxHash;
        if (pending == bytes32(0)) revert MissingPendingExecution();
        if (txHash != pending) revert PostExecutionHashMismatch(txHash, pending);
        pendingSafeTxHash = bytes32(0);
        emit ExecutionObserved(txHash, success);
    }

    function _isExactDisableGuardRecovery(address to, uint256 value, bytes calldata data, uint8 operation)
        internal
        view
        returns (bool)
    {
        if (to != safe || value != 0 || operation != CALL || data.length != 36) return false;

        bytes4 selector;
        uint256 encodedGuard;
        assembly ("memory-safe") {
            selector := calldataload(data.offset)
            encodedGuard := calldataload(add(data.offset, 4))
        }
        return selector == SET_GUARD_SELECTOR && encodedGuard == 0;
    }
}
