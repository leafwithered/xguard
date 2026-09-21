// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.24;

import {ITransactionGuard} from "../vendor/contracts/base/GuardManager.sol";
import {Enum} from "../vendor/contracts/libraries/Enum.sol";
import {Safe} from "../vendor/contracts/Safe.sol";
import {SafeProxyFactory} from "../vendor/contracts/proxies/SafeProxyFactory.sol";

/// @notice Narrow module-free Safe enforcement. The issuer is trusted to verify semantic proofs off chain.
contract EffectBindGuard is ITransactionGuard {
    enum Status { NONE, AUTHORIZED, IN_FLIGHT, FINALIZED_SUCCESS, FINALIZED_FAILURE, REVOKED }
    struct Credential {
        bytes32 id;
        bytes32 proof;
        bytes32 manifest;
        bytes32 evidence;
        bytes32 protocol;
        bytes32 prediction;
        uint256 nonce;
        uint256 validAfter;
        uint256 validUntil;
        uint256 issuerEpoch;
        Status status;
    }
    Safe public immutable safe;
    address public authorizer;
    uint256 public issuerEpoch = 1;
    bytes32 public pending;
    bool private recovery;
    mapping(bytes32 => Credential) public credentials;
    mapping(bytes32 => bool) public usedIds;
    event Registered(bytes32 indexed txHash, bytes32 indexed id, bytes32 proof);
    event Admitted(bytes32 indexed txHash, uint256 executingNonce, uint256 callbackNonce);
    event Finalized(bytes32 indexed txHash, bool success, bool recovery);
    event AuthorizerChanged(address indexed authorizer, uint256 epoch);

    constructor(Safe safe_, address authorizer_) {
        require(address(safe_) != address(0) && authorizer_ != address(0), "ZERO");
        safe = safe_; authorizer = authorizer_;
        _moduleFree();
    }
    modifier onlySafe() { require(msg.sender == address(safe), "SAFE"); _; }
    modifier onlyIssuer() { require(msg.sender == authorizer, "ISSUER"); _; }
    function supportsInterface(bytes4 id) external view returns (bool) {
        // Official setGuard checks this interface during activation, closing the deploy/install gap.
        if (id == 0xe6d7a83a) _moduleFree();
        return id == 0xe6d7a83a || id == 0x01ffc9a7;
    }
    function _moduleFree() internal view {
        (address[] memory modules, address next) = safe.getModulesPaginated(address(1), 1);
        require(modules.length == 0 && next == address(1), "MODULES");
    }
    /// @dev Epoch invalidates all outstanding credentials. Owner-controlled; not an ordinary Safe self-call.
    function replaceAuthorizer(address replacement) external onlySafe {
        require(replacement != address(0) && pending == bytes32(0), "ISSUER_STATE");
        authorizer = replacement; ++issuerEpoch; emit AuthorizerChanged(replacement, issuerEpoch);
    }
    function register(address boundSafe, uint256 chain, bytes32 txHash, uint8 decision, Credential calldata c) external onlyIssuer {
        require(boundSafe == address(safe) && chain == block.chainid && txHash != bytes32(0), "DOMAIN");
        require(decision == 1 && c.status == Status.AUTHORIZED && c.issuerEpoch == issuerEpoch, "PASS_ONLY");
        require(c.id != 0 && c.proof != 0 && c.manifest != 0 && c.evidence != 0 && c.protocol != 0 && c.prediction != 0, "BINDINGS");
        require(c.validAfter <= c.validUntil && c.validUntil >= block.timestamp, "TIME");
        require(!usedIds[c.id] && credentials[txHash].status == Status.NONE, "REPLAY");
        credentials[txHash] = c; usedIds[c.id] = true; emit Registered(txHash, c.id, c.proof);
    }
    function revoke(bytes32 txHash) external onlyIssuer {
        require(credentials[txHash].status == Status.AUTHORIZED, "STATE");
        credentials[txHash].status = Status.REVOKED;
    }
    function status(bytes32 txHash) external view returns (Status) { return credentials[txHash].status; }
    function checkTransaction(address to, uint256 value, bytes memory data, Enum.Operation operation,
        uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address payable refundReceiver,
        bytes memory, address) external onlySafe {
        require(pending == 0 && operation == Enum.Operation.Call, "REENTRANCY_OR_OPERATION");
        _moduleFree();
        uint256 n = safe.nonce(); require(n > 0, "NONCE");
        bytes32 h = safe.getTransactionHash(to,value,data,operation,safeTxGas,baseGas,gasPrice,gasToken,refundReceiver,n-1);
        bool exactRecovery = to == address(safe) && value == 0 && data.length == 36 &&
            keccak256(data) == keccak256(abi.encodeWithSignature("setGuard(address)", address(0))) &&
            gasPrice == 0 && baseGas == 0 && gasToken == address(0) && refundReceiver == address(0);
        // All Safe management is excluded, even if a mistaken issuer registers a swap credential for it.
        require(to != address(safe) || exactRecovery, "AUTHORITY_CHANGE");
        if (!exactRecovery) {
            Credential storage c = credentials[h];
            require(c.status == Status.AUTHORIZED && c.issuerEpoch == issuerEpoch, "CREDENTIAL");
            require(c.nonce == n-1 && block.timestamp >= c.validAfter && block.timestamp <= c.validUntil, "FRESHNESS");
            c.status = Status.IN_FLIGHT;
        }
        pending = h; recovery = exactRecovery; emit Admitted(h, n-1, n);
    }
    function checkAfterExecution(bytes32 h, bool success) external onlySafe {
        require(pending != 0 && pending == h, "POST_BINDING");
        if (!recovery) {
            require(credentials[h].status == Status.IN_FLIGHT, "POST_STATE");
            credentials[h].status = success ? Status.FINALIZED_SUCCESS : Status.FINALIZED_FAILURE;
        }
        emit Finalized(h, success, recovery); pending = 0; recovery = false;
    }
}
