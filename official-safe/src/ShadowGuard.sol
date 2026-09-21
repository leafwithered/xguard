// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.24;
/// @notice Simulation-only no-op. Never installed in the acceptance Safe.
/// Its runtime is used only inside a reverted local snapshot, to predict the inner call before registration.
contract ShadowGuard { fallback() external {} }
