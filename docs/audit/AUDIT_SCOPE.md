# Audit scope

In scope: reference kernel and verified treasury profile; proof reconstruction and trust binding; durable authorization HTTP/service layer; PostgreSQL migration, lifecycle, replay and audit constraints; issuer/runtime-authorizer lifecycle; `official-safe/src/EffectBindGuard.sol`; Safe integration and exact recovery; evidence collection, chain registration, reconciliation and finalization.

Integration is in scope but upstream internals are not: Safe v1.5.0, Uniswap V3, PostgreSQL 16, Node.js, and `pg`. Experimental Guard code is retained regression material, not the production candidate. Out of scope: other protocols/chains, Universal Router, Permit2, multicall, Safe modules/Module Guard, UI, deployment, cloud identity/TLS, KMS/HSM, multi-region operation, consensus verification, and Mainnet writes.
