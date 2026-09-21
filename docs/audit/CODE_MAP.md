# Code map

Highest priority: `authorization-service/src/{service,database,trust,chain,model,signer,http}.mjs`, `authorization-service/migrations/001_service.sql`, `official-safe/src/EffectBindGuard.sol`, and `official-safe/js/authorization.mjs`.

Proof/reconstruction: `reference-{kernel,adapters,proof,trust,runtime,verifier,evidence}/src`. External entry points: service HTTP and admin CLI. Persistence/state constraints: migration and database module. On-chain entry points: Guard registration/revocation/callbacks and Safe execution. Tests: each component's `tests`, `official-safe/test`, and `audit/tests`. `official-safe/vendor` is pinned upstream; `experimental-safe-guard` is retained experimental regression code. Schemas and OpenAPI describe wire shapes but do not override executable validation.
