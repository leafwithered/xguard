# Security claims

EffectBind claims that, for the pinned module-free Safe and narrowly verified Uniswap V3 exact-input-single profile, it can deterministically reconstruct the modeled consequence, independently require `VALID/PASS`, issue one signed credential bound to one chain/Safe/nonce/Safe transaction hash, durably exclude replay, and have the Guard prevent protected execution without that exact live credential.

It does not claim universal EVM reconstruction, consensus verification, protection from a compromised Safe owner threshold, universal Safe extension enforcement, arbitrary protocol support, protection after owner-authorized Guard removal, production HSM signing, immunity to compromised infrastructure, complete reorg repair, formal verification, exactly-once network effects, external-audit completion, or production readiness.
