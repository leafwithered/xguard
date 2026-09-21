# Trust boundaries

```mermaid
flowchart LR
  M[Manifest authority\nEXTERNAL AUTHORITY] --> R[Effect reconstruction\nVERIFIED]
  R --> P[Proof issuer\nPARTIALLY TRUSTED]
  P --> S[Authorization service/signer\nTRUSTED]
  U[API input\nUNTRUSTED INPUT] --> S
  S --> D[(PostgreSQL\nTRUSTED)]
  S --> A[Runtime authorizer\nTRUSTED]
  A --> G[EffectBind Guard\nVERIFIED]
  O[Safe owners\nEXTERNAL AUTHORITY] --> F[Safe v1.5.0\nVERIFIED UPSTREAM]
  G --> F --> X[Protocol contracts\nPARTIALLY TRUSTED]
  Q[RPC/simulation\nPARTIALLY TRUSTED] --> R
  Q --> C[Reconciler\nTRUSTED] --> D
```

Signatures authenticate issuers; they do not make RPC or DB data trustless. The Guard verifies exact on-chain bindings but owners can intentionally remove it. PostgreSQL provides durable coordination, not Byzantine integrity against its owner.
