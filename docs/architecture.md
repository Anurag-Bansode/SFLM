# Architecture

```mermaid
flowchart LR
  Client --> API[api.py] --> Auth[auth.py]
  API --> S[services.py]
  S --> D[Business rules]
  S --> R[reports.py]
  D --> A[audit.py]
  D --> DB[(SQLite)]
  A --> DB
  R --> DB
```

## Lifecycle
```mermaid
stateDiagram-v2
  [*] --> NEW
  NEW --> TRIAGED
  TRIAGED --> IN_REMEDIATION
  IN_REMEDIATION --> PENDING_RESCAN
  PENDING_RESCAN --> IN_REMEDIATION: fail
  PENDING_RESCAN --> PENDING_CLOSURE: pass
  PENDING_CLOSURE --> CLOSED
  IN_REMEDIATION --> RISK_ACCEPTED
  RISK_ACCEPTED --> TRIAGED: expired
```

## Data model
```mermaid

erDiagram
  asset ||--o{ finding : has
  finding ||--o{ evidence : has
  finding ||--o{ rescan : has
  finding ||--o| closure : has
  finding ||--o{ approval_request : has
  finding ||--o{ approval : has
  finding ||--o{ audit_log : has

```