# Architecture

```mermaid
flowchart LR
    A[Attacker] -->|uses a decoy key| S[Mirage Sensor :4000]
    U[Legitimate user] --> S
    S -->|forwards requests| C[Simulated AWS :5000]
    S -->|logs every request| L[(Event log)]
    L --> D[Detection engine]
    D -->|decoy touched| R[Response: block key]
    D --> V[Dashboard]
    R --> S
```

## Decoys

| Decoy | Why an attacker wants it |
|---|---|
| Fake access key | Looks like a way into the cloud |
| Fake database secret | Looks like a production password |
| Fake salary file | Looks like valuable data |

## Core idea

No legitimate user has a reason to touch a decoy,
so any access to one is a strong sign of an attack.