# Privacy-Preserving Decision Making Testbed (PPDM)

A minimal, runnable research testbed for **privacy-preserving decision making**.

## Research goal

Model how a system can make and later justify decisions using **privacy-minimal evidence**
(e.g., commitments / proof artifacts) **without learning raw sensitive inputs**.

This testbed focuses on system-level reasoning about:
- decision correctness
- evidence sufficiency
- auditability under privacy constraints

It is intentionally **not** a full zero-knowledge (ZK) system.

## What this testbed implements

- A `Subject` that holds private attributes locally (e.g., age, income).
- A `ProofGenerator` that produces **proof artifacts** consisting of:
  - a commitment `H(value || salt)`
  - predicate metadata
  - an attested boolean result (placeholder for real proofs / attestations)
- A `DecisionService` that decides using only the proof artifact and issues an authenticated `DecisionReceipt`.
- An `AuditService` that checks decision integrity and privacy hygiene (no raw data leakage in stored artifacts).
- SQLite storage for decisions and audit findings (append-only style).

## Repo structure

- `docs/architecture.md` — system components and data flow
- `docs/threat_model.md` — explicit adversary/assumption model
- `docs/decision_model.md` — what “correctness” and “evidence” mean here
- `src/` — core implementation
- `experiments/run_scenarios.py` — runnable scenarios

## Run (Windows CMD)

```bat
python -m venv .venv
.venv\Scripts\activate
python run.py
