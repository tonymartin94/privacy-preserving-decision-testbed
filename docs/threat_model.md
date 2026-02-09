# Threat Model

## Goal of the model
Study decision correctness and auditability when privacy constraints prevent raw-data access.

## Assumptions
- Cryptographic primitives (hash, HMAC) are not broken.
- Stored logs in SQLite are append-only for the purpose of the testbed (no retroactive tampering).
- Subjects keep raw values locally; the DecisionService does not receive raw values.

## Adversaries

### A1: Data-curious Decision Service (honest-but-curious)
- Follows protocol but tries to learn sensitive values from artifacts and logs.
- Risk: accidental leakage via stored fields or overly informative proofs.

### A2: Dishonest Subject
- Attempts to obtain approval by submitting invalid evidence.
- In the default placeholder mode, this maps to forging `attested_result`.
- In real deployments, this is where ZK proofs or signed attestations matter.

### A3: Auditor with limited access
- Sees receipts and stored proof artifacts, but not raw data.
- Must still verify integrity and policy consistency.

## Out of scope
- Building a full ZK proving system (circuit design, soundness proofs, performance).
- Side-channel attacks on the subject’s device.
- Network-level attacks (this is a local testbed).

## What is evaluated
- Whether decisions are cryptographically bound to proof commitments and policy versions.
- Whether stored artifacts avoid raw data leakage.
- Whether audits can flag malformed or suspicious records without needing disclosure.
