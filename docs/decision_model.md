# Decision Model

## What is a "privacy-preserving decision" here?

A decision is privacy-preserving if:
1. The decision service can decide using **only** a proof artifact.
2. The proof artifact and stored logs do not reveal raw sensitive inputs.
3. An auditor can later verify:
   - receipt integrity,
   - policy version consistency,
   - and evidence linkage (via commitment),
   without access to the underlying values.

## Evidence

A ProofArtifact contains:
- predicate_id (what policy condition is being checked)
- policy_version (which policy rules apply)
- commitment = H(value || salt)
- attested_result (boolean placeholder for predicate truth)

In a real system, `attested_result` would be backed by:
- a ZK proof of predicate satisfaction, OR
- a signature from an attester (bank, government, employer), OR
- verifiable credentials with selective disclosure.

This testbed keeps the cryptographic mechanism modular.

## Correctness notion (minimal)

The minimal correctness notion is:
- The DecisionReceipt is authentic and binds:
  - decision_id, predicate_id, policy_version, decision, timestamp, proof_commitment
- The stored proof artifact is well-formed and does not leak raw inputs.
- Policy version mismatches or malformed artifacts are detectable by audit.
