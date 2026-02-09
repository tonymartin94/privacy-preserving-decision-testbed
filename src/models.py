from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any
import json
import time

def now_ms() -> int:
    return int(time.time() * 1000)

@dataclass(frozen=True)
class ProofArtifact:
    """
    What the decision service receives.
    IMPORTANT: This testbed uses 'commitment + attestation metadata' to model privacy-minimal evidence.
    It does NOT implement zero-knowledge proofs by default.
    """
    proof_id: str
    subject_id: str
    predicate_id: str
    policy_version: str
    commitment: str
    # attested_result models "the predicate holds" without revealing underlying values.
    # In real systems this could be backed by ZK proofs, signatures from an attester, etc.
    attested_result: bool
    issued_at_ms: int
    issuer: str  # e.g., "self", "attester:bank", "attester:gov"

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

@dataclass(frozen=True)
class DecisionReceipt:
    decision_id: str
    proof_id: str
    subject_id: str
    predicate_id: str
    policy_version: str
    decision: str  # "APPROVE" or "DENY"
    decided_at_ms: int
    proof_commitment: str
    decision_hmac: str  # authenticity/integrity of receipt

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

@dataclass(frozen=True)
class AuditFinding:
    finding_id: str
    decision_id: str
    status: str  # "OK" | "SUSPICIOUS" | "INVALID"
    reason: str
    audited_at_ms: int
    details: Optional[Dict[str, Any]] = None
