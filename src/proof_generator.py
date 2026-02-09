import uuid
from typing import Callable, Dict, Tuple
from .models import ProofArtifact, now_ms
from .crypto import commitment

class ProofGenerator:
    """
    Generates privacy-minimal evidence artifacts.

    IMPORTANT LIMITATION:
    Default mode uses commitment + attested_result flag.
    This is not a zero-knowledge proof. It is a systems-level model of evidence handling.
    """
    def __init__(self, policy_version: str, issuer: str = "self"):
        self.policy_version = policy_version
        self.issuer = issuer

    def make_proof_for_predicate(
        self,
        subject_id: str,
        predicate_id: str,
        private_value: str,
        salt: str,
        predicate_fn: Callable[[str], bool],
    ) -> ProofArtifact:
        """
        predicate_fn runs on the subject side (private data side),
        producing a boolean result without exposing the underlying value.
        """
        c = commitment(private_value, salt)
        result = bool(predicate_fn(private_value))

        return ProofArtifact(
            proof_id=str(uuid.uuid4()),
            subject_id=subject_id,
            predicate_id=predicate_id,
            policy_version=self.policy_version,
            commitment=c,
            attested_result=result,
            issued_at_ms=now_ms(),
            issuer=self.issuer,
        )
