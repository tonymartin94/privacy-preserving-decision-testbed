import uuid
from typing import Tuple
from .models import ProofArtifact, DecisionReceipt, now_ms
from .crypto import hmac_tag
from .storage import Storage

class DecisionService:
    """
    Makes decisions using only ProofArtifact (no raw data).
    Issues an authenticated DecisionReceipt.
    """
    def __init__(self, storage: Storage, policy_version: str, receipt_hmac_key: str):
        self.storage = storage
        self.policy_version = policy_version
        self.receipt_hmac_key = receipt_hmac_key

    def decide(self, proof: ProofArtifact) -> DecisionReceipt:
        # Policy version pinning: reject if proof uses unexpected policy version.
        if proof.policy_version != self.policy_version:
            decision = "DENY"
        else:
            decision = "APPROVE" if proof.attested_result else "DENY"

        decision_id = str(uuid.uuid4())
        decided_at = now_ms()

        # Receipt message binds decision to proof commitment and policy version.
        msg = f"{decision_id}|{proof.proof_id}|{proof.subject_id}|{proof.predicate_id}|{proof.policy_version}|{decision}|{decided_at}|{proof.commitment}"
        tag = hmac_tag(self.receipt_hmac_key, msg)

        receipt = DecisionReceipt(
            decision_id=decision_id,
            proof_id=proof.proof_id,
            subject_id=proof.subject_id,
            predicate_id=proof.predicate_id,
            policy_version=proof.policy_version,
            decision=decision,
            decided_at_ms=decided_at,
            proof_commitment=proof.commitment,
            decision_hmac=tag,
        )

        # Store: include proof_json for audit trace, but it must contain no raw values.
        self.storage.insert_decision(
            (
                receipt.decision_id,
                receipt.proof_id,
                receipt.subject_id,
                receipt.predicate_id,
                receipt.policy_version,
                receipt.decision,
                receipt.decided_at_ms,
                receipt.proof_commitment,
                receipt.decision_hmac,
                proof.to_json(),
            )
        )

        return receipt
