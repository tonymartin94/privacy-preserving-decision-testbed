import json
import uuid
from typing import Dict, Any, Optional
from .crypto import hmac_tag, constant_time_eq
from .models import AuditFinding, now_ms
from .storage import Storage

class AuditService:
    """
    Audits stored decisions for integrity and privacy hygiene.
    This models a regulator / internal auditor who sees stored artifacts but not raw data.
    """
    def __init__(self, storage: Storage, receipt_hmac_key: str, expected_policy_version: str):
        self.storage = storage
        self.receipt_hmac_key = receipt_hmac_key
        self.expected_policy_version = expected_policy_version

    def audit_decision(self, decision_id: str) -> AuditFinding:
        row = self.storage.get_decision(decision_id)
        audited_at = now_ms()

        if row is None:
            return self._store_finding(
                decision_id=decision_id,
                status="INVALID",
                reason="DECISION_NOT_FOUND",
                audited_at_ms=audited_at,
                details={"decision_id": decision_id},
            )

        (did, proof_id, subject_id, predicate_id, policy_version,
         decision, decided_at_ms, proof_commitment, decision_hmac, proof_json) = row

        #  Verify receipt HMAC
        msg = f"{did}|{proof_id}|{subject_id}|{predicate_id}|{policy_version}|{decision}|{decided_at_ms}|{proof_commitment}"
        expected_tag = hmac_tag(self.receipt_hmac_key, msg)
        if not constant_time_eq(expected_tag, decision_hmac):
            return self._store_finding(
                decision_id=did,
                status="INVALID",
                reason="RECEIPT_HMAC_MISMATCH",
                audited_at_ms=audited_at,
                details={"expected_prefix": expected_tag[:12], "got_prefix": decision_hmac[:12]},
            )

        #  Policy version check (audit side)
        if policy_version != self.expected_policy_version:
            return self._store_finding(
                decision_id=did,
                status="SUSPICIOUS",
                reason="UNEXPECTED_POLICY_VERSION",
                audited_at_ms=audited_at,
                details={"expected": self.expected_policy_version, "got": policy_version},
            )

        
        # We enforce a strict allowlist of proof keys.
        try:
            proof_obj = json.loads(proof_json)
        except Exception as e:
            return self._store_finding(
                decision_id=did,
                status="INVALID",
                reason="PROOF_JSON_PARSE_ERROR",
                audited_at_ms=audited_at,
                details={"error": str(e)},
            )

        allowed_keys = {
            "proof_id",
            "subject_id",
            "predicate_id",
            "policy_version",
            "commitment",
            "attested_result",
            "issued_at_ms",
            "issuer",
        }
        extra_keys = set(proof_obj.keys()) - allowed_keys
        if extra_keys:
            return self._store_finding(
                decision_id=did,
                status="SUSPICIOUS",
                reason="PROOF_CONTAINS_EXTRA_FIELDS",
                audited_at_ms=audited_at,
                details={"extra_keys": sorted(list(extra_keys))},
            )

                # Defense-in-depth: flag only if suspicious *field names* appear as JSON keys.
        # We do NOT flag predicate labels like "AGE_GTE_18" because those are policy identifiers,
        # not raw sensitive values.
        suspicious_key_markers = {"age", "income", "salary", "balance", "raw", "value"}
        proof_keys_lower = {str(k).lower() for k in proof_obj.keys()}
        leaked_keys = sorted(list(proof_keys_lower.intersection(suspicious_key_markers)))
        if leaked_keys:
            return self._store_finding(
                decision_id=did,
                status="SUSPICIOUS",
                reason="PROOF_MAY_LEAK_SENSITIVE_FIELDS",
                audited_at_ms=audited_at,
                details={"keys": leaked_keys},
            )


        return self._store_finding(
            decision_id=did,
            status="OK",
            reason="AUDIT_OK",
            audited_at_ms=audited_at,
            details=None,
        )

    def _store_finding(
        self,
        decision_id: str,
        status: str,
        reason: str,
        audited_at_ms: int,
        details: Optional[Dict[str, Any]],
    ) -> AuditFinding:
        finding_id = str(uuid.uuid4())
        details_json = None if details is None else json.dumps(details, separators=(",", ":"), sort_keys=True)
        self.storage.insert_finding((finding_id, decision_id, status, reason, audited_at_ms, details_json))
        return AuditFinding(
            finding_id=finding_id,
            decision_id=decision_id,
            status=status,
            reason=reason,
            audited_at_ms=audited_at_ms,
            details=details,
        )
