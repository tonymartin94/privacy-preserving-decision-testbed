import os
from src.config import Config
from src.storage import Storage
from src.subject import Subject
from src.proof_generator import ProofGenerator
from src.decision_service import DecisionService
from src.audit_service import AuditService

def main():
    cfg = Config()
    storage = Storage(cfg.db_path)

    # HMAC key for decision receipts (keep simple for testbed; use env var if set)
    receipt_key = os.environ.get("PPDM_RECEIPT_HMAC_KEY", "dev-secret-key-change-me")

    # Create subject with private attributes (never sent to decision service)
    subject = Subject(
        subject_id="subject:tony",
        attributes={
            "age": "27",
            "income_monthly_inr": "85000",
        }
    )

    proof_gen = ProofGenerator(policy_version=cfg.policy_version, issuer="self")

    # Scenario 1: age >= 18
    age_salt = subject.fresh_salt()
    proof_age = proof_gen.make_proof_for_predicate(
        subject_id=subject.subject_id,
        predicate_id="AGE_GTE_18",
        private_value=subject.get("age"),
        salt=age_salt,
        predicate_fn=lambda v: int(v) >= 18,
    )

    decision_svc = DecisionService(storage=storage, policy_version=cfg.policy_version, receipt_hmac_key=receipt_key)
    receipt1 = decision_svc.decide(proof_age)

    # Scenario 2: income >= 50000
    inc_salt = subject.fresh_salt()
    proof_inc = proof_gen.make_proof_for_predicate(
        subject_id=subject.subject_id,
        predicate_id="INCOME_GTE_50000",
        private_value=subject.get("income_monthly_inr"),
        salt=inc_salt,
        predicate_fn=lambda v: int(v) >= 50000,
    )
    receipt2 = decision_svc.decide(proof_inc)

    # Audit decisions
    auditor = AuditService(storage=storage, receipt_hmac_key=receipt_key, expected_policy_version=cfg.policy_version)
    finding1 = auditor.audit_decision(receipt1.decision_id)
    finding2 = auditor.audit_decision(receipt2.decision_id)

    print("\n=== Receipts ===")
    print(receipt1.to_json())
    print(receipt2.to_json())

    print("\n=== Audit Findings ===")
    print(finding1)
    print(finding2)

    print("\n=== Decisions in DB ===")
    for row in storage.list_decisions():
        print(row[0], row[3], row[5], row[6])

    print("\n=== Findings in DB ===")
    for row in storage.list_findings():
        print(row[0], row[1], row[2], row[3], row[4])

if __name__ == "__main__":
    main()
