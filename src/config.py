from dataclasses import dataclass

@dataclass(frozen=True)
class Config:
    db_path: str = "ppdm.db"
    # If we change policy logic later, bump this.
    policy_version: str = "v0.1"
    # Commitment parameters
    commitment_hash: str = "sha256"
