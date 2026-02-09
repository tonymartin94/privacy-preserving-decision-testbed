import secrets
from dataclasses import dataclass
from typing import Dict

@dataclass
class Subject:
    """
    Holds raw sensitive attributes locally.
    In this testbed, the decision service must never see these values.
    """
    subject_id: str
    attributes: Dict[str, str]

    def get(self, key: str) -> str:
        return self.attributes[key]

    def fresh_salt(self, nbytes: int = 16) -> str:
        return secrets.token_hex(nbytes)
