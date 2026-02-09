import hashlib
import hmac
from typing import Tuple

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def commitment(value: str, salt: str) -> str:
    """
    A simple commitment: H(value || "|" || salt).
    This is not a ZK proof. It is a privacy-minimizing binding reference.
    """
    payload = (value + "|" + salt).encode("utf-8")
    return sha256_hex(payload)

def hmac_tag(key: str, message: str) -> str:
    return hmac.new(key.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()

def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)
