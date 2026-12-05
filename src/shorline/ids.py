import hashlib


def stable_finding_id(rule_id: str, normalized_path: str, algorithm: str) -> str:
    digest = hashlib.sha256(f"{rule_id}|{normalized_path}|{algorithm}".encode()).hexdigest()
    return f"shl-{digest[:16]}"
