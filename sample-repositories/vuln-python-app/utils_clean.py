"""Clean utility module for precision/false-positive contrast testing."""

from pathlib import Path
import hashlib
import json


def sha256_file_digest(target: Path) -> str:
    return hashlib.sha256(target.read_bytes()).hexdigest()


def serialize_records(records: list[dict[str, str]]) -> str:
    return json.dumps(records, sort_keys=True)
