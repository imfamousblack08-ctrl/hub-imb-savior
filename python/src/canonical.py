"""RFC 8785 (JCS) deterministic JSON canonicalization, SHA-256 digests, and Merkle proofs."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any


def _escape_jcs_string(value: str) -> str:
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_sort_key(key: str) -> bytes:
    return key.encode("utf-16-be")


def _format_jcs_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise ValueError("RFC 8785 canonical JSON forbids NaN and Infinity")
    if value == 0.0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    rendered = json.dumps(value)
    if "e+" in rendered:
        rendered = rendered.replace("e+", "e")
    return rendered


def canonicalize_json(value: Any) -> str:
    """Serialize any JSON-compatible value according to RFC 8785 (JCS)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, str):
        return _escape_jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_json(item) for item in value) + "]"
    if isinstance(value, dict):
        items: list[str] = []
        for k in sorted(value.keys(), key=_utf16_sort_key):
            if not isinstance(k, str):
                raise TypeError("RFC 8785 object keys must be strings")
            items.append(f"{_escape_jcs_string(k)}:{canonicalize_json(value[k])}")
        return "{" + ",".join(items) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 canonicalization: {type(value)!r}")


def sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _leaf_hash(entry_hash_hex: str) -> str:
    return hashlib.sha256(b"\x00" + bytes.fromhex(entry_hash_hex)).hexdigest()


def _node_hash(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(
        b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
    ).hexdigest()


def compute_merkle_root(entry_hashes: list[str]) -> str:
    """Compute domain-separated RFC 6962 SHA-256 Merkle root over ordered entry hashes."""
    if not entry_hashes:
        return "0" * 64
    level = [_leaf_hash(h) for h in entry_hashes]
    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            if idx + 1 < len(level):
                next_level.append(_node_hash(level[idx], level[idx + 1]))
            else:
                next_level.append(level[idx])
        level = next_level
    return level[0]


def build_merkle_proof(entry_hashes: list[str], target_index: int) -> list[dict[str, str]]:
    """Build an offline-verifiable Merkle inclusion path for entry_hashes[target_index]."""
    if target_index < 0 or target_index >= len(entry_hashes):
        raise IndexError("target_index out of bounds for Merkle proof")
    level = [_leaf_hash(h) for h in entry_hashes]
    proof: list[dict[str, str]] = []
    idx = target_index
    while len(level) > 1:
        if idx % 2 == 0:
            if idx + 1 < len(level):
                proof.append({"position": "right", "hash": level[idx + 1]})
        else:
            proof.append({"position": "left", "hash": level[idx - 1]})
        next_level: list[str] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                next_level.append(_node_hash(level[i], level[i + 1]))
            else:
                next_level.append(level[i])
        level = next_level
        idx //= 2
    return proof


def verify_merkle_proof(
    entry_hash_hex: str, proof: list[dict[str, str]], expected_root_hex: str
) -> bool:
    """Verify an inclusion proof against expected_root_hex in constant time."""
    import hmac

    current = _leaf_hash(entry_hash_hex)
    for step in proof:
        pos = step.get("position")
        sibling = step.get("hash", "")
        if len(sibling) != 64:
            return False
        if pos == "right":
            current = _node_hash(current, sibling)
        elif pos == "left":
            current = _node_hash(sibling, current)
        else:
            return False
    return hmac.compare_digest(current, expected_root_hex.lower())
