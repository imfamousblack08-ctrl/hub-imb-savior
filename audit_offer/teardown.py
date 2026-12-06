"""48-Hour Commercial Cryptographic Ledger Teardown & B2B Audit Summary Generator."""

from __future__ import annotations

import datetime as dt
from typing import Any

from src.canonical import compute_merkle_root, verify_merkle_proof
from src.ledger import GENESIS_HASH, verify_chain

ISSUER_BRAND = "IMB Labs / The Total Authority LLC"


def generate_commercial_teardown_report(bundle_or_payload: dict[str, Any]) -> dict[str, Any]:
    """Ingest a Signed Audit Bundle or raw receipt payload and output a verified B2B audit assessment."""
    entries = bundle_or_payload.get("entries")
    if not isinstance(entries, list):
        raise ValueError("Audit input must contain an 'entries' list")

    public_key_b64 = str(bundle_or_payload.get("public_key_b64") or "").strip()
    if not public_key_b64:
        raise ValueError("Audit input must contain 'public_key_b64'")

    chain_report = verify_chain(entries, public_key_b64)
    entry_hashes = [str(e.get("entry_hash", GENESIS_HASH)) for e in entries]
    computed_merkle_root = compute_merkle_root(entry_hashes) if entries else GENESIS_HASH

    claimed_merkle_root = bundle_or_payload.get("merkle_root")
    merkle_root_matches = (
        True
        if claimed_merkle_root is None
        else str(claimed_merkle_root).lower() == computed_merkle_root.lower()
    )

    proof_failures: list[dict[str, Any]] = []
    raw_proofs = bundle_or_payload.get("merkle_proofs")
    if isinstance(raw_proofs, list):
        for item in raw_proofs:
            seq = item.get("seq")
            eh = str(item.get("entry_hash", ""))
            proof_steps = item.get("merkle_proof", [])
            if not verify_merkle_proof(eh, proof_steps, computed_merkle_root):
                proof_failures.append(
                    {
                        "seq": seq,
                        "reason": "invalid_merkle_inclusion_proof",
                        "detail": f"Merkle proof failed against root {computed_merkle_root[:16]}…",
                    }
                )

    all_errors = list(chain_report["errors"]) + proof_failures
    if not merkle_root_matches:
        all_errors.append(
            {
                "seq": None,
                "reason": "merkle_root_mismatch",
                "detail": f"Claimed merkle_root {claimed_merkle_root} != computed {computed_merkle_root}",
            }
        )

    verdict = "VERIFIED" if len(all_errors) == 0 else "TAMPERED"
    event_breakdown: dict[str, int] = {}
    for e in entries:
        et = str(e.get("event_type", "unknown"))
        event_breakdown[et] = event_breakdown.get(et, 0) + 1

    generated_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = {
        "report_type": "48-Hour Cryptographic Payment Ledger Teardown",
        "prepared_by": ISSUER_BRAND,
        "generated_at": generated_at,
        "verdict": verdict,
        "verified": verdict == "VERIFIED",
        "algorithm": "Ed25519 (RFC 8032)",
        "canonicalization": "RFC 8785 (JCS)",
        "hash_chain": "SHA-256 + RFC 6962 Merkle Tree",
        "public_key_b64": public_key_b64,
        "key_id": bundle_or_payload.get("key_id", "derived"),
        "checked_receipts": len(entries),
        "head_hash": chain_report["head_hash"],
        "merkle_root": computed_merkle_root,
        "event_breakdown": event_breakdown,
        "findings_count": len(all_errors),
        "findings": all_errors,
    }
    report["markdown_summary"] = render_teardown_markdown(report)
    return report


def render_teardown_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# {report['report_type']}",
        f"**Prepared Exclusively By:** {ISSUER_BRAND}",
        f"**Generated (UTC):** `{report['generated_at']}`",
        f"**Executive Cryptographic Verdict:** **{report['verdict']}**",
        "",
        "## 1. Cryptographic Verification Scope",
        f"- **Signature Suite:** `{report['algorithm']}`",
        f"- **Payload Canonicalization:** `{report['canonicalization']}`",
        f"- **Hash-Chain & Inclusion Structure:** `{report['hash_chain']}`",
        f"- **Verification Public Key (Base64):** `{report['public_key_b64']}`",
        f"- **Receipts Audited:** `{report['checked_receipts']}`",
        f"- **Chain-Head Digest:** `{report['head_hash']}`",
        f"- **Merkle Root Digest:** `{report['merkle_root']}`",
        "",
        "## 2. Allowlisted Event Distribution",
    ]

    breakdown = report.get("event_breakdown") or {}
    if breakdown:
        for ev_type, count in sorted(breakdown.items()):
            lines.append(f"- `{ev_type}`: **{count}** receipt(s)")
    else:
        lines.append("- Genesis state (`0` receipts recorded)")

    lines.extend(["", "## 3. Deterministic Integrity Findings"])
    findings = report.get("findings") or []
    if not findings:
        lines.append(
            "- **Zero integrity anomalies detected.** Every receipt satisfied RFC 8785 payload canonicalization, unbroken SHA-256 `prev_hash` linkage from genesis, and Ed25519 signature verification."
        )
    else:
        for idx, item in enumerate(findings, start=1):
            seq_label = f"Seq #{item.get('seq')}" if item.get("seq") is not None else "Chain-Level"
            lines.append(
                f"{idx}. **{seq_label}** — `{item.get('reason')}`: {item.get('detail')}"
            )

    lines.extend(
        [
            "",
            "---",
            f"*Confidential Commercial Audit Deliverable · {ISSUER_BRAND}*",
        ]
    )
    return "\n".join(lines)
