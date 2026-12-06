"""imb-guard-gateway <-> imb-ledger-monorepo /healthz and /v1/ledger/verify contract verifier."""

from __future__ import annotations

import ipaddress
import json
import urllib.parse
import urllib.request
from typing import Any, Optional

from src.webhook import LedgerHTTPApp

ISSUER_BRAND = "IMB Labs / The Total Authority LLC"


def _validate_public_audit_url(base_url: str, allow_loopback: bool = False) -> str:
    parsed = urllib.parse.urlparse(base_url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Target ledger URL must use http or https scheme")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("Target ledger URL missing hostname")

    if not allow_loopback:
        if hostname in {"localhost", "metadata.google.internal"}:
            raise ValueError("Loopback and metadata hosts are blocked unless allow_loopback=True")
        try:
            ip = ipaddress.ip_address(hostname)
            if ip.is_loopback or ip.is_private or ip.is_link_local:
                raise ValueError("Private/loopback IP targets require allow_loopback=True")
        except ValueError as exc:
            if "blocked" in str(exc) or "require" in str(exc):
                raise

    return base_url.rstrip("/")


def verify_gateway_ledger_compatibility(
    *,
    app: Optional[LedgerHTTPApp] = None,
    base_url: Optional[str] = None,
    allow_loopback: bool = False,
) -> dict[str, Any]:
    """Verify imb-guard-gateway contract compatibility against /healthz, /v1/ledger/pubkey, /v1/ledger/entries, and /v1/ledger/verify."""
    if app is not None:
        h_status, health = app.handle_healthz()
        p_status, pubkey = app.handle_pubkey()
        e_status, entries = app.handle_entries("limit=50")
        v_status, verify = app.handle_verify(
            {"entries": entries.get("entries", []), "public_key_b64": pubkey.get("public_key_b64")}
        )
    elif base_url is not None:
        clean_url = _validate_public_audit_url(base_url, allow_loopback=allow_loopback)

        def _get(route: str) -> tuple[int, dict[str, Any]]:
            req = urllib.request.Request(f"{clean_url}{route}", headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310
                return resp.status, json.loads(resp.read().decode("utf-8"))

        def _post(route: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            raw = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                f"{clean_url}{route}",
                data=raw,
                method="POST",
                headers={"Content-Type": "application/json", "Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310
                return resp.status, json.loads(resp.read().decode("utf-8"))

        h_status, health = _get("/healthz")
        p_status, pubkey = _get("/v1/ledger/pubkey")
        e_status, entries = _get("/v1/ledger/entries?limit=50")
        v_status, verify = _post(
            "/v1/ledger/verify",
            {"entries": entries.get("entries", []), "public_key_b64": pubkey.get("public_key_b64")},
        )
    else:
        raise ValueError("Either app or base_url must be provided")

    checks = {
        "healthz_http_200": h_status == 200 and health.get("status") == "ok",
        "healthz_chain_verified": bool(health.get("chain_verified")),
        "pubkey_ed25519_32b": p_status == 200
        and pubkey.get("algorithm") == "Ed25519"
        and len(pubkey.get("public_key_hex", "")) == 64,
        "entries_contract_valid": e_status == 200 and isinstance(entries.get("entries"), list),
        "verify_endpoint_200": v_status == 200 and bool(verify.get("verified")),
        "brand_compliance": health.get("issuer") == ISSUER_BRAND
        and pubkey.get("issuer") == ISSUER_BRAND,
    }

    return {
        "compatible": all(checks.values()),
        "issuer": ISSUER_BRAND,
        "gateway": "imb-guard-gateway",
        "checks": checks,
        "head_hash": verify.get("head_hash"),
        "merkle_root": verify.get("merkle_root"),
        "entry_count": verify.get("checked_count", 0),
        "key_id": pubkey.get("key_id"),
    }
