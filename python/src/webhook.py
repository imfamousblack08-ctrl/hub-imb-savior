"""Hardened Stripe webhook streaming handler, multi-tenant routes, and ledger verification endpoints."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from typing import Any, AsyncIterator, Mapping, Optional, Protocol
from urllib.parse import parse_qs

from .ledger import (
    DEFAULT_TENANT_ID,
    GENESIS_HASH,
    LedgerService,
    LedgerUnavailableError,
    validate_tenant_id,
    verify_chain,
)

MAX_WEBHOOK_BYTES = 65_536

ALLOWED_STRIPE_EVENTS: frozenset[str] = frozenset(
    {
        "checkout.session.completed",
        "checkout.session.async_payment_succeeded",
        "checkout.session.async_payment_failed",
        "payment_intent.payment_failed",
    }
)


class StreamingRequest(Protocol):
    headers: Mapping[str, str]

    def stream(self) -> AsyncIterator[bytes]: ...


class PayloadTooLargeError(Exception):
    """Raised when webhook Content-Length or streamed bytes exceed 65,536."""


class MalformedHeaderError(Exception):
    """Raised when Content-Length or Stripe-Signature header is malformed."""


class SignatureVerificationError(Exception):
    """Raised when constant-time Stripe HMAC-SHA256 verification fails."""


def _get_header(headers: Mapping[str, str], target: str) -> Optional[str]:
    target_lower = target.lower()
    for k, v in headers.items():
        if k.lower() == target_lower:
            return v
    return None


async def read_bounded_stream(
    req: StreamingRequest, max_bytes: int = MAX_WEBHOOK_BYTES
) -> bytes:
    """Enforce upfront Content-Length check and cumulative req.stream() <= 65,536 byte gate."""
    content_length_raw = _get_header(req.headers, "content-length")
    if content_length_raw is not None and content_length_raw.strip() != "":
        try:
            declared_len = int(content_length_raw.strip())
        except ValueError as exc:
            raise MalformedHeaderError("Invalid Content-Length header") from exc
        if declared_len < 0:
            raise MalformedHeaderError("Negative Content-Length header")
        if declared_len > max_bytes:
            raise PayloadTooLargeError(
                f"Declared Content-Length {declared_len} exceeds {max_bytes} byte limit"
            )

    chunks: list[bytes] = []
    cumulative = 0
    async for chunk in req.stream():
        if not chunk:
            continue
        cumulative += len(chunk)
        if cumulative > max_bytes:
            raise PayloadTooLargeError(
                f"Streamed payload exceeded {max_bytes} byte limit (aborted at {cumulative} bytes)"
            )
        chunks.append(bytes(chunk))
    return b"".join(chunks)


def verify_stripe_signature(
    raw_body: bytes,
    sig_header: Optional[str],
    webhook_secret: str,
    *,
    tolerance_sec: int = 300,
    now_ts: Optional[int] = None,
) -> int:
    """Verify Stripe-Signature (t=...,v1=...) using constant-time hmac.compare_digest prior to JSON parse."""
    if not webhook_secret:
        raise SignatureVerificationError("Webhook secret is not configured")
    if not sig_header or not sig_header.strip():
        raise SignatureVerificationError("Missing Stripe-Signature header")

    timestamp_str: Optional[str] = None
    v1_signatures: list[str] = []

    for part in sig_header.split(","):
        key, sep, val = part.strip().partition("=")
        if not sep:
            continue
        if key == "t" and timestamp_str is None:
            timestamp_str = val.strip()
        elif key == "v1" and val.strip():
            v1_signatures.append(val.strip().lower())

    if not timestamp_str or not v1_signatures:
        raise SignatureVerificationError("Malformed Stripe-Signature header")

    try:
        signed_ts = int(timestamp_str)
    except ValueError as exc:
        raise SignatureVerificationError("Invalid Stripe-Signature timestamp") from exc

    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    if tolerance_sec > 0 and abs(current_ts - signed_ts) > tolerance_sec:
        raise SignatureVerificationError("Stripe-Signature timestamp outside tolerance window")

    signed_payload = timestamp_str.encode("ascii") + b"." + raw_body
    expected_mac = hmac.new(
        webhook_secret.encode("utf-8"), signed_payload, hashlib.sha256
    ).hexdigest()

    matched = False
    for candidate in v1_signatures:
        if hmac.compare_digest(expected_mac, candidate):
            matched = True

    if not matched:
        raise SignatureVerificationError("Stripe HMAC-SHA256 signature mismatch")

    return signed_ts


class LedgerHTTPApp:
    """Zero-stub ASGI & programmatic HTTP router for IMB Labs multi-tenant cryptographic ledger."""

    def __init__(
        self,
        ledger: Optional[LedgerService] = None,
        webhook_secret: Optional[str] = None,
        signature_tolerance_sec: int = 300,
    ) -> None:
        self.ledger = ledger or LedgerService()
        self.webhook_secret = (
            webhook_secret
            if webhook_secret is not None
            else os.environ.get("STRIPE_WEBHOOK_SECRET", "")
        )
        self.signature_tolerance_sec = signature_tolerance_sec

    async def handle_stripe_webhook(
        self,
        req: StreamingRequest,
        *,
        now_ts: Optional[int] = None,
        tenant_id: str = DEFAULT_TENANT_ID,
    ) -> tuple[int, dict[str, Any]]:
        try:
            clean_tenant = validate_tenant_id(tenant_id)
        except ValueError as exc:
            return 400, {"status": "error", "error": "invalid_tenant_id", "detail": str(exc)}

        # 1. Streaming raw body capture with upfront Content-Length + cumulative 65,536-byte abort
        try:
            raw_body = await read_bounded_stream(req, max_bytes=MAX_WEBHOOK_BYTES)
        except PayloadTooLargeError as exc:
            return 413, {"status": "error", "error": "payload_too_large", "detail": str(exc)}
        except MalformedHeaderError as exc:
            return 400, {"status": "error", "error": "invalid_content_length", "detail": str(exc)}

        # 2. Constant-time Stripe HMAC-SHA256 verification BEFORE any JSON parsing
        sig_header = _get_header(req.headers, "stripe-signature")
        try:
            verify_stripe_signature(
                raw_body,
                sig_header,
                self.webhook_secret,
                tolerance_sec=self.signature_tolerance_sec,
                now_ts=now_ts,
            )
        except SignatureVerificationError as exc:
            return 401, {"status": "error", "error": "invalid_signature", "detail": str(exc)}

        # 3. Parse JSON strictly after cryptographic authenticity is confirmed
        try:
            event = json.loads(raw_body.decode("utf-8"))
        except Exception:
            return 400, {"status": "error", "error": "invalid_json"}

        if not isinstance(event, dict):
            return 400, {"status": "error", "error": "event_must_be_object"}

        event_id = event.get("id")
        event_type = event.get("type")
        if not isinstance(event_id, str) or not event_id.strip():
            return 400, {"status": "error", "error": "missing_event_id"}
        if not isinstance(event_type, str) or not event_type.strip():
            return 400, {"status": "error", "error": "missing_event_type"}

        # 4. Pre-DB event allowlist gate: reject disallowed events with 422 BEFORE touching locks
        if event_type not in ALLOWED_STRIPE_EVENTS:
            return 422, {
                "status": "rejected",
                "error": "disallowed_event_type",
                "event_type": event_type,
            }

        # 5. Atomic append with PostgreSQL FOR UPDATE or fcntl.flock JSONL + idempotent deduplication
        try:
            entry, created = self.ledger.append_event(
                event_id=event_id.strip(),
                event_type=event_type.strip(),
                payload=event,
                tenant_id=clean_tenant,
            )
        except LedgerUnavailableError as exc:
            return 503, {"status": "error", "error": "ledger_unavailable", "detail": str(exc)}

        return 200, {
            "status": "recorded" if created else "duplicate",
            "deduplicated": not created,
            "tenant_id": clean_tenant,
            "entry": entry,
        }

    def handle_healthz(self, tenant_id: str = DEFAULT_TENANT_ID) -> tuple[int, dict[str, Any]]:
        try:
            clean_tenant = validate_tenant_id(tenant_id)
            entries = self.ledger.get_all_entries(tenant_id=clean_tenant)
            verification = verify_chain(entries, self.ledger.keypair.public_key_b64)
        except LedgerUnavailableError as exc:
            return 503, {
                "status": "degraded",
                "service": "imb-ledger",
                "issuer": "IMB Labs / The Total Authority LLC",
                "error": str(exc),
            }
        return (200 if verification["verified"] else 500), {
            "status": "ok" if verification["verified"] else "tampered",
            "service": "imb-ledger",
            "issuer": "IMB Labs / The Total Authority LLC",
            "tenant_id": clean_tenant,
            "backend": self.ledger.backend_mode,
            "chain_verified": verification["verified"],
            "entry_count": verification["checked_count"],
            "head_hash": verification["head_hash"],
            "merkle_root": verification["merkle_root"],
            "key_id": self.ledger.keypair.key_id,
        }

    def handle_pubkey(self) -> tuple[int, dict[str, Any]]:
        return 200, {
            "issuer": "IMB Labs / The Total Authority LLC",
            "algorithm": "Ed25519",
            "canonicalization": "RFC-8785-JCS",
            "public_key_b64": self.ledger.keypair.public_key_b64,
            "public_key_hex": self.ledger.keypair.public_key_hex,
            "key_id": self.ledger.keypair.key_id,
        }

    def handle_entries(
        self, query_string: str = "", tenant_id: str = DEFAULT_TENANT_ID
    ) -> tuple[int, dict[str, Any]]:
        try:
            clean_tenant = validate_tenant_id(tenant_id)
        except ValueError as exc:
            return 400, {"status": "error", "error": "invalid_tenant_id", "detail": str(exc)}

        params = parse_qs(query_string.lstrip("?"))
        if "tenant" in params and tenant_id == DEFAULT_TENANT_ID:
            try:
                clean_tenant = validate_tenant_id(params["tenant"][0])
            except ValueError as exc:
                return 400, {"status": "error", "error": "invalid_tenant_id", "detail": str(exc)}

        limit_raw = params.get("limit", ["50"])[0]
        try:
            limit = int(limit_raw)
        except ValueError:
            return 400, {"status": "error", "error": "invalid_limit"}
        if limit < 1 or limit > 500:
            return 422, {"status": "error", "error": "limit_out_of_bounds"}

        try:
            entries = self.ledger.get_entries(limit=limit, tenant_id=clean_tenant)
        except LedgerUnavailableError as exc:
            return 503, {"status": "error", "error": "ledger_unavailable", "detail": str(exc)}

        head_hash = str(entries[-1]["entry_hash"]) if entries else GENESIS_HASH
        return 200, {
            "issuer": "IMB Labs / The Total Authority LLC",
            "tenant_id": clean_tenant,
            "count": len(entries),
            "limit": limit,
            "genesis_hash": GENESIS_HASH,
            "head_hash": head_hash,
            "public_key_b64": self.ledger.keypair.public_key_b64,
            "key_id": self.ledger.keypair.key_id,
            "entries": entries,
        }

    def handle_verify(
        self, body: Optional[dict[str, Any]] = None, tenant_id: str = DEFAULT_TENANT_ID
    ) -> tuple[int, dict[str, Any]]:
        try:
            clean_tenant = validate_tenant_id(tenant_id)
        except ValueError as exc:
            return 400, {"status": "error", "error": "invalid_tenant_id", "detail": str(exc)}

        if body is None or "entries" not in body:
            try:
                entries = self.ledger.get_all_entries(tenant_id=clean_tenant)
            except LedgerUnavailableError as exc:
                return 503, {"status": "error", "error": "ledger_unavailable", "detail": str(exc)}
            pub_b64 = self.ledger.keypair.public_key_b64
        else:
            raw_entries = body.get("entries")
            if not isinstance(raw_entries, list):
                return 400, {"status": "error", "error": "entries_must_be_array"}
            entries = raw_entries
            pub_b64 = str(body.get("public_key_b64") or self.ledger.keypair.public_key_b64)

        result = verify_chain(entries, pub_b64)
        status_code = 200 if result["verified"] else 409
        return status_code, {
            "issuer": "IMB Labs / The Total Authority LLC",
            "tenant_id": clean_tenant,
            **result,
        }

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        """Standard ASGI 3.0 entrypoint for uvicorn/hypercorn deployment."""
        if scope.get("type") != "http":
            return

        method = scope.get("method", "GET").upper()
        path = scope.get("path", "/")
        query_string = (scope.get("query_string") or b"").decode("latin-1")
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in (scope.get("headers") or [])
        }

        class _ASGIReq:
            def __init__(self) -> None:
                self.headers = headers

            async def stream(self) -> AsyncIterator[bytes]:
                more_body = True
                while more_body:
                    message = await receive()
                    chunk = message.get("body", b"")
                    if chunk:
                        yield chunk
                    more_body = bool(message.get("more_body", False))

        if method == "GET" and path == "/healthz":
            status, payload = self.handle_healthz()
        elif method == "GET" and path == "/v1/ledger/pubkey":
            status, payload = self.handle_pubkey()
        elif method == "GET" and path == "/v1/ledger/entries":
            status, payload = self.handle_entries(query_string)
        elif method == "POST" and path == "/v1/ledger/verify":
            req = _ASGIReq()
            try:
                raw = await read_bounded_stream(req, max_bytes=1_048_576)
                parsed = json.loads(raw.decode("utf-8")) if raw.strip() else None
                status, payload = self.handle_verify(parsed)
            except PayloadTooLargeError as exc:
                status, payload = 413, {"status": "error", "error": "payload_too_large", "detail": str(exc)}
            except Exception:
                status, payload = 400, {"status": "error", "error": "invalid_json"}
        elif method == "POST" and path == "/v1/webhooks/stripe":
            status, payload = await self.handle_stripe_webhook(_ASGIReq())
        else:
            status, payload = 404, {"status": "error", "error": "not_found"}

        encoded = json.dumps(payload).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(encoded)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": encoded})
