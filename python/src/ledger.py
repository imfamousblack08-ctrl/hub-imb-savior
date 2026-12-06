"""Append-only cryptographic payment ledger with PostgreSQL 16 FOR UPDATE locking, multi-tenant isolation, signed Merkle checkpoints, and fcntl JSONL fallback."""

from __future__ import annotations

import datetime as dt
import fcntl
import hmac
import json
import os
import re
from pathlib import Path
from typing import Any, Callable, Optional

from .canonical import (
    build_merkle_proof,
    canonicalize_json,
    compute_merkle_root,
    sha256_hex,
)
from .ed25519_crypto import Ed25519KeyPair

GENESIS_HASH = "0" * 64
DEFAULT_TENANT_ID = "default"
TENANT_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")

PG_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ledger_chain_head (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    head_hash CHAR(64) NOT NULL,
    seq BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO ledger_chain_head (id, head_hash, seq)
VALUES (1, '0000000000000000000000000000000000000000000000000000000000000000', 0)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS ledger_tenant_heads (
    tenant_id TEXT PRIMARY KEY,
    head_hash CHAR(64) NOT NULL,
    seq BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ledger_entries (
    tenant_id TEXT NOT NULL DEFAULT 'default',
    seq BIGINT NOT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    canonical_payload_sha256 CHAR(64) NOT NULL,
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL,
    signature_b64 TEXT NOT NULL,
    key_id TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, seq),
    UNIQUE (tenant_id, event_id),
    UNIQUE (tenant_id, entry_hash)
);
"""


class LedgerUnavailableError(RuntimeError):
    """Raised when LEDGER_STRICT_PG=1 is active and PostgreSQL is unavailable."""


def validate_tenant_id(tenant_id: Optional[str]) -> str:
    slug = (tenant_id or DEFAULT_TENANT_ID).strip().lower()
    if slug == DEFAULT_TENANT_ID:
        return DEFAULT_TENANT_ID
    if not TENANT_SLUG_RE.match(slug):
        raise ValueError(
            "Invalid tenant_id: must match ^[a-z0-9][a-z0-9_-]{1,39}$"
        )
    return slug


def _is_truthy(val: Optional[str]) -> bool:
    if val is None:
        return False
    return val.strip().lower() in {"1", "true", "yes", "on"}


def build_envelope(
    *,
    seq: int,
    event_id: str,
    event_type: str,
    timestamp: str,
    prev_hash: str,
    canonical_payload_sha256: str,
) -> dict[str, Any]:
    return {
        "canonical_payload_sha256": canonical_payload_sha256,
        "event_id": event_id,
        "event_type": event_type,
        "prev_hash": prev_hash,
        "seq": seq,
        "timestamp": timestamp,
    }


def build_checkpoint_envelope(
    *,
    tenant_id: str,
    checkpoint_seq: int,
    through_entry_seq: int,
    head_hash: str,
    merkle_root: str,
    prev_checkpoint_hash: str,
    anchored_at: str,
) -> dict[str, Any]:
    return {
        "anchored_at": anchored_at,
        "checkpoint_seq": checkpoint_seq,
        "head_hash": head_hash,
        "merkle_root": merkle_root,
        "prev_checkpoint_hash": prev_checkpoint_hash,
        "tenant_id": tenant_id,
        "through_entry_seq": through_entry_seq,
    }


def compute_checkpoint_record(
    *,
    tenant_id: str,
    checkpoint_seq: int,
    entries: list[dict[str, Any]],
    prev_checkpoint_hash: str,
    keypair: Ed25519KeyPair,
    anchored_at: Optional[str] = None,
) -> dict[str, Any]:
    clean_tenant = validate_tenant_id(tenant_id)
    ts = anchored_at or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entry_hashes = [str(e["entry_hash"]) for e in entries]
    head_hash = entry_hashes[-1] if entry_hashes else GENESIS_HASH
    through_seq = int(entries[-1]["seq"]) if entries else 0
    merkle_root = compute_merkle_root(entry_hashes) if entry_hashes else GENESIS_HASH

    envelope = build_checkpoint_envelope(
        tenant_id=clean_tenant,
        checkpoint_seq=checkpoint_seq,
        through_entry_seq=through_seq,
        head_hash=head_hash,
        merkle_root=merkle_root,
        prev_checkpoint_hash=prev_checkpoint_hash,
        anchored_at=ts,
    )
    canonical_env = canonicalize_json(envelope)
    checkpoint_hash = sha256_hex(canonical_env)
    signature_b64 = keypair.sign_b64(canonical_env.encode("utf-8"))
    rfc3161_imprint = sha256_hex(bytes.fromhex(merkle_root))

    return {
        "tenant_id": clean_tenant,
        "checkpoint_seq": checkpoint_seq,
        "through_entry_seq": through_seq,
        "head_hash": head_hash,
        "merkle_root": merkle_root,
        "prev_checkpoint_hash": prev_checkpoint_hash,
        "checkpoint_hash": checkpoint_hash,
        "rfc3161_message_imprint_sha256": rfc3161_imprint,
        "anchored_at": ts,
        "key_id": keypair.key_id,
        "signature_b64": signature_b64,
    }


def verify_checkpoint(checkpoint: dict[str, Any], public_key_b64: str) -> bool:
    envelope = build_checkpoint_envelope(
        tenant_id=str(checkpoint.get("tenant_id", DEFAULT_TENANT_ID)),
        checkpoint_seq=int(checkpoint.get("checkpoint_seq", 0)),
        through_entry_seq=int(checkpoint.get("through_entry_seq", 0)),
        head_hash=str(checkpoint.get("head_hash", "")),
        merkle_root=str(checkpoint.get("merkle_root", "")),
        prev_checkpoint_hash=str(checkpoint.get("prev_checkpoint_hash", "")),
        anchored_at=str(checkpoint.get("anchored_at", "")),
    )
    canonical_env = canonicalize_json(envelope)
    recomputed_hash = sha256_hex(canonical_env)
    if not hmac.compare_digest(recomputed_hash, str(checkpoint.get("checkpoint_hash", ""))):
        return False
    return Ed25519KeyPair.verify_with_public_key_b64(
        public_key_b64,
        canonical_env.encode("utf-8"),
        str(checkpoint.get("signature_b64", "")),
    )


def compute_entry_record(
    *,
    seq: int,
    event_id: str,
    event_type: str,
    payload: dict[str, Any],
    prev_hash: str,
    keypair: Ed25519KeyPair,
    timestamp: Optional[str] = None,
    tenant_id: str = DEFAULT_TENANT_ID,
) -> dict[str, Any]:
    ts = timestamp or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    canonical_payload = canonicalize_json(payload)
    payload_sha256 = sha256_hex(canonical_payload)
    envelope = build_envelope(
        seq=seq,
        event_id=event_id,
        event_type=event_type,
        timestamp=ts,
        prev_hash=prev_hash,
        canonical_payload_sha256=payload_sha256,
    )
    canonical_envelope = canonicalize_json(envelope)
    entry_hash = sha256_hex(canonical_envelope)
    signature_b64 = keypair.sign_b64(canonical_envelope.encode("utf-8"))
    record: dict[str, Any] = {
        "seq": seq,
        "event_id": event_id,
        "event_type": event_type,
        "timestamp": ts,
        "canonical_payload_sha256": payload_sha256,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "signature_b64": signature_b64,
        "key_id": keypair.key_id,
        "payload": payload,
    }
    if tenant_id != DEFAULT_TENANT_ID:
        record["tenant_id"] = tenant_id
    return record


def verify_chain(
    entries: list[dict[str, Any]],
    public_key_b64: str,
    expected_start_prev_hash: str = GENESIS_HASH,
    expected_start_seq: int = 1,
) -> dict[str, Any]:
    """Deterministically verify canonical payload digests, hash-chaining, and Ed25519 signatures."""
    errors: list[dict[str, Any]] = []
    expected_prev = expected_start_prev_hash
    expected_seq = expected_start_seq

    for idx, entry in enumerate(entries):
        seq = entry.get("seq")
        event_id = entry.get("event_id")
        event_type = entry.get("event_type")
        timestamp = entry.get("timestamp")
        prev_hash = entry.get("prev_hash", "")
        claimed_payload_hash = entry.get("canonical_payload_sha256", "")
        claimed_entry_hash = entry.get("entry_hash", "")
        signature_b64 = entry.get("signature_b64", "")
        payload = entry.get("payload")

        if seq != expected_seq:
            errors.append(
                {
                    "index": idx,
                    "seq": seq,
                    "reason": "sequence_gap",
                    "detail": f"Expected seq {expected_seq}, got {seq}",
                }
            )

        if not hmac.compare_digest(str(prev_hash), expected_prev):
            errors.append(
                {
                    "index": idx,
                    "seq": seq,
                    "reason": "broken_prev_hash",
                    "detail": f"Expected prev_hash {expected_prev}, got {prev_hash}",
                }
            )

        try:
            recomputed_payload_hash = sha256_hex(canonicalize_json(payload))
        except Exception as exc:
            errors.append(
                {
                    "index": idx,
                    "seq": seq,
                    "reason": "invalid_payload_json",
                    "detail": str(exc),
                }
            )
            recomputed_payload_hash = ""

        if recomputed_payload_hash and not hmac.compare_digest(
            str(claimed_payload_hash), recomputed_payload_hash
        ):
            errors.append(
                {
                    "index": idx,
                    "seq": seq,
                    "reason": "payload_hash_mismatch",
                    "detail": "Payload digest does not match canonical_payload_sha256",
                }
            )

        envelope = build_envelope(
            seq=int(seq) if isinstance(seq, int) else -1,
            event_id=str(event_id or ""),
            event_type=str(event_type or ""),
            timestamp=str(timestamp or ""),
            prev_hash=str(prev_hash or ""),
            canonical_payload_sha256=str(claimed_payload_hash or ""),
        )
        canonical_envelope = canonicalize_json(envelope)
        recomputed_entry_hash = sha256_hex(canonical_envelope)

        if not hmac.compare_digest(str(claimed_entry_hash), recomputed_entry_hash):
            errors.append(
                {
                    "index": idx,
                    "seq": seq,
                    "reason": "entry_hash_mismatch",
                    "detail": "Envelope SHA-256 does not match entry_hash",
                }
            )

        sig_ok = Ed25519KeyPair.verify_with_public_key_b64(
            public_key_b64, canonical_envelope.encode("utf-8"), str(signature_b64)
        )
        if not sig_ok:
            errors.append(
                {
                    "index": idx,
                    "seq": seq,
                    "reason": "invalid_ed25519_signature",
                    "detail": "Ed25519 signature verification failed for canonical envelope",
                }
            )

        expected_prev = str(claimed_entry_hash)
        expected_seq = (int(seq) + 1) if isinstance(seq, int) else (expected_seq + 1)

    entry_hashes = [str(e.get("entry_hash", GENESIS_HASH)) for e in entries]
    head_hash = entry_hashes[-1] if entry_hashes else expected_start_prev_hash
    merkle_root = compute_merkle_root(entry_hashes) if entry_hashes else GENESIS_HASH

    return {
        "verified": len(errors) == 0,
        "checked_count": len(entries),
        "head_hash": head_hash,
        "merkle_root": merkle_root,
        "public_key_b64": public_key_b64,
        "errors": errors,
    }


def _default_pg_conn_factory() -> Optional[Callable[[], Any]]:
    pg_host = os.environ.get("PGHOST", "").strip()
    if not pg_host:
        return None
    try:
        import psycopg  # type: ignore

        return lambda: psycopg.connect(
            host=pg_host,
            port=int(os.environ.get("PGPORT", "5432")),
            dbname=os.environ.get("PGDATABASE", "postgres"),
            user=os.environ.get("PGUSER", "postgres"),
            password=os.environ.get("PGPASSWORD", ""),
        )
    except ImportError:
        pass
    try:
        import psycopg2  # type: ignore

        return lambda: psycopg2.connect(
            host=pg_host,
            port=int(os.environ.get("PGPORT", "5432")),
            dbname=os.environ.get("PGDATABASE", "postgres"),
            user=os.environ.get("PGUSER", "postgres"),
            password=os.environ.get("PGPASSWORD", ""),
        )
    except ImportError:
        return None


class LedgerService:
    """Multi-tenant cryptographic ledger supporting PostgreSQL 16 FOR UPDATE locking and fcntl JSONL fallback."""

    def __init__(
        self,
        *,
        keypair: Optional[Ed25519KeyPair] = None,
        strict_pg: Optional[bool] = None,
        jsonl_path: Optional[str | Path] = None,
        pg_conn_factory: Optional[Callable[[], Any]] = None,
    ) -> None:
        self.keypair = keypair or Ed25519KeyPair.from_env_or_ephemeral()
        self.strict_pg = (
            strict_pg
            if strict_pg is not None
            else _is_truthy(os.environ.get("LEDGER_STRICT_PG"))
        )
        default_jsonl = os.environ.get("LEDGER_JSONL_PATH", "data/ledger.jsonl").strip()
        self.jsonl_path = Path(jsonl_path or default_jsonl).resolve()
        self.tenants_dir = (self.jsonl_path.parent / "tenants").resolve()
        self.pg_conn_factory = (
            pg_conn_factory if pg_conn_factory is not None else _default_pg_conn_factory()
        )

        if self.strict_pg and self.pg_conn_factory is None:
            raise LedgerUnavailableError(
                "LEDGER_STRICT_PG=1 is enabled, but PostgreSQL connection factory is not configured"
            )

    @property
    def backend_mode(self) -> str:
        return "postgresql" if self.pg_conn_factory is not None else "jsonl_flock"

    def _resolve_tenant_jsonl(self, tenant_id: str) -> Path:
        clean_tenant = validate_tenant_id(tenant_id)
        if clean_tenant == DEFAULT_TENANT_ID:
            return self.jsonl_path
        candidate = (self.tenants_dir / f"{clean_tenant}.jsonl").resolve()
        if not str(candidate).startswith(str(self.tenants_dir) + os.sep):
            raise ValueError("Path confinement violation for tenant_id")
        return candidate

    def _resolve_checkpoint_jsonl(self, tenant_id: str) -> Path:
        target = self._resolve_tenant_jsonl(tenant_id)
        return target.with_suffix(".checkpoints.jsonl")

    def init_pg_schema(self) -> None:
        if self.pg_conn_factory is None:
            if self.strict_pg:
                raise LedgerUnavailableError("PostgreSQL required in LEDGER_STRICT_PG=1 mode")
            return
        conn = self.pg_conn_factory()
        try:
            cur = conn.cursor()
            cur.execute(PG_SCHEMA_SQL)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def append_event(
        self,
        *,
        event_id: str,
        event_type: str,
        payload: dict[str, Any],
        timestamp: Optional[str] = None,
        tenant_id: str = DEFAULT_TENANT_ID,
    ) -> tuple[dict[str, Any], bool]:
        """Append an event atomically for tenant_id. Returns (entry, created_new)."""
        if not event_id or not isinstance(event_id, str):
            raise ValueError("event_id must be a non-empty string")
        if not event_type or not isinstance(event_type, str):
            raise ValueError("event_type must be a non-empty string")
        clean_tenant = validate_tenant_id(tenant_id)

        if self.pg_conn_factory is not None:
            return self._append_pg(
                event_id=event_id,
                event_type=event_type,
                payload=payload,
                timestamp=timestamp,
                tenant_id=clean_tenant,
            )

        if self.strict_pg:
            raise LedgerUnavailableError(
                "Fail-closed: LEDGER_STRICT_PG=1 forbids local JSONL fallback"
            )

        return self._append_jsonl(
            event_id=event_id,
            event_type=event_type,
            payload=payload,
            timestamp=timestamp,
            tenant_id=clean_tenant,
        )

    def _append_pg(
        self,
        *,
        event_id: str,
        event_type: str,
        payload: dict[str, Any],
        timestamp: Optional[str],
        tenant_id: str,
    ) -> tuple[dict[str, Any], bool]:
        try:
            conn = self.pg_conn_factory()  # type: ignore[misc]
        except Exception as exc:
            if self.strict_pg:
                raise LedgerUnavailableError("PostgreSQL connection failed in strict mode") from exc
            return self._append_jsonl(
                event_id=event_id,
                event_type=event_type,
                payload=payload,
                timestamp=timestamp,
                tenant_id=tenant_id,
            )

        try:
            cur = conn.cursor()
            if tenant_id == DEFAULT_TENANT_ID:
                # Preserve exact canonical row-level pessimistic lock for default chain
                cur.execute("SELECT head_hash FROM ledger_chain_head WHERE id=1 FOR UPDATE")
                head_row = cur.fetchone()
                if not head_row:
                    cur.execute(
                        "INSERT INTO ledger_chain_head (id, head_hash, seq) VALUES (1, %s, 0)",
                        (GENESIS_HASH,),
                    )
                    prev_hash = GENESIS_HASH
                else:
                    prev_hash = str(head_row[0]).strip()
            else:
                # Per-tenant row-level pessimistic lock (zero cross-tenant lock contention)
                cur.execute(
                    "INSERT INTO ledger_tenant_heads (tenant_id, head_hash, seq) VALUES (%s, %s, 0) ON CONFLICT (tenant_id) DO NOTHING",
                    (tenant_id, GENESIS_HASH),
                )
                cur.execute(
                    "SELECT head_hash FROM ledger_tenant_heads WHERE tenant_id = %s FOR UPDATE",
                    (tenant_id,),
                )
                t_row = cur.fetchone()
                prev_hash = str(t_row[0]).strip() if t_row else GENESIS_HASH

            if tenant_id == DEFAULT_TENANT_ID:
                cur.execute(
                    """
                    SELECT seq, event_id, event_type, timestamp, canonical_payload_sha256,
                           prev_hash, entry_hash, signature_b64, key_id, payload_json
                    FROM ledger_entries
                    WHERE event_id = %s
                    """,
                    (event_id,),
                )
            else:
                cur.execute(
                    """
                    SELECT seq, event_id, event_type, timestamp, canonical_payload_sha256,
                           prev_hash, entry_hash, signature_b64, key_id, payload_json
                    FROM ledger_entries
                    WHERE tenant_id = %s AND event_id = %s
                    """,
                    (tenant_id, event_id),
                )
            existing = cur.fetchone()
            if existing is not None:
                conn.commit()
                raw_payload = existing[9]
                parsed_payload = (
                    json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
                )
                found_entry: dict[str, Any] = {
                    "seq": int(existing[0]),
                    "event_id": str(existing[1]),
                    "event_type": str(existing[2]),
                    "timestamp": str(existing[3]),
                    "canonical_payload_sha256": str(existing[4]),
                    "prev_hash": str(existing[5]),
                    "entry_hash": str(existing[6]),
                    "signature_b64": str(existing[7]),
                    "key_id": str(existing[8]),
                    "payload": parsed_payload,
                }
                if tenant_id != DEFAULT_TENANT_ID:
                    found_entry["tenant_id"] = tenant_id
                return found_entry, False

            if tenant_id == DEFAULT_TENANT_ID:
                cur.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM ledger_entries")
            else:
                cur.execute(
                    "SELECT COALESCE(MAX(seq), 0) + 1 FROM ledger_entries WHERE tenant_id = %s",
                    (tenant_id,),
                )
            seq_row = cur.fetchone()
            next_seq = int(seq_row[0]) if seq_row and seq_row[0] is not None else 1

            record = compute_entry_record(
                seq=next_seq,
                event_id=event_id,
                event_type=event_type,
                payload=payload,
                prev_hash=prev_hash,
                keypair=self.keypair,
                timestamp=timestamp,
                tenant_id=tenant_id,
            )

            if tenant_id == DEFAULT_TENANT_ID:
                cur.execute(
                    """
                    INSERT INTO ledger_entries (
                        seq, event_id, event_type, timestamp, canonical_payload_sha256,
                        prev_hash, entry_hash, signature_b64, key_id, payload_json
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        record["seq"],
                        record["event_id"],
                        record["event_type"],
                        record["timestamp"],
                        record["canonical_payload_sha256"],
                        record["prev_hash"],
                        record["entry_hash"],
                        record["signature_b64"],
                        record["key_id"],
                        canonicalize_json(record["payload"]),
                    ),
                )
                cur.execute(
                    """
                    UPDATE ledger_chain_head
                    SET head_hash = %s, seq = %s, updated_at = CURRENT_TIMESTAMP
                    WHERE id = 1
                    """,
                    (record["entry_hash"], record["seq"]),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO ledger_entries (
                        tenant_id, seq, event_id, event_type, timestamp, canonical_payload_sha256,
                        prev_hash, entry_hash, signature_b64, key_id, payload_json
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        tenant_id,
                        record["seq"],
                        record["event_id"],
                        record["event_type"],
                        record["timestamp"],
                        record["canonical_payload_sha256"],
                        record["prev_hash"],
                        record["entry_hash"],
                        record["signature_b64"],
                        record["key_id"],
                        canonicalize_json(record["payload"]),
                    ),
                )
                cur.execute(
                    """
                    UPDATE ledger_tenant_heads
                    SET head_hash = %s, seq = %s, updated_at = CURRENT_TIMESTAMP
                    WHERE tenant_id = %s
                    """,
                    (record["entry_hash"], record["seq"], tenant_id),
                )
            conn.commit()
            return record, True
        except Exception as exc:
            conn.rollback()
            if self.strict_pg:
                raise LedgerUnavailableError("PostgreSQL transaction failed in strict mode") from exc
            raise
        finally:
            conn.close()

    def _append_jsonl(
        self,
        *,
        event_id: str,
        event_type: str,
        payload: dict[str, Any],
        timestamp: Optional[str],
        tenant_id: str,
    ) -> tuple[dict[str, Any], bool]:
        target_path = self._resolve_tenant_jsonl(tenant_id)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = target_path.with_suffix(target_path.suffix + ".lock")

        with open(lock_path, "a+", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                existing_entries: list[dict[str, Any]] = []
                if target_path.exists():
                    with open(target_path, "r", encoding="utf-8") as rf:
                        for raw_line in rf:
                            stripped = raw_line.strip()
                            if stripped:
                                existing_entries.append(json.loads(stripped))

                for entry in existing_entries:
                    if entry.get("event_id") == event_id:
                        return entry, False

                prev_hash = (
                    str(existing_entries[-1]["entry_hash"])
                    if existing_entries
                    else GENESIS_HASH
                )
                next_seq = (int(existing_entries[-1]["seq"]) + 1) if existing_entries else 1

                record = compute_entry_record(
                    seq=next_seq,
                    event_id=event_id,
                    event_type=event_type,
                    payload=payload,
                    prev_hash=prev_hash,
                    keypair=self.keypair,
                    timestamp=timestamp,
                    tenant_id=tenant_id,
                )

                with open(target_path, "a", encoding="utf-8") as af:
                    af.write(canonicalize_json(record) + "\n")
                    af.flush()
                    os.fsync(af.fileno())

                return record, True
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def get_entries(self, limit: int = 50, tenant_id: str = DEFAULT_TENANT_ID) -> list[dict[str, Any]]:
        bounded_limit = max(1, min(int(limit), 500))
        clean_tenant = validate_tenant_id(tenant_id)

        if self.pg_conn_factory is not None:
            conn = self.pg_conn_factory()
            try:
                cur = conn.cursor()
                if clean_tenant == DEFAULT_TENANT_ID:
                    cur.execute(
                        """
                        SELECT seq, event_id, event_type, timestamp, canonical_payload_sha256,
                               prev_hash, entry_hash, signature_b64, key_id, payload_json
                        FROM ledger_entries
                        ORDER BY seq ASC
                        LIMIT %s
                        """,
                        (bounded_limit,),
                    )
                else:
                    cur.execute(
                        """
                        SELECT seq, event_id, event_type, timestamp, canonical_payload_sha256,
                               prev_hash, entry_hash, signature_b64, key_id, payload_json
                        FROM ledger_entries
                        WHERE tenant_id = %s
                        ORDER BY seq ASC
                        LIMIT %s
                        """,
                        (clean_tenant, bounded_limit),
                    )
                rows = cur.fetchall()
                result: list[dict[str, Any]] = []
                for r in rows:
                    raw_payload = r[9]
                    parsed_payload = (
                        json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
                    )
                    entry_obj: dict[str, Any] = {
                        "seq": int(r[0]),
                        "event_id": str(r[1]),
                        "event_type": str(r[2]),
                        "timestamp": str(r[3]),
                        "canonical_payload_sha256": str(r[4]),
                        "prev_hash": str(r[5]),
                        "entry_hash": str(r[6]),
                        "signature_b64": str(r[7]),
                        "key_id": str(r[8]),
                        "payload": parsed_payload,
                    }
                    if clean_tenant != DEFAULT_TENANT_ID:
                        entry_obj["tenant_id"] = clean_tenant
                    result.append(entry_obj)
                return result
            finally:
                conn.close()

        if self.strict_pg:
            raise LedgerUnavailableError("PostgreSQL required in LEDGER_STRICT_PG=1 mode")

        target_path = self._resolve_tenant_jsonl(clean_tenant)
        if not target_path.exists():
            return []

        lock_path = target_path.with_suffix(target_path.suffix + ".lock")
        with open(lock_path, "a+", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_SH)
            try:
                entries: list[dict[str, Any]] = []
                with open(target_path, "r", encoding="utf-8") as rf:
                    for line in rf:
                        stripped = line.strip()
                        if stripped:
                            entries.append(json.loads(stripped))
                return entries[:bounded_limit]
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def get_all_entries(self, tenant_id: str = DEFAULT_TENANT_ID) -> list[dict[str, Any]]:
        return self.get_entries(limit=500, tenant_id=tenant_id)

    def create_merkle_checkpoint(self, tenant_id: str = DEFAULT_TENANT_ID) -> dict[str, Any]:
        clean_tenant = validate_tenant_id(tenant_id)
        entries = self.get_all_entries(tenant_id=clean_tenant)
        ckpt_path = self._resolve_checkpoint_jsonl(clean_tenant)
        ckpt_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = ckpt_path.with_suffix(".lock")

        with open(lock_path, "a+", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                existing: list[dict[str, Any]] = []
                if ckpt_path.exists():
                    with open(ckpt_path, "r", encoding="utf-8") as rf:
                        for line in rf:
                            if line.strip():
                                existing.append(json.loads(line.strip()))

                prev_ckpt_hash = (
                    str(existing[-1]["checkpoint_hash"]) if existing else GENESIS_HASH
                )
                next_ckpt_seq = (int(existing[-1]["checkpoint_seq"]) + 1) if existing else 1
                checkpoint = compute_checkpoint_record(
                    tenant_id=clean_tenant,
                    checkpoint_seq=next_ckpt_seq,
                    entries=entries,
                    prev_checkpoint_hash=prev_ckpt_hash,
                    keypair=self.keypair,
                )
                with open(ckpt_path, "a", encoding="utf-8") as af:
                    af.write(canonicalize_json(checkpoint) + "\n")
                    af.flush()
                    os.fsync(af.fileno())
                return checkpoint
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def get_merkle_checkpoints(self, tenant_id: str = DEFAULT_TENANT_ID) -> list[dict[str, Any]]:
        clean_tenant = validate_tenant_id(tenant_id)
        ckpt_path = self._resolve_checkpoint_jsonl(clean_tenant)
        if not ckpt_path.exists():
            return []
        out: list[dict[str, Any]] = []
        with open(ckpt_path, "r", encoding="utf-8") as rf:
            for line in rf:
                if line.strip():
                    out.append(json.loads(line.strip()))
        return out

    def export_audit_bundle(
        self, limit: int = 50, tenant_id: str = DEFAULT_TENANT_ID
    ) -> dict[str, Any]:
        clean_tenant = validate_tenant_id(tenant_id)
        entries = self.get_entries(limit=limit, tenant_id=clean_tenant)
        entry_hashes = [str(e["entry_hash"]) for e in entries]
        merkle_root = compute_merkle_root(entry_hashes) if entry_hashes else GENESIS_HASH
        proofs = [
            {
                "seq": e["seq"],
                "entry_hash": e["entry_hash"],
                "merkle_proof": build_merkle_proof(entry_hashes, idx),
            }
            for idx, e in enumerate(entries)
        ]
        verification = verify_chain(entries, self.keypair.public_key_b64)
        checkpoints = self.get_merkle_checkpoints(tenant_id=clean_tenant)
        return {
            "schema_version": "imb-ledger-audit-bundle/v1",
            "issuer": "IMB Labs / The Total Authority LLC",
            "tenant_id": clean_tenant,
            "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "algorithm": "Ed25519",
            "canonicalization": "RFC-8785-JCS",
            "hash_function": "SHA-256",
            "public_key_b64": self.keypair.public_key_b64,
            "public_key_hex": self.keypair.public_key_hex,
            "key_id": self.keypair.key_id,
            "genesis_hash": GENESIS_HASH,
            "head_hash": verification["head_hash"],
            "merkle_root": merkle_root,
            "entry_count": len(entries),
            "verified": verification["verified"],
            "entries": entries,
            "merkle_proofs": proofs,
            "merkle_checkpoints": checkpoints,
        }
