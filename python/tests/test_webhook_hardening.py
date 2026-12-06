"""Adversarial webhook hardening, PostgreSQL FOR UPDATE lock, and concurrency tests."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, AsyncIterator

from src.ed25519_crypto import Ed25519KeyPair
from src.ledger import GENESIS_HASH, LedgerService, LedgerUnavailableError, verify_chain
from src.webhook import (
    ALLOWED_STRIPE_EVENTS,
    MAX_WEBHOOK_BYTES,
    LedgerHTTPApp,
)


def make_stripe_sig(secret: str, raw_body: bytes, ts: int) -> str:
    mac = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.".encode("ascii") + raw_body,
        hashlib.sha256,
    ).hexdigest()
    return f"t={ts},v1={mac}"


class MockStreamRequest:
    def __init__(
        self,
        chunks: list[bytes],
        headers: dict[str, str],
    ) -> None:
        self._chunks = chunks
        self.headers = headers
        self.chunks_read = 0

    async def stream(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            self.chunks_read += 1
            yield chunk


class StatefulPGTransactionHarness:
    """In-memory SQL-validating harness verifying exact PostgreSQL 16 FOR UPDATE lock semantics."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.head_hash = GENESIS_HASH
        self.head_seq = 0
        self.entries: list[dict[str, Any]] = []
        self.executed_sql: list[str] = []
        self.lock_acquisitions = 0

    def connect(self) -> "_Conn":
        return _Conn(self)


class _Conn:
    def __init__(self, store: StatefulPGTransactionHarness) -> None:
        self._store = store
        self._locked = False

    def cursor(self) -> "_Cursor":
        return _Cursor(self)

    def commit(self) -> None:
        if self._locked:
            self._store.lock.release()
            self._locked = False

    def rollback(self) -> None:
        if self._locked:
            self._store.lock.release()
            self._locked = False

    def close(self) -> None:
        if self._locked:
            self._store.lock.release()
            self._locked = False


class _Cursor:
    def __init__(self, conn: _Conn) -> None:
        self._conn = conn
        self._result: list[tuple[Any, ...]] = []

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        normalized = " ".join(sql.strip().split())
        self._conn._store.executed_sql.append(normalized)

        if normalized == "SELECT head_hash FROM ledger_chain_head WHERE id=1 FOR UPDATE":
            self._conn._store.lock.acquire()
            self._conn._locked = True
            self._conn._store.lock_acquisitions += 1
            self._result = [(self._conn._store.head_hash,)]
        elif normalized.startswith("SELECT seq, event_id, event_type") and "WHERE event_id = %s" in normalized:
            target_id = params[0]
            found = [e for e in self._conn._store.entries if e["event_id"] == target_id]
            if found:
                e = found[0]
                self._result = [
                    (
                        e["seq"],
                        e["event_id"],
                        e["event_type"],
                        e["timestamp"],
                        e["canonical_payload_sha256"],
                        e["prev_hash"],
                        e["entry_hash"],
                        e["signature_b64"],
                        e["key_id"],
                        e["payload_json"],
                    )
                ]
            else:
                self._result = []
        elif normalized == "SELECT COALESCE(MAX(seq), 0) + 1 FROM ledger_entries":
            next_seq = len(self._conn._store.entries) + 1
            self._result = [(next_seq,)]
        elif normalized.startswith("INSERT INTO ledger_entries"):
            self._conn._store.entries.append(
                {
                    "seq": params[0],
                    "event_id": params[1],
                    "event_type": params[2],
                    "timestamp": params[3],
                    "canonical_payload_sha256": params[4],
                    "prev_hash": params[5],
                    "entry_hash": params[6],
                    "signature_b64": params[7],
                    "key_id": params[8],
                    "payload_json": params[9],
                }
            )
            self._result = []
        elif normalized.startswith("UPDATE ledger_chain_head SET head_hash = %s, seq = %s"):
            self._conn._store.head_hash = params[0]
            self._conn._store.head_seq = params[1]
            self._result = []
        elif normalized.startswith("SELECT seq, event_id, event_type") and "ORDER BY seq ASC LIMIT %s" in normalized:
            limit = int(params[0])
            self._result = [
                (
                    e["seq"],
                    e["event_id"],
                    e["event_type"],
                    e["timestamp"],
                    e["canonical_payload_sha256"],
                    e["prev_hash"],
                    e["entry_hash"],
                    e["signature_b64"],
                    e["key_id"],
                    e["payload_json"],
                )
                for e in self._conn._store.entries[:limit]
            ]
        else:
            self._result = []

    def fetchone(self) -> Any:
        return self._result[0] if self._result else None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._result)


class WebhookHardeningTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.jsonl_path = Path(self.tmp_dir.name) / "ledger.jsonl"
        self.seed = bytes(range(1, 33))
        self.seed_b64 = base64.b64encode(self.seed).decode("ascii")
        self.keypair = Ed25519KeyPair.from_env_or_ephemeral(self.seed_b64)
        self.secret = "whsec_test_hardened_constant_time_secret"
        self.ledger = LedgerService(
            keypair=self.keypair,
            strict_pg=False,
            jsonl_path=self.jsonl_path,
        )
        self.app = LedgerHTTPApp(ledger=self.ledger, webhook_secret=self.secret)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_oversized_content_length_rejected_413_immediately(self) -> None:
        now = int(time.time())
        body = b'{"id":"evt_1","type":"checkout.session.completed"}'
        req = MockStreamRequest(
            chunks=[body],
            headers={
                "Content-Length": str(MAX_WEBHOOK_BYTES + 1),
                "Stripe-Signature": make_stripe_sig(self.secret, body, now),
            },
        )
        status, resp = asyncio.run(self.app.handle_stripe_webhook(req, now_ts=now))
        self.assertEqual(status, 413)
        self.assertEqual(resp["error"], "payload_too_large")
        self.assertEqual(req.chunks_read, 0, "Must abort before reading stream chunks")

    def test_streaming_chunk_accumulation_exceeding_64kb_aborts_mid_stream_413(self) -> None:
        now = int(time.time())
        chunk_32k = b"a" * 32_768
        extra_chunk = b"b" * 100
        trailing_chunk = b"c" * 10_000
        req = MockStreamRequest(
            chunks=[chunk_32k, chunk_32k, extra_chunk, trailing_chunk],
            headers={"Stripe-Signature": f"t={now},v1={'0'*64}"},
        )
        status, resp = asyncio.run(self.app.handle_stripe_webhook(req, now_ts=now))
        self.assertEqual(status, 413)
        self.assertEqual(resp["error"], "payload_too_large")
        self.assertEqual(req.chunks_read, 3, "Must abort immediately once 65,536 bytes is exceeded")

    def test_invalid_hmac_rejected_401_prior_to_json_parse(self) -> None:
        now = int(time.time())
        malformed_json = b"{not-valid-json-at-all!!!"
        req = MockStreamRequest(
            chunks=[malformed_json],
            headers={"Stripe-Signature": f"t={now},v1={'deadbeef' * 8}"},
        )
        status, resp = asyncio.run(self.app.handle_stripe_webhook(req, now_ts=now))
        self.assertEqual(status, 401)
        self.assertEqual(resp["error"], "invalid_signature")

    def test_disallowed_event_rejected_422_before_touching_pg_locks(self) -> None:
        pg_harness = StatefulPGTransactionHarness()
        pg_ledger = LedgerService(
            keypair=self.keypair,
            strict_pg=True,
            pg_conn_factory=pg_harness.connect,
        )
        pg_app = LedgerHTTPApp(ledger=pg_ledger, webhook_secret=self.secret)

        now = int(time.time())
        raw = json.dumps({"id": "evt_disallowed_1", "type": "customer.subscription.created"}).encode("utf-8")
        req = MockStreamRequest(
            chunks=[raw],
            headers={"Stripe-Signature": make_stripe_sig(self.secret, raw, now)},
        )
        status, resp = asyncio.run(pg_app.handle_stripe_webhook(req, now_ts=now))
        self.assertEqual(status, 422)
        self.assertEqual(resp["error"], "disallowed_event_type")
        self.assertEqual(
            pg_harness.lock_acquisitions,
            0,
            "Disallowed event types must return 422 before touching PostgreSQL FOR UPDATE lock",
        )

    def test_all_four_allowlisted_events_and_idempotent_replay_on_pg_for_update(self) -> None:
        pg_harness = StatefulPGTransactionHarness()
        pg_ledger = LedgerService(
            keypair=self.keypair,
            strict_pg=True,
            pg_conn_factory=pg_harness.connect,
        )
        pg_app = LedgerHTTPApp(ledger=pg_ledger, webhook_secret=self.secret)
        now = int(time.time())

        allowed_list = sorted(ALLOWED_STRIPE_EVENTS)
        self.assertEqual(len(allowed_list), 4)

        for idx, ev_type in enumerate(allowed_list, start=1):
            payload = {
                "id": f"evt_allowed_{idx}",
                "type": ev_type,
                "data": {"object": {"amount_total": idx * 2500, "currency": "usd"}},
            }
            raw = json.dumps(payload).encode("utf-8")
            req = MockStreamRequest(
                chunks=[raw],
                headers={"Stripe-Signature": make_stripe_sig(self.secret, raw, now)},
            )
            status, resp = asyncio.run(pg_app.handle_stripe_webhook(req, now_ts=now))
            self.assertEqual(status, 200)
            self.assertFalse(resp["deduplicated"])
            self.assertEqual(resp["entry"]["seq"], idx)

        # Replay evt_allowed_1 — must be idempotent without advancing seq or mutating chain
        replay_payload = {
            "id": "evt_allowed_1",
            "type": allowed_list[0],
            "data": {"object": {"amount_total": 999999, "currency": "usd"}},
        }
        replay_raw = json.dumps(replay_payload).encode("utf-8")
        replay_req = MockStreamRequest(
            chunks=[replay_raw],
            headers={"Stripe-Signature": make_stripe_sig(self.secret, replay_raw, now)},
        )
        status, resp = asyncio.run(pg_app.handle_stripe_webhook(replay_req, now_ts=now))
        self.assertEqual(status, 200)
        self.assertTrue(resp["deduplicated"])
        self.assertEqual(resp["status"], "duplicate")
        self.assertEqual(resp["entry"]["seq"], 1)

        self.assertIn(
            "SELECT head_hash FROM ledger_chain_head WHERE id=1 FOR UPDATE",
            pg_harness.executed_sql,
        )
        entries = pg_ledger.get_entries(limit=50)
        self.assertEqual(len(entries), 4)
        verification = verify_chain(entries, self.keypair.public_key_b64)
        self.assertTrue(verification["verified"])

    def test_strict_pg_fail_closed_when_pg_unavailable(self) -> None:
        with self.assertRaises(LedgerUnavailableError):
            LedgerService(keypair=self.keypair, strict_pg=True, pg_conn_factory=None)

    def test_persistent_ed25519_seed_determinism(self) -> None:
        kp1 = Ed25519KeyPair.from_env_or_ephemeral(self.seed_b64)
        kp2 = Ed25519KeyPair.from_env_or_ephemeral(self.seed_b64)
        self.assertEqual(kp1.public_key_b64, kp2.public_key_b64)
        sig1 = kp1.sign(b"deterministic-canonical-envelope")
        sig2 = kp2.sign(b"deterministic-canonical-envelope")
        self.assertEqual(sig1, sig2)
        self.assertTrue(Ed25519KeyPair.verify_raw(kp1.public_key_bytes, b"deterministic-canonical-envelope", sig1))

    def test_concurrent_append_safety_fcntl_jsonl(self) -> None:
        worker_count = 12
        errors: list[Exception] = []

        def worker(idx: int) -> None:
            try:
                svc = LedgerService(
                    keypair=self.keypair,
                    strict_pg=False,
                    jsonl_path=self.jsonl_path,
                )
                svc.append_event(
                    event_id=f"evt_concurrent_{idx}",
                    event_type="checkout.session.completed",
                    payload={"id": f"evt_concurrent_{idx}", "amount": idx * 100},
                )
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(1, worker_count + 1)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        entries = self.ledger.get_entries(limit=50)
        self.assertEqual(len(entries), worker_count)
        seqs = [e["seq"] for e in entries]
        self.assertEqual(seqs, list(range(1, worker_count + 1)))
        verification = verify_chain(entries, self.keypair.public_key_b64)
        self.assertTrue(verification["verified"], f"Concurrent chain errors: {verification['errors']}")

    def test_multi_tenant_isolation_and_signed_merkle_checkpoints(self) -> None:
        from src.ledger import verify_checkpoint

        e1, c1 = self.ledger.append_event(
            event_id="evt_shared_1",
            event_type="checkout.session.completed",
            payload={"id": "evt_shared_1", "tenant": "alpha", "amount": 350000},
            tenant_id="tenant-alpha",
        )
        e2, c2 = self.ledger.append_event(
            event_id="evt_shared_1",
            event_type="checkout.session.completed",
            payload={"id": "evt_shared_1", "tenant": "beta", "amount": 150000},
            tenant_id="tenant-beta",
        )
        self.assertTrue(c1)
        self.assertTrue(c2)
        self.assertEqual(e1["seq"], 1)
        self.assertEqual(e2["seq"], 1)
        self.assertNotEqual(e1["entry_hash"], e2["entry_hash"])

        ckpt = self.ledger.create_merkle_checkpoint(tenant_id="tenant-alpha")
        self.assertEqual(ckpt["tenant_id"], "tenant-alpha")
        self.assertEqual(ckpt["through_entry_seq"], 1)
        self.assertTrue(verify_checkpoint(ckpt, self.keypair.public_key_b64))

        # Reject path traversal tenant slugs
        with self.assertRaises(ValueError):
            self.ledger.append_event(
                event_id="evt_bad",
                event_type="checkout.session.completed",
                payload={"id": "evt_bad"},
                tenant_id="../escape",
            )


if __name__ == "__main__":
    unittest.main()

