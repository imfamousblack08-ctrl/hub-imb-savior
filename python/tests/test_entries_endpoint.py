"""Tests for /v1/ledger/entries, /v1/ledger/pubkey, /healthz, and Signed Audit Bundle export."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.ed25519_crypto import Ed25519KeyPair
from src.ledger import GENESIS_HASH, LedgerService
from src.webhook import LedgerHTTPApp


class EntriesEndpointTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.jsonl_path = Path(self.tmp_dir.name) / "ledger.jsonl"
        self.keypair = Ed25519KeyPair(bytes(range(10, 42)))
        self.ledger = LedgerService(
            keypair=self.keypair,
            strict_pg=False,
            jsonl_path=self.jsonl_path,
        )
        self.app = LedgerHTTPApp(ledger=self.ledger, webhook_secret="whsec_entries_test")

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_empty_ledger_returns_genesis_head_and_healthy_state(self) -> None:
        status, entries_resp = self.app.handle_entries("limit=50")
        self.assertEqual(status, 200)
        self.assertEqual(entries_resp["count"], 0)
        self.assertEqual(entries_resp["head_hash"], GENESIS_HASH)

        h_status, h_resp = self.app.handle_healthz()
        self.assertEqual(h_status, 200)
        self.assertEqual(h_resp["status"], "ok")
        self.assertTrue(h_resp["chain_verified"])

    def test_entries_pagination_and_bounds_validation(self) -> None:
        for idx in range(1, 8):
            self.ledger.append_event(
                event_id=f"evt_page_{idx}",
                event_type="checkout.session.async_payment_succeeded",
                payload={"id": f"evt_page_{idx}", "seq_hint": idx},
            )

        status, resp = self.app.handle_entries("limit=3")
        self.assertEqual(status, 200)
        self.assertEqual(resp["count"], 3)
        self.assertEqual([e["seq"] for e in resp["entries"]], [1, 2, 3])

        bad_status, _ = self.app.handle_entries("limit=0")
        self.assertEqual(bad_status, 422)

        over_status, _ = self.app.handle_entries("limit=9999")
        self.assertEqual(over_status, 422)

        nan_status, _ = self.app.handle_entries("limit=abc")
        self.assertEqual(nan_status, 400)

    def test_pubkey_and_audit_bundle_branding_and_schema(self) -> None:
        self.ledger.append_event(
            event_id="evt_bundle_1",
            event_type="payment_intent.payment_failed",
            payload={"id": "evt_bundle_1", "reason": "insufficient_funds"},
        )
        p_status, pub = self.app.handle_pubkey()
        self.assertEqual(p_status, 200)
        self.assertEqual(pub["algorithm"], "Ed25519")
        self.assertEqual(pub["issuer"], "IMB Labs / The Total Authority LLC")
        self.assertEqual(len(bytes.fromhex(pub["public_key_hex"])), 32)

        bundle = self.ledger.export_audit_bundle(limit=50)
        self.assertEqual(bundle["schema_version"], "imb-ledger-audit-bundle/v1")
        self.assertEqual(bundle["issuer"], "IMB Labs / The Total Authority LLC")
        self.assertTrue(bundle["verified"])
        self.assertEqual(bundle["entry_count"], 1)
        self.assertEqual(len(bundle["merkle_proofs"]), 1)


if __name__ == "__main__":
    unittest.main()
