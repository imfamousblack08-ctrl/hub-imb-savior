"""Tests for /v1/ledger/verify tamper detection, Ed25519 signatures, and Merkle proofs."""

from __future__ import annotations

import base64
import copy
import tempfile
import unittest
from pathlib import Path

from src.canonical import build_merkle_proof, compute_merkle_root, verify_merkle_proof
from src.ed25519_crypto import Ed25519KeyPair
from src.ledger import LedgerService
from src.webhook import LedgerHTTPApp


class VerifyEndpointTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.jsonl_path = Path(self.tmp_dir.name) / "ledger.jsonl"
        seed = bytes([42] * 32)
        self.keypair = Ed25519KeyPair(seed)
        self.ledger = LedgerService(
            keypair=self.keypair,
            strict_pg=False,
            jsonl_path=self.jsonl_path,
        )
        self.app = LedgerHTTPApp(ledger=self.ledger, webhook_secret="whsec_verify_test")

        for i in range(1, 5):
            self.ledger.append_event(
                event_id=f"evt_verify_{i}",
                event_type="checkout.session.completed",
                payload={
                    "id": f"evt_verify_{i}",
                    "type": "checkout.session.completed",
                    "amount_cents": i * 5000,
                    "currency": "usd",
                },
                timestamp=f"2026-12-06T01:00:0{i}Z",
            )

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_valid_chain_verifies_cleanly_200(self) -> None:
        status, resp = self.app.handle_verify()
        self.assertEqual(status, 200)
        self.assertTrue(resp["verified"])
        self.assertEqual(resp["checked_count"], 4)
        self.assertEqual(resp["errors"], [])

    def test_single_bit_payload_tampering_detected_409(self) -> None:
        entries = copy.deepcopy(self.ledger.get_entries(limit=50))
        entries[1]["payload"]["amount_cents"] += 1
        status, resp = self.app.handle_verify(
            {"entries": entries, "public_key_b64": self.keypair.public_key_b64}
        )
        self.assertEqual(status, 409)
        self.assertFalse(resp["verified"])
        reasons = {err["reason"] for err in resp["errors"]}
        self.assertIn("payload_hash_mismatch", reasons)

    def test_broken_prev_hash_chain_link_detected_409(self) -> None:
        entries = copy.deepcopy(self.ledger.get_entries(limit=50))
        flipped = ("f" if entries[2]["prev_hash"][0] != "f" else "0") + entries[2]["prev_hash"][1:]
        entries[2]["prev_hash"] = flipped
        status, resp = self.app.handle_verify(
            {"entries": entries, "public_key_b64": self.keypair.public_key_b64}
        )
        self.assertEqual(status, 409)
        self.assertFalse(resp["verified"])
        reasons = {err["reason"] for err in resp["errors"]}
        self.assertIn("broken_prev_hash", reasons)
        self.assertIn("entry_hash_mismatch", reasons)
        self.assertIn("invalid_ed25519_signature", reasons)

    def test_tampered_ed25519_signature_detected_409(self) -> None:
        entries = copy.deepcopy(self.ledger.get_entries(limit=50))
        sig_raw = bytearray(base64.b64decode(entries[0]["signature_b64"]))
        sig_raw[0] ^= 0x01
        entries[0]["signature_b64"] = base64.b64encode(bytes(sig_raw)).decode("ascii")

        status, resp = self.app.handle_verify(
            {"entries": entries, "public_key_b64": self.keypair.public_key_b64}
        )
        self.assertEqual(status, 409)
        self.assertFalse(resp["verified"])
        reasons = {err["reason"] for err in resp["errors"]}
        self.assertIn("invalid_ed25519_signature", reasons)

    def test_merkle_inclusion_proof_roundtrip_and_tamper_rejection(self) -> None:
        entries = self.ledger.get_entries(limit=50)
        hashes = [e["entry_hash"] for e in entries]
        root = compute_merkle_root(hashes)
        for idx, eh in enumerate(hashes):
            proof = build_merkle_proof(hashes, idx)
            self.assertTrue(verify_merkle_proof(eh, proof, root))
            tampered_hash = ("a" if eh[0] != "a" else "b") + eh[1:]
            self.assertFalse(verify_merkle_proof(tampered_hash, proof, root))


if __name__ == "__main__":
    unittest.main()
