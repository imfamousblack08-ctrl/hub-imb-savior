"""Cross-repo integration & B2B audit teardown tests (Gate 3)."""

from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from audit_offer.gateway_compat import verify_gateway_ledger_compatibility
from audit_offer.teardown import generate_commercial_teardown_report
from src.ed25519_crypto import Ed25519KeyPair
from src.ledger import LedgerService
from src.webhook import LedgerHTTPApp


class CommercialAuditReadinessTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.jsonl_path = Path(self.tmp_dir.name) / "audit_ledger.jsonl"
        self.keypair = Ed25519KeyPair(bytes(range(50, 82)))
        self.ledger = LedgerService(
            keypair=self.keypair,
            strict_pg=False,
            jsonl_path=self.jsonl_path,
        )
        self.app = LedgerHTTPApp(ledger=self.ledger, webhook_secret="whsec_gateway_compat")

        self.ledger.append_event(
            event_id="evt_b2b_1",
            event_type="checkout.session.completed",
            payload={"id": "evt_b2b_1", "amount_total": 480000, "currency": "usd"},
        )
        self.ledger.append_event(
            event_id="evt_b2b_2",
            event_type="checkout.session.async_payment_succeeded",
            payload={"id": "evt_b2b_2", "amount_total": 125000, "currency": "usd"},
        )

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_imb_guard_gateway_healthz_and_verify_compatibility(self) -> None:
        compat = verify_gateway_ledger_compatibility(app=self.app)
        self.assertTrue(compat["compatible"])
        self.assertEqual(compat["issuer"], "IMB Labs / The Total Authority LLC")
        self.assertEqual(compat["entry_count"], 2)
        for check_name, passed in compat["checks"].items():
            self.assertTrue(passed, f"Gateway compatibility check failed: {check_name}")

    def test_b2b_teardown_produces_clean_client_ready_summary_for_valid_bundle(self) -> None:
        bundle = self.ledger.export_audit_bundle(limit=50)
        report = generate_commercial_teardown_report(bundle)

        self.assertEqual(report["verdict"], "VERIFIED")
        self.assertTrue(report["verified"])
        self.assertEqual(report["prepared_by"], "IMB Labs / The Total Authority LLC")
        self.assertEqual(report["findings_count"], 0)
        self.assertIn("IMB Labs / The Total Authority LLC", report["markdown_summary"])
        self.assertIn("**VERIFIED**", report["markdown_summary"])

    def test_b2b_teardown_pinpoints_tampered_receipt_and_merkle_mismatch(self) -> None:
        bundle = copy.deepcopy(self.ledger.export_audit_bundle(limit=50))
        bundle["entries"][1]["payload"]["amount_total"] = 1
        report = generate_commercial_teardown_report(bundle)

        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertFalse(report["verified"])
        self.assertGreaterEqual(report["findings_count"], 1)
        self.assertIn("**TAMPERED**", report["markdown_summary"])
        self.assertIn("payload_hash_mismatch", report["markdown_summary"])


if __name__ == "__main__":
    unittest.main()
