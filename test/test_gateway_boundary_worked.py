"""Worked controls for a gateway granting authority only at its host boundary."""
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from faar.canonical import canonical_hash
from faar.consent import ApprovalCallback, ApprovalIngress
from faar.models import IntentState
from faar.store import SQLiteIntentStore
from support import AUTH, NOW, PRINCIPAL, attest_pair, build_mock_runtime, grant, intent, risk, temp_path, trust


class GatewayBoundaryWorkedTests(unittest.TestCase):
    def setUp(self):
        self.db = SQLiteIntentStore(temp_path(self))
        self.addCleanup(self.db.close)
        self.grant, self.intent = grant(), intent()
        self.db.provision_grant(self.grant, canonical_hash(self.grant), require_approval=True)
        self.trust = trust()
        self.runtime, self.venue, *_ = build_mock_runtime(self.db, self.trust)
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.ingress = ApprovalIngress(self.db, public, {"human-1": PRINCIPAL})
        self.callback = ApprovalCallback("human-1", PRINCIPAL, canonical_hash(self.intent),
                                         canonical_hash(self.grant), 1, 1, "gateway-approval",
                                         datetime.now(UTC) + timedelta(minutes=5))

    def process(self, proposal):
        snapshot = risk()
        aa, ra = attest_pair(self.trust, proposal, AUTH, snapshot, NOW)
        return self.runtime.process(proposal, AUTH, self.grant, snapshot,
                                    authority_attestation=aa, risk_attestation=ra, now=NOW)

    def approve(self):
        self.ingress.approve(self.callback, self.key.sign(self.callback.signing_bytes()),
                             self.intent, self.grant)

    def count(self):
        return self.venue.execute_call_count(self.intent.intent_id, principal_id=PRINCIPAL)

    def test_authentication_rejection_is_not_authority(self):
        with self.assertRaises(ValueError):
            self.ingress.approve(self.callback, b"", self.intent, self.grant)
        result = self.process(self.intent)
        self.assertEqual(result.state, IntentState.FAILED_SAFE)
        self.assertIn("PERMIT_APPROVAL_REQUIRED", result.reason_codes)
        self.assertEqual(self.count(), 0)

    def test_approval_is_bound_to_the_exact_snapshot(self):
        self.approve()
        changed = replace(self.intent, payload={**self.intent.payload, "amount_usd": "40"})
        result = self.process(changed)
        self.assertEqual(result.state, IntentState.FAILED_SAFE)
        self.assertIn("PERMIT_APPROVAL_REQUIRED", result.reason_codes)
        self.assertEqual(self.count(), 0)

    def test_valid_approved_operation_dispatches_once(self):
        self.approve()
        self.assertEqual(self.process(self.intent).state, IntentState.FINALIZED)
        self.assertTrue(self.process(self.intent).replayed)
        self.assertEqual(self.count(), 1)


if __name__ == "__main__":
    unittest.main()
