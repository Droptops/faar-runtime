"""Authenticated callback ingress tests; keys are ephemeral and no network is used."""

import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from support import (
    AUTH,
    NOW,
    attest_pair,
    build_mock_runtime,
    grant,
    intent,
    risk,
    temp_path,
    trust,
)

from faar.canonical import canonical_hash
from faar.consent import ApprovalCallback, ApprovalIngress
from faar.models import IntentState
from faar.store import ApprovalConflict, SQLiteIntentStore


class ConsentIngressTests(unittest.TestCase):
    def setUp(self):
        self.db = SQLiteIntentStore(temp_path(self))
        self.addCleanup(self.db.close)
        self.g, self.i = grant(), intent()
        self.db.provision_grant(self.g, canonical_hash(self.g), require_approval=True)
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.ingress = ApprovalIngress(self.db, public, {"human-1": self.i.principal_id})
        self.cb = ApprovalCallback(
            "human-1",
            self.i.principal_id,
            canonical_hash(self.i),
            canonical_hash(self.g),
            1,
            1,
            "approval-1",
            datetime.now(UTC) + timedelta(minutes=5),
        )

    def submit(self, cb=None, *, signature=None, intent_value=None, grant_value=None):
        cb = cb or self.cb
        self.ingress.approve(
            cb,
            signature if signature is not None else self.key.sign(cb.signing_bytes()),
            intent_value or self.i,
            grant_value or self.g,
        )

    def test_valid_issuance_and_replay(self):
        self.submit()
        with self.assertRaises(ApprovalConflict):
            self.submit()
        t = trust()
        runtime, venue, *_ = build_mock_runtime(self.db, t)
        r = risk()
        aa, ra = attest_pair(t, self.i, AUTH, r, NOW)
        result = runtime.process(
            self.i, AUTH, self.g, r, authority_attestation=aa, risk_attestation=ra, now=NOW
        )
        self.assertEqual(result.state, IntentState.FINALIZED)
        self.assertEqual(venue.execute_call_count(self.i.intent_id, principal_id=self.i.principal_id), 1)

    def test_wrong_identity_and_snapshot_are_rejected(self):
        for cb in (
            replace(self.cb, human_id="other"),
            replace(self.cb, principal_id="other"),
            replace(self.cb, intent_hash="wrong"),
            replace(self.cb, grant_hash="wrong"),
        ):
            with self.subTest(cb=cb), self.assertRaises(ValueError):
                self.submit(cb)
        with self.assertRaises(ValueError):
            self.submit(intent_value=replace(self.i, metadata={"changed": True}))
        with self.assertRaises(ValueError):
            self.submit(grant_value=replace(self.g, version=self.g.version + 1))
        self.submit()

    def test_signature_binds_every_field_and_pinned_key(self):
        signature = self.key.sign(self.cb.signing_bytes())
        for cb in (
            replace(self.cb, human_id="other"),
            replace(self.cb, principal_id="other"),
            replace(self.cb, intent_hash="other"),
            replace(self.cb, grant_hash="other"),
            replace(self.cb, epoch=2),
            replace(self.cb, attempt=2),
            replace(self.cb, approval_id="other"),
            replace(self.cb, expires_at=self.cb.expires_at + timedelta(seconds=1)),
        ):
            with self.subTest(cb=cb), self.assertRaises(ValueError):
                self.submit(cb, signature=signature)
        with self.assertRaises(ValueError):
            self.submit(signature=Ed25519PrivateKey.generate().sign(self.cb.signing_bytes()))
        self.submit()

    def test_expired_and_stale_callbacks_rejected(self):
        with self.assertRaises(ValueError):
            self.submit(replace(self.cb, expires_at=datetime.now(UTC) - timedelta(seconds=1)))
        with self.assertRaises(ApprovalConflict):
            self.submit(replace(self.cb, epoch=2))
        with self.assertRaises(ApprovalConflict):
            self.submit(replace(self.cb, attempt=2))
        self.submit()
