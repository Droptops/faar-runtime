"""Approval regression tests use only the simulated gateway and ephemeral SQLite."""
import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from datetime import timedelta

from faar.adapters import MockMode
from faar.canonical import canonical_hash, canonical_json
from faar.models import IntentState
from faar.store import ApprovalConflict, GrantConflict, SQLiteIntentStore
from support import Clock, AUTH, NOW, PRINCIPAL, attest_pair, build_mock_runtime, grant, intent, risk, temp_path, trust


class AttemptApprovalTests(unittest.TestCase):
    def setUp(self):
        self.path = temp_path(self)
        self.db = SQLiteIntentStore(self.path)
        self.addCleanup(self.db.close)
        self.g = grant()
        self.i = intent()
        self.db.provision_grant(self.g, canonical_hash(self.g), require_approval=True)
        self.trust = trust()
        self.runtime, self.venue, *_ = build_mock_runtime(self.db, self.trust)

    def approve(self, *, db=None, **kwargs):
        fields = dict(approval_id="approved-01", attempt=1, epoch=1, expires_at=NOW + timedelta(seconds=10))
        (db or self.db).approve_attempt(self.i, self.g, **(fields | kwargs))

    def execute(self, proposal=None):
        i = proposal or self.i
        r = risk()
        aa, ra = attest_pair(self.trust, i, AUTH, r, NOW)
        return self.runtime.process(i, AUTH, self.g, r, authority_attestation=aa, risk_attestation=ra, now=NOW)

    def assert_blocked(self, proposal=None):
        result = self.execute(proposal)
        self.assertEqual(result.state, IntentState.FAILED_SAFE)
        self.assertIn("PERMIT_APPROVAL_REQUIRED", result.reason_codes)
        self.assertEqual(self.venue.execute_call_count(self.i.intent_id, principal_id=PRINCIPAL), 0)

    def test_missing_approval_after_reopen(self):
        other = SQLiteIntentStore(self.path)
        self.addCleanup(other.close)
        with self.assertRaises(GrantConflict):
            other.provision_grant(self.g, canonical_hash(self.g))
        self.assert_blocked()

    def test_exact_callback_once_across_connections(self):
        other = SQLiteIntentStore(self.path)
        self.addCleanup(other.close)
        self.approve(db=other)
        with self.assertRaises(ApprovalConflict):
            self.approve(approval_id="duplicate")
        self.assertEqual(self.execute().state, IntentState.FINALIZED)
        self.assertTrue(self.execute().replayed)
        self.assertEqual(self.venue.execute_call_count(self.i.intent_id, principal_id=PRINCIPAL), 1)
        with self.assertRaises(ApprovalConflict):
            self.approve(db=other, attempt=2)
        self.assertTrue(self.db.verify_evidence_chain(self.i.intent_id))

    def test_valid_but_changed_economic_action(self):
        self.approve()
        self.assert_blocked(replace(self.i, payload={**self.i.payload, "amount_usd": "40"}))

    def test_privilege_change_same_economic_request(self):
        self.approve()
        self.assert_blocked(replace(self.i, metadata={"mode": "elevated"}))

    def test_approval_cannot_expire_inside_permit_window(self):
        self.approve(expires_at=NOW + timedelta(seconds=5))
        self.assert_blocked()

    def test_future_attempt_does_not_cover_first(self):
        with self.assertRaises(ApprovalConflict):
            self.approve(attempt=2)
        self.assert_blocked()

    def test_stale_callback_after_pause_resume(self):
        self.approve()
        for status in ("PAUSED", "ACTIVE"):
            self.db.set_grant_status(PRINCIPAL, self.g.grant_id, self.g.version, status)
        with self.assertRaises(ApprovalConflict):
            self.approve(approval_id="late")
        self.assert_blocked()

    def test_unused_expired_approval_requires_new_epoch(self):
        self.approve(expires_at=NOW - timedelta(seconds=1))
        with self.assertRaises(ApprovalConflict):
            self.approve(approval_id="replacement")
        for status in ("PAUSED", "ACTIVE"):
            self.db.set_grant_status(PRINCIPAL, self.g.grant_id, self.g.version, status)
        _, epoch, _ = self.db.get_grant_control(PRINCIPAL, self.g.grant_id, self.g.version)
        with self.assertRaises(ApprovalConflict):
            self.approve(epoch=epoch)  # Never recycle the old approval ID.
        self.approve(epoch=epoch, approval_id="fresh")
        self.assertEqual(self.execute().state, IntentState.FINALIZED)
        self.assertEqual(self.venue.execute_call_count(self.i.intent_id, principal_id=PRINCIPAL), 1)

    def test_revocation_fences_outstanding_approved_permit(self):
        self.approve()
        other = SQLiteIntentStore(self.path)
        self.addCleanup(other.close)
        original = self.venue.execute

        def revoke_before_consume(request, permit):
            other.set_grant_status(PRINCIPAL, self.g.grant_id, self.g.version, "REVOKED")
            return original(request, permit)

        self.venue.execute = revoke_before_consume
        outcome = self.execute()
        self.assertIn("EXECUTION_DETERMINISTIC_FAILURE", outcome.reason_codes)
        self.assertEqual(self.venue.successful_effect_count(self.i.intent_id, principal_id=PRINCIPAL), 0)

    def test_upgrade_cannot_remove_approval(self):
        newer = replace(self.g, version=2)
        with self.assertRaises(GrantConflict):
            self.db.provision_grant(newer, canonical_hash(newer))
        self.db.provision_grant(newer, canonical_hash(newer), require_approval=True)

    def test_legacy_grant_provision_inherits_approval(self):
        self.g = replace(self.g, version=2)
        self.i = replace(self.i, grant_version=2)
        # A client using the original grants schema has no policy argument.
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute(
                "INSERT INTO grants(grant_id,version,principal_id,grant_hash,grant_json,"
                "runtime_status,runtime_epoch,fence_counter,provisioned_at) VALUES(?,?,?,?,?,?,1,0,?)",
                (self.g.grant_id, self.g.version, self.g.principal_id, canonical_hash(self.g),
                 canonical_json(self.g), self.g.status.value, NOW.isoformat()),
            )
        self.assert_blocked()
        self.db.provision_grant(self.g, canonical_hash(self.g), require_approval=True)

    def test_retry_requires_new_approval(self):
        self.retry_case(approve_retry=False)

    def test_reapproved_retry_preserves_intent(self):
        self.retry_case(approve_retry=True)

    def retry_case(self, *, approve_retry):
        clock = Clock()
        runtime, venue, *_ = build_mock_runtime(
            self.db, self.trust, mode=MockMode.TIMEOUT_BEFORE_EFFECT, runtime_clock=clock,
            venue_clock=clock, max_permit_ttl_seconds=1,
        )

        def submit():
            rs = risk(observed_at=clock())
            aa, ra = attest_pair(self.trust, self.i, AUTH, rs, clock())
            return runtime.process(self.i, AUTH, self.g, rs, authority_attestation=aa, risk_attestation=ra, now=clock())

        self.approve()
        self.assertEqual(submit().state, IntentState.UNKNOWN)
        clock.advance(4)
        venue.set_mode(MockMode.SUCCESS)
        if approve_retry:
            self.approve(approval_id="second", attempt=2)
        outcome = submit()
        if approve_retry:
            self.assertEqual(outcome.state, IntentState.FINALIZED)
        else:
            self.assertIn("PERMIT_APPROVAL_REQUIRED", outcome.reason_codes)
        self.assertEqual(venue.successful_effect_count(self.i.intent_id, principal_id=PRINCIPAL), int(approve_retry))

    def test_database_rejects_legacy_permit_write_without_claim(self):
        # Simulate a client without approval support using the old INSERT.
        with sqlite3.connect(self.path) as conn:
            try:
                with self.assertRaisesRegex(sqlite3.IntegrityError, "PERMIT_APPROVAL_REQUIRED"):
                    conn.execute(
                        "INSERT INTO execution_permits(permit_id,intent_id,principal_id,grant_id,grant_version,"
                        "grant_epoch,fence_token,permit_hash,issued_at) VALUES(?,?,?,?,?,?,?,?,?)",
                        ("old", self.i.intent_id, PRINCIPAL, self.g.grant_id, self.g.version, 1, 1, "hash", NOW.isoformat()),
                    )
            finally:
                conn.rollback()
        conn.close()
