"""Offline v2 signoff with a real SQLite claim, ephemeral keys and a mock venue."""
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from faar.canonical import canonical_hash, canonical_json
from faar.consent import ApprovalCallback, ApprovalIngress
from faar.evidence import AttestedContext, EvidencePolicy, Fact, Snapshot, ExpectedEffect
from faar.models import IntentState
from faar.store import ApprovalConflict, GrantConflict, SQLiteIntentStore
from support import AUTH, NOW, PRINCIPAL, attest_pair, build_mock_runtime, grant, intent, risk, temp_path, trust


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.path = temp_path(self)
        self.i, self.g, self.t = intent(), grant(), trust()
        self.context = self.attested()
        self.snapshot = Snapshot(
            self.context, "permit-test",
            (Fact("fee", "USD 1", "ledger", NOW, NOW + timedelta(seconds=10)),
             Fact("quote", "satisfied", "ledger", NOW, NOW + timedelta(seconds=10))),
            ("fee",), ("quote",),
            (ExpectedEffect("swap", "router:approved", "USD 50"),),
        )
        self.policy = EvidencePolicy(self.t.public_verifier(), frozenset({"ledger"}),
                                     lambda *_: self.snapshot, clock=lambda: NOW)
        self.db = SQLiteIntentStore(self.path, evidence_policy=self.policy)
        self.addCleanup(self.db.close)
        self.db.provision_grant(self.g, canonical_hash(self.g), require_evidence=True)
        self.key = Ed25519PrivateKey.generate()
        self.ingress = ApprovalIngress(self.db, self.key.public_key().public_bytes_raw(), {"alice": PRINCIPAL})
        self.base = ApprovalCallback("alice", PRINCIPAL, canonical_hash(self.i), canonical_hash(self.g),
                                     1, 1, "signoff", NOW + timedelta(seconds=12))
        self.cb, self.view = self.ingress.prepare(self.base, self.i, self.g)
        self.signature = self.key.sign(self.cb.signing_bytes())

    def attested(self, r=None, authority=AUTH):
        r = r or risk()
        return AttestedContext(authority, r, *attest_pair(self.t, self.i, authority, r))

    def approve(self):
        self.ingress.approve_evidence(self.cb, self.signature, self.i, self.g)

    def run_case(self, allowed=False, context=None, store=None):
        ctx = context or self.context
        db = store or self.db
        runtime, venue, *_ = build_mock_runtime(db, self.t)
        result = runtime.process(self.i, ctx.authority, self.g, ctx.risk,
                                 authority_attestation=ctx.authority_attestation,
                                 risk_attestation=ctx.risk_attestation, now=NOW)
        self.assertEqual(result.state, IntentState.FINALIZED if allowed else IntentState.FAILED_SAFE)
        if not allowed:
            self.assertIn("PERMIT_APPROVAL_REQUIRED", result.reason_codes)
        self.assertEqual(venue.execute_call_count(self.i.intent_id, principal_id=PRINCIPAL), int(allowed))
        self.assertEqual(db.permit_counts(self.i.intent_id), (int(allowed), int(allowed)))
        self.assertEqual(db._conn.execute("SELECT count(*) FROM attempt_approvals WHERE permit_id IS NOT NULL")
                         .fetchone()[0], int(allowed))
        self.assertTrue(db.verify_evidence_chain(self.i.intent_id))

    def test_valid_and_single_use(self):
        self.assertIn("USD 1", self.view)
        self.assertIn("router:approved", self.view)
        self.assertIn("risk-test", self.view)
        self.cb.check_presentation(self.view)
        with self.assertRaisesRegex(ValueError, "PRESENTATION_MISMATCH"):
            self.cb.check_presentation(self.view.replace("USD 1", "USD 0"))
        self.approve()
        with self.assertRaises(ApprovalConflict):
            self.approve()
        self.run_case(True)

    def test_no_v1_or_policy_downgrade(self):
        legacy = replace(self.base, expires_at=datetime.now(UTC) + timedelta(minutes=5))
        with self.assertRaises(ApprovalConflict):
            self.ingress.approve(legacy, self.key.sign(legacy.signing_bytes()), self.i, self.g)
        for g in (self.g, replace(self.g, version=2)):
            with self.assertRaises(GrantConflict):
                self.db.provision_grant(g, canonical_hash(g), require_approval=True)
        self.run_case()

    def test_legacy_writer_cannot_claim(self):
        self.approve()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db._conn.execute("UPDATE attempt_approvals SET permit_id='old'")
        self.run_case(True)

    def test_legacy_grant_and_prelinked_claim(self):
        newer = replace(self.g, version=2)
        conn = self.db._conn
        conn.execute(
            "INSERT INTO grants(grant_id,version,principal_id,grant_hash,grant_json,"
            "runtime_status,runtime_epoch,fence_counter,provisioned_at) VALUES(?,?,?,?,?,'ACTIVE',1,0,?)",
            (newer.grant_id, newer.version, PRINCIPAL, canonical_hash(newer), canonical_json(newer), NOW.isoformat()),
        )
        with self.assertRaises(GrantConflict):
            self.db.provision_grant(newer, canonical_hash(newer), require_approval=True)
        self.db.provision_grant(newer, canonical_hash(newer), require_evidence=True)
        # Simulate a legacy insert containing a permit ID instead of a later UPDATE.
        conn.execute(
            "INSERT INTO attempt_approvals VALUES('old',?,2,1,?,?,1,?,'old-permit')",
            (newer.grant_id, self.i.intent_id, canonical_hash(self.i), self.base.expires_at.isoformat()),
        )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "PERMIT_EVIDENCE_REQUIRED"):
            conn.execute(
                "INSERT INTO execution_permits(permit_id,intent_id,principal_id,grant_id,grant_version,"
                "grant_epoch,fence_token,permit_hash,issued_at) VALUES('old-permit',?,?,?,2,1,1,'hash',?)",
                (self.i.intent_id, PRINCIPAL, newer.grant_id, NOW.isoformat()),
            )
        self.assertEqual(self.db.permit_counts(self.i.intent_id), (0, 0))

    def test_failed_permit_insert_rolls_back_both_claims(self):
        self.approve()
        self.db._conn.execute(
            "CREATE TRIGGER simulate_failure BEFORE INSERT ON execution_permits "
            "BEGIN SELECT RAISE(ABORT, 'simulated permit failure'); END"
        )
        runtime, venue, *_ = build_mock_runtime(self.db, self.t)
        c = self.context
        result = runtime.process(self.i, c.authority, self.g, c.risk, authority_attestation=c.authority_attestation,
                                 risk_attestation=c.risk_attestation, now=NOW)
        self.assertEqual(result.state, IntentState.FAILED_SAFE)
        self.assertIn("EXECUTION_PERMIT_EXCEPTION", result.reason_codes)
        for table in ("attempt_approvals", "evidence_approvals"):
            claim, = self.db._conn.execute(f"SELECT permit_id FROM {table}").fetchone()
            self.assertIsNone(claim)
        self.assertEqual(self.db.permit_counts(self.i.intent_id), (0, 0))
        self.assertEqual(venue.execute_call_count(self.i.intent_id, principal_id=PRINCIPAL), 0)
        self.assertNotIn("attempt_approval_claimed", [e["event_type"] for e in self.db.evidence(self.i.intent_id)])

    def test_reopen_requires_independent_policy(self):
        self.approve()
        other = SQLiteIntentStore(self.path)
        self.addCleanup(other.close)
        self.run_case(store=other)

    def test_signed_lies_and_signature_reuse(self):
        for field in ("manifest_hash", "risk_hash", "presentation_hash", "prerequisites_hash",
                      "disclosures_hash", "effects_hash"):
            bad = replace(self.cb, **{field: "0" * 64})
            for sig in (self.signature, self.key.sign(bad.signing_bytes())):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    self.ingress.approve_evidence(bad, sig, self.i, self.g)
        with self.assertRaises(ValueError):
            self.ingress.approve_evidence(self.cb, self.key.sign(self.base.signing_bytes()), self.i, self.g)
        self.assertEqual(self.db._conn.execute("SELECT count(*) FROM attempt_approvals").fetchone()[0], 0)
        self.approve()

    def test_incomplete_evidence_cannot_be_prepared(self):
        s = self.snapshot
        fee, quote = s.facts
        for facts in ((fee,), (quote,), (fee, fee, quote), (fee, replace(quote, value="pending")),
                      (replace(fee, source="guest"), quote), (replace(fee, valid_until=NOW), quote),
                      (replace(fee, observed_at=NOW + timedelta(seconds=1)), quote)):
            self.snapshot = replace(s, facts=facts)
            with self.assertRaises(ValueError):
                self.ingress.prepare(self.base, self.i, self.g)
        self.snapshot = replace(s, effects=())
        with self.assertRaises(ValueError):
            self.ingress.prepare(self.base, self.i, self.g)
        self.snapshot = replace(s, context=replace(self.context, risk=risk(state_version=9)))
        with self.assertRaises(ValueError):
            self.ingress.prepare(self.base, self.i, self.g)

    def test_risk_refresh_after_signoff(self):
        self.approve()
        self.run_case(context=self.attested(risk(state_version=2)))

    def test_reason_change_after_signoff(self):
        self.approve()
        self.run_case(context=self.attested(authority=replace(AUTH, reason_codes=("changed",))))

    def test_disclosure_drift_after_signoff(self):
        self.approve()
        fee, quote = self.snapshot.facts
        self.snapshot = replace(self.snapshot, facts=(replace(fee, value="USD 2"), quote))
        self.run_case()

    def test_expiry_inside_permit_window(self):
        fee, quote = self.snapshot.facts
        self.snapshot = replace(self.snapshot, facts=(replace(fee, valid_until=NOW + timedelta(seconds=5)), quote))
        self.cb, _ = self.ingress.prepare(self.base, self.i, self.g)
        self.signature = self.key.sign(self.cb.signing_bytes())
        self.approve()
        self.run_case()

    def test_expired_permit_window(self):
        with self.assertRaises(ValueError):
            self.policy.current(self.i, self.g, 1, 1, through=NOW)

    def test_misleading_primary_effect(self):
        for field, value in (("action", "pay"), ("amount", "USD 5"), ("target", "elsewhere")):
            effect = replace(self.snapshot.effects[0], **{field: value})
            wrong = replace(self.snapshot, effects=(effect,))
            with self.subTest(field=field), self.assertRaises(ValueError):
                replace(self.policy, resolve=lambda *_: wrong).current(self.i, self.g, 1, 1)

    def test_changed_before_callback(self):
        self.snapshot = replace(self.snapshot, effects=self.snapshot.effects +
                                (ExpectedEffect("notify", "partner", "none"),))
        with self.assertRaisesRegex(ValueError, "APPROVAL_EVIDENCE_MISMATCH"):
            self.approve()
        self.run_case()

    def test_mismatched_permit_signer(self):
        self.snapshot = replace(self.snapshot, permit_signer="other")
        self.cb, _ = self.ingress.prepare(self.base, self.i, self.g)
        self.signature = self.key.sign(self.cb.signing_bytes())
        self.approve()
        self.run_case()
