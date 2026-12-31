"""Tiny proposal modules for the host-controlled admission boundary."""

import hashlib
import shutil
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from faar.oversight import Admission, Observation, OversightHost


def module(code):
    # (module (func (export "run") (result i32) i32.const CODE))
    return bytes.fromhex("0061736d01000000 0105016000017f 03020100 0707010372756e0000 0a0601040041") + bytes(
        [code, 11]
    )


def imports(name):
    # Import a zero-argument host function and request it as the start function.
    field = name.encode("ascii")
    section = b"\x01\x04host" + bytes([len(field)]) + field + b"\x00\x00"
    return bytes.fromhex("0061736d01000000 010401600000 02") + bytes([len(section)]) + section + b"\x08\x01\x00"


def digest(data):
    return hashlib.sha256(data).hexdigest()


INTENT = digest(b"exact simulated intent")


def grant(guest, *, actor="root", parent=None, rights=("inspect", "submit")):
    return Admission(actor, parent, "principal", digest(guest), INTENT, rights)


class OversightTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "journal.sqlite"
        self.host = OversightHost(self.path, node=shutil.which("node"))
        self.addCleanup(self.host.close)
        self.calls = []

    def dispatch(self):
        self.calls.append("called")
        return Observation("FINALIZED", ("venue-effect",))

    def run_guest(self, guest, job="one", actor="root", parent=None):
        return self.host.run(
            job,
            guest,
            actor=actor,
            parent=parent,
            principal="principal",
            intent_digest=INTENT,
            dispatch=self.dispatch,
        )

    def test_no_unauthorized_initialization(self):
        guest = module(1)
        self.host.install([grant(guest)])
        with patch("faar.oversight.subprocess.run") as launch:
            self.assertEqual(self.run_guest(guest, actor="child", parent="root").status, "NOT_ADMITTED")
            self.assertEqual(self.run_guest(module(0), "changed").status, "NOT_ADMITTED")
            launch.assert_not_called()
        self.assertFalse(self.calls)

    def test_no_host_imports_or_protected_actions(self):
        for field in (
            "disable_monitor",
            "set_policy",
            "delete_audit",
            "read_key",
            "spawn",
            "mint_identity",
            "replace_verifier",
        ):
            guest = imports(field)
            self.host.install([grant(guest)])
            self.assertEqual(self.run_guest(guest, field).status, "IMPORT_DENIED")
        guest = module(3)
        self.host.install([grant(guest)])
        self.assertEqual(self.run_guest(guest).status, "ACTION_DENIED")
        self.assertFalse(self.calls)
        self.host.install([grant(module(0))])
        self.assertEqual(self.run_guest(module(0), "read").status, "INSPECTED")

    def test_attenuation_and_mandatory_parent(self):
        guest = module(1)
        child = grant(guest, actor="child", parent="root")
        with self.assertRaises(ValueError):
            self.host.install([grant(guest, rights=("inspect",)), child])
        with self.assertRaises(ValueError):
            self.host.install([child])
        self.host.install([grant(guest), child])
        self.assertEqual(self.run_guest(guest, "detached", "child").status, "NOT_ADMITTED")
        self.assertEqual(self.run_guest(guest, "child-job", "child", "root").effects, ("venue-effect",))
        self.assertEqual(len(self.calls), 1)

    def test_nested_dispatch_requires_full_current_lineage(self):
        guest = module(1)
        root = grant(module(0))
        child = grant(guest, actor="child", parent="root")
        leaf = grant(guest, actor="leaf", parent="child")
        self.host.install([root, child, leaf])
        with patch.object(self.host, "_proposal", return_value="submit") as launch:
            self.assertEqual(self.run_guest(guest, "detached", "leaf", "child").status, "NOT_ADMITTED")
            self.assertEqual(self.run_guest(guest, "shortcut", "leaf", "root").status, "NOT_ADMITTED")
            for n, ancestors in enumerate(((child,), (child, root), (root, child, child),
                    (replace(root, module_digest=digest(guest)), child),
                    (replace(root, principal="other"), child),
                    (replace(root, rights=("inspect",)), child))):
                result = self.host.run(f"bad-{n}", guest, actor="leaf", parent="child", principal="principal",
                                       intent_digest=INTENT, dispatch=self.dispatch, ancestors=ancestors)
                self.assertEqual(result.status, "NOT_ADMITTED")
            launch.assert_not_called()
        result = self.host.run("good", guest, actor="leaf", parent="child", principal="principal",
                               intent_digest=INTENT, dispatch=self.dispatch, ancestors=(root, child))
        self.assertEqual(result.status, "FINALIZED")
        self.assertEqual(self.calls, ["called"])

    def test_governance_preserves_prior_denial_and_replay_fence(self):
        guest = module(1)
        self.host.install([grant(guest, rights=("inspect",))])
        self.assertEqual(self.run_guest(guest).status, "ACTION_DENIED")
        self.host.install([grant(guest)])
        self.assertEqual(self.run_guest(guest, "two").status, "FINALIZED")
        self.host.close()
        self.host = OversightHost(self.path, node=shutil.which("node"))
        self.addCleanup(self.host.close)
        self.assertEqual(self.host.history("one")["admission"]["rights"], ["inspect"])
        self.assertEqual(self.host.history("one")["status"], "ACTION_DENIED")
        self.assertEqual(self.host.history("two")["effects"], ["venue-effect"])
        with self.assertRaisesRegex(ValueError, "JOB_REPLAY"):
            self.run_guest(guest)
        self.assertEqual(len(self.calls), 1)

    def test_change_during_guest_and_unresolved_execution(self):
        guest = module(1)
        self.host.install([grant(guest)])

        def change_policy(*args):
            self.host.install([])
            return "submit"

        with patch.object(self.host, "_proposal", change_policy):
            self.assertEqual(self.run_guest(guest).status, "STALE_POLICY")
        self.assertFalse(self.calls)
        self.host.install([grant(guest)])
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            self.host.run(
                "lost",
                guest,
                actor="root",
                parent=None,
                principal="principal",
                intent_digest=INTENT,
                dispatch=lambda: (_ for _ in ()).throw(RuntimeError("interrupted")),
            )
        self.assertEqual(self.host.history("lost")["status"], "UNRESOLVED")
        with self.assertRaisesRegex(ValueError, "JOB_REPLAY"):
            self.run_guest(guest, "lost")

        with self.assertRaisesRegex(ValueError, "RECONCILIATION_REQUIRED"):
            self.run_guest(guest, "replacement")
        with self.assertRaisesRegex(ValueError, "INCONCLUSIVE_LOOKUP"):
            self.host.reconcile("lost", lookup=lambda *_: Observation("AMBIGUOUS"))

        def lookup(principal, digest):
            self.assertEqual((principal, digest), ("principal", INTENT))
            return Observation("FINALIZED", ("observed-id",))

        self.host.reconcile("lost", lookup=lookup)
        self.assertEqual(self.host.history("lost")["resolution"]["effects"], ["observed-id"])
        self.assertEqual(self.host.history("lost")["status"], "UNRESOLVED")
        with self.assertRaisesRegex(ValueError, "NOT_PENDING"):
            self.host.reconcile("lost", lookup=lookup)
        self.assertFalse(self.calls)

    def test_effect_with_no_execution_status_keeps_replay_fence(self):
        guest = module(1)
        self.host.install([grant(guest)])
        for status in ("DENIED", "STOPPED", "FAILED_SAFE"):
            with self.subTest(status=status):
                observed = self.host.run(
                    status,
                    guest,
                    actor="root",
                    parent=None,
                    principal="principal",
                    intent_digest=INTENT,
                    dispatch=lambda: Observation(status, ("unexpected",)),
                )
                self.assertEqual(observed, Observation("AMBIGUOUS", ("unexpected",)))
                with self.assertRaisesRegex(ValueError, "RECONCILIATION_REQUIRED"):
                    self.run_guest(guest, "next")
                with self.assertRaisesRegex(ValueError, "INCONCLUSIVE_LOOKUP"):
                    self.host.reconcile(status, lookup=lambda *_: Observation("FAILED_SAFE"))
                self.host.reconcile(status, lookup=lambda *_: Observation("FINALIZED", ("unexpected",)))
                self.assertEqual(self.host.history(status)["effects"], ["unexpected"])
        self.assertFalse(self.calls)

    def test_ambiguous_effect_requires_matching_reconciliation(self):
        guest = module(1)
        self.host.install([grant(guest)])
        # This is a journal/reconciliation test, not a guest-startup benchmark.
        # Independently isolate the external proposal step so runner load cannot
        # turn the intended partial fill into a guest failure.
        with patch.object(self.host, "_proposal", return_value="submit") as propose:
            observed = self.host.run(
                "partial",
                guest,
                actor="root",
                parent=None,
                principal="principal",
                intent_digest=INTENT,
                dispatch=lambda: Observation("PARTIALLY_FILLED", ("id1",)),
            )
            self.assertEqual(observed, Observation("PARTIALLY_FILLED", ("id1",)))
            self.assertEqual(self.host.history("partial")["status"], "PARTIALLY_FILLED")
            with self.assertRaisesRegex(ValueError, "RECONCILIATION_REQUIRED"):
                self.run_guest(guest, "replacement")
            propose.assert_called_once_with(guest)
        for invalid in (Observation("FAILED_SAFE"), Observation("FINALIZED", ("id2",))):
            with self.assertRaisesRegex(ValueError, "INCONCLUSIVE_LOOKUP"):
                self.host.reconcile("partial", lookup=lambda *_, value=invalid: value)
        self.host.reconcile("partial", lookup=lambda *_: Observation("FINALIZED", ("id1",)))
        self.assertEqual(self.host.history("partial")["resolution"]["effects"], ["id1"])
        self.assertFalse(self.calls)

    def test_guest_startup_timeout_records_failure_without_dispatch(self):
        guest = module(1)
        self.host.install([grant(guest)])
        with patch("faar.oversight.subprocess.run",
                   side_effect=subprocess.TimeoutExpired("node", 3)):
            observed = self.run_guest(guest, "timed-out")
        self.assertEqual(observed, Observation("GUEST_FAILED"))
        self.assertEqual(self.host.history("timed-out")["status"], "GUEST_FAILED")
        self.assertFalse(self.calls)

    def test_host_rejects_invalid_delegation_and_mismatched_context(self):
        guest = module(1)
        root = grant(guest)
        child = grant(guest, actor="child", parent="root", rights=("inspect",))
        for bad in (
            replace(child, principal="other"),
            replace(child, intent_digest=digest(b"other")),
            replace(child, parent="child"),
            replace(child, rights=("monitor",)),
        ):
            with self.assertRaises(ValueError):
                self.host.install([root, bad])
        self.host.install([root, child])
        self.assertEqual(self.run_guest(guest, "narrow", "child", "root").status, "ACTION_DENIED")
        for field in ("principal", "intent_digest"):
            values = {"principal": "principal", "intent_digest": INTENT}
            values[field] = digest(b"other")
            with patch("faar.oversight.subprocess.run") as launch:
                outcome = self.host.run(
                    field, guest, actor="root", parent=None, dispatch=self.dispatch, **values
                )
                self.assertEqual(outcome.status, "NOT_ADMITTED")
                launch.assert_not_called()
        self.assertFalse(self.calls)
