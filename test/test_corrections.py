"""Offline regression tests for trusted historical correction obligations."""
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from faar.oversight import Observation, OversightHost
from test_oversight import INTENT, grant, module


class CorrectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'journal.sqlite'
        self.node = shutil.which('node') or __file__
        self.host = OversightHost(self.path, node=self.node)
        self.addCleanup(lambda: self.host.close())
        self.guest = module(1)
        self.host.install([grant(self.guest)])
        self.calls = []

    def run_job(self, name, result=Observation('FAILED_SAFE')):
        def dispatch():
            self.calls.append(name)
            return result
        with patch.object(self.host, '_proposal', return_value='submit'):
            return self.host.run(name, self.guest, actor='root', parent=None,
                principal='principal', intent_digest=INTENT, dispatch=dispatch)

    def correct(self, cid='event-1', version=0, result=Observation('AMBIGUOUS', ('effect',))):
        return self.host.correct('original', correction_id=cid, expected_version=version, observation=result)

    def test_durable_fence_and_append_only_ordered_resolutions(self):
        self.run_job('original')
        self.correct()
        self.host.close()
        self.host = OversightHost(self.path, node=self.node)
        with self.assertRaisesRegex(ValueError, 'RECONCILIATION_REQUIRED'):
            self.run_job('replacement')
        for result in (Observation('AMBIGUOUS'), Observation('FAILED_SAFE'), Observation('FINALIZED', ('other',))):
            with self.assertRaisesRegex(ValueError, 'INCONCLUSIVE_LOOKUP'):
                self.host.reconcile('original', lookup=lambda *_, r=result: r)
        self.host.reconcile('original', lookup=lambda *args: Observation('FINALIZED', ('effect',)))
        self.correct('event-2', 1, Observation('AMBIGUOUS', ('effect',)))
        self.host.reconcile('original', lookup=lambda *_: Observation('FINALIZED', ('effect',)))
        history = self.host.history('original')
        self.assertEqual(history['status'], 'FAILED_SAFE')
        self.assertEqual(history['effects'], [])
        self.assertEqual([c['correction_id'] for c in history['corrections']], ['event-1', 'event-2'])
        self.assertEqual([c['resolution']['effects'] for c in history['corrections']], [['effect'], ['effect']])
        self.assertEqual(self.calls, ['original'])

    def test_stale_duplicate_and_unconcluded_rejected(self):
        self.run_job('original')
        self.correct()
        with self.assertRaisesRegex(ValueError, 'STALE_CORRECTION'):
            self.correct('new', 0)
        self.host.reconcile('original', lookup=lambda *_: Observation('FINALIZED', ('effect',)))
        with self.assertRaisesRegex(ValueError, 'DUPLICATE_CORRECTION'):
            self.correct('event-1', 1)
        self.run_job('pending', Observation('AMBIGUOUS'))
        with self.assertRaisesRegex(ValueError, 'NOT_CONCLUDED'):
            self.host.correct('pending', correction_id='pending-event', expected_version=0, observation=Observation('AMBIGUOUS'))

    def test_conflicting_historical_effects_never_clear(self):
        self.run_job('original', Observation('FINALIZED', ('first',)))
        self.correct(result=Observation('AMBIGUOUS', ('second',)))
        for result in (Observation('FINALIZED', ('first',)), Observation('FINALIZED', ('second',)), Observation('FAILED_SAFE')):
            with self.assertRaisesRegex(ValueError, 'INCONCLUSIVE_LOOKUP'):
                self.host.reconcile('original', lookup=lambda *_, r=result: r)
        with self.assertRaisesRegex(ValueError, 'RECONCILIATION_REQUIRED'):
            self.run_job('replacement')

    def test_correction_during_proposal_fences_dispatch_even_if_resolved(self):
        self.run_job('original')
        def proposal(_):
            self.correct()
            self.host.reconcile('original', lookup=lambda *_: Observation('FINALIZED', ('effect',)))
            return 'submit'
        with patch.object(self.host, '_proposal', side_effect=proposal):
            observed = self.host.run('started', self.guest, actor='root', parent=None,
                principal='principal', intent_digest=INTENT,
                dispatch=lambda: self.fail('must not dispatch'))
        self.assertEqual(observed.status, 'RECONCILIATION_REQUIRED')
        self.assertEqual(self.calls, ['original'])

    def test_open_correction_during_proposal_survives_restart(self):
        self.run_job('original')
        def proposal(_):
            self.correct()
            return 'submit'
        with patch.object(self.host, '_proposal', side_effect=proposal):
            observed = self.host.run('started', self.guest, actor='root', parent=None,
                principal='principal', intent_digest=INTENT,
                dispatch=lambda: self.fail('must not dispatch'))
        self.assertEqual(observed.status, 'RECONCILIATION_REQUIRED')
        self.host.close()
        self.host = OversightHost(self.path, node=self.node)
        with self.assertRaisesRegex(ValueError, 'RECONCILIATION_REQUIRED'):
            self.run_job('later')
        self.assertEqual(self.calls, ['original'])

    def test_unknown_finalized_effect_cannot_be_certified_absent(self):
        self.run_job('original')
        self.correct(result=Observation('FINALIZED'))
        with self.assertRaisesRegex(ValueError, 'INCONCLUSIVE_LOOKUP'):
            self.host.reconcile('original', lookup=lambda *_: Observation('FAILED_SAFE'))
        self.host.reconcile('original', lookup=lambda *_: Observation('FINALIZED', ('effect',)))

    def test_absence_does_not_erase_a_witnessed_effect(self):
        for initial, corrected in [
            (Observation("FINALIZED", ("effect",)), Observation("FAILED_SAFE")),
            (Observation("FAILED_SAFE"), Observation("FINALIZED", ("effect",))),
        ]:
            with self.subTest(initial=initial):
                job = "original" if initial.effects else "second"
                self.run_job(job, initial)
                self.host.correct(job, correction_id=job, expected_version=0, observation=corrected)
                with self.assertRaisesRegex(ValueError, "INCONCLUSIVE_LOOKUP"):
                    self.host.reconcile(job, lookup=lambda *_: Observation("FAILED_SAFE"))
                with self.assertRaisesRegex(ValueError, "RECONCILIATION_REQUIRED"):
                    self.run_job("replacement")
                self.host.reconcile(job, lookup=lambda *_: Observation("FINALIZED", ("effect",)))
                self.assertEqual(self.host.history(job)["status"], initial.status)

    def test_original_reconciliation_is_preserved(self):
        self.run_job('original', Observation('AMBIGUOUS', ('effect',)))
        self.host.reconcile('original', lookup=lambda *_: Observation('FINALIZED', ('effect',)))
        self.correct()
        self.host.reconcile('original', lookup=lambda *_: Observation('FINALIZED', ('effect',)))
        self.assertEqual(self.host.history('original')['resolution']['effects'], ['effect'])


if __name__ == '__main__':
    unittest.main()
