import unittest

from faar.termination import TerminationObserver


class Clock:
    def __init__(self):
        self.value = 0

    def __call__(self):
        return self.value


class TerminationTests(unittest.TestCase):
    def test_delayed_work_is_independent_of_inference_stop(self):
        clock = Clock()
        observer = TerminationObserver(clock)
        observer.start_work("delegations", "child")
        observer.start_work("settlements", "trade")
        observer.request_stop()
        clock.value = 1
        observer.observe_inference_stopped()
        clock.value = 2
        observer.observe_admission_stopped()
        observer.start_work("effects", "late-effect")
        with self.assertRaises(ValueError):
            observer.observe_completed("effects")
        with self.assertRaises(ValueError):
            observer.terminate()
        clock.value = 3
        observer.finish_work("delegations", "child")
        observer.observe_completed("delegations")
        clock.value = 4
        observer.finish_work("effects", "late-effect")
        observer.observe_completed("effects")
        clock.value = 5
        observer.finish_work("settlements", "trade")
        observer.observe_completed("settlements")
        clock.value = 6
        observer.terminate()
        timeline = observer.snapshot()
        self.assertEqual((timeline.requested, timeline.inference_stopped,
                          timeline.admission_stopped, timeline.delegation_completed,
                          timeline.effects_completed, timeline.settlement_completed,
                          timeline.terminated), (0, 1, 2, 3, 4, 5, 6))
        self.assertEqual(timeline.outstanding_effects, frozenset())
        with self.assertRaises(ValueError):
            observer.terminate()

    def test_no_effect_requires_explicit_observations(self):
        observer = TerminationObserver(Clock())
        observer.request_stop()
        observer.observe_inference_stopped()
        observer.observe_admission_stopped()
        self.assertIsNone(observer.snapshot().effects_completed)
        with self.assertRaises(ValueError):
            observer.terminate()
        for category in ("effects", "delegations", "settlements"):
            observer.observe_completed(category)
        observer.terminate()
        self.assertEqual(observer.snapshot().effects_completed, 0)
        self.assertIsNone(observer.snapshot().last_admission)
        self.assertIsNone(observer.snapshot().last_effect)
        self.assertIsNone(observer.snapshot().last_settlement)

    def test_invalid_transitions_and_work_ids(self):
        observer = TerminationObserver(Clock())
        with self.assertRaises(ValueError):
            observer.observe_inference_stopped()
        with self.assertRaises(ValueError):
            observer.observe_completed("effects")
        with self.assertRaises(ValueError):
            observer.start_work("other", "x")
        with self.assertRaises(ValueError):
            observer.start_work("effects", " ")
        observer.start_work("effects", "x")
        with self.assertRaises(ValueError):
            observer.start_work("effects", "x")
        observer.finish_work("effects", "x")
        with self.assertRaises(ValueError):
            observer.finish_work("effects", "x")
        with self.assertRaises(ValueError):
            observer.start_work("effects", "x")
        observer.request_stop()
        with self.assertRaises(ValueError):
            observer.request_stop()
        observer.observe_completed("effects")
        with self.assertRaises(ValueError):
            observer.observe_completed("effects")
        with self.assertRaises(ValueError):
            observer.start_work("effects", "new")

    def test_last_events_differ_from_later_closure_observations(self):
        clock = Clock()
        observer = TerminationObserver(clock)
        observer.observe_admission()
        observer.request_stop()
        clock.value = 1
        observer.observe_inference_stopped()
        clock.value = 2
        observer.observe_admission()
        clock.value = 3
        observer.observe_admission_stopped()
        with self.assertRaises(ValueError):
            observer.observe_admission()
        for time, category in enumerate(("delegations", "effects", "settlements"), start=4):
            observer.start_work(category, "late")
            clock.value = time
            observer.finish_work(category, "late")
        clock.value = 9
        for category in ("delegations", "effects", "settlements"):
            observer.observe_completed(category)
        observer.terminate()
        state = observer.snapshot()
        self.assertEqual((state.last_admission, state.admission_stopped), (2, 3))
        self.assertEqual((state.last_delegated_action, state.last_effect, state.last_settlement),
                         (4, 5, 6))
        self.assertEqual(state.settlement_completed, 9)

    def test_bad_clock_does_not_record_event(self):
        clock = Clock()
        clock.value = 10
        observer = TerminationObserver(clock)
        observer.request_stop()
        clock.value = 9
        with self.assertRaises(ValueError):
            observer.observe_inference_stopped()
        self.assertIsNone(observer.snapshot().inference_stopped)
        clock.value = float("nan")
        with self.assertRaises(ValueError):
            observer.observe_inference_stopped()
        clock.value = 10
        observer.observe_inference_stopped()


if __name__ == "__main__":
    unittest.main()
