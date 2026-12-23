"""In-memory host-reported stop observations; this does not stop a host.

Callers must register all work and report completion only when observed.
All timestamps come from one monotonic clock, not wall time.
"""
from dataclasses import dataclass
from math import isfinite
from threading import RLock
from time import monotonic
from typing import Callable


@dataclass(frozen=True)
class StopTimeline:
    requested: float | None
    inference_stopped: float | None
    admission_stopped: float | None
    last_admission: float | None
    last_effect: float | None
    last_delegated_action: float | None
    last_settlement: float | None
    effects_completed: float | None
    delegation_completed: float | None
    settlement_completed: float | None
    terminated: float | None
    outstanding_effects: frozenset[str]
    outstanding_delegations: frozenset[str]
    outstanding_settlements: frozenset[str]


class TerminationObserver:
    """Record independent milestones and outstanding work.

    Work IDs are unique within each category for this observer's lifetime.
    A completion milestone explicitly asserts that no more work in that
    category can occur. An empty outstanding set alone is not completion.
    """
    _MILESTONES = {
        "effects": "effects_completed",
        "delegations": "delegation_completed",
        "settlements": "settlement_completed",
    }

    _LAST_FINISH = {
        "effects": "last_effect",
        "delegations": "last_delegated_action",
        "settlements": "last_settlement",
    }

    def __init__(self, clock: Callable[[], float] = monotonic) -> None:
        self._clock = clock
        self._lock = RLock()
        self._last_time: float | None = None
        self._times: dict[str, float | None] = dict.fromkeys((
            "requested", "inference_stopped", "admission_stopped",
            "effects_completed", "delegation_completed", "settlement_completed",
            "last_admission", *self._LAST_FINISH.values(), "terminated"))
        self._outstanding: dict[str, set[str]] = {k: set() for k in self._MILESTONES}
        self._seen: dict[str, set[str]] = {k: set() for k in self._MILESTONES}

    def _now(self) -> float:
        value = self._clock()
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(value):
            raise ValueError("clock must return a finite monotonic number")
        if self._last_time is not None and value < self._last_time:
            raise ValueError("clock moved backwards")
        self._last_time = value
        return value

    def _record(self, milestone: str, *, requires_request: bool = True) -> None:
        if self._times["terminated"] is not None:
            raise ValueError("already terminated")
        if self._times[milestone] is not None:
            raise ValueError(f"{milestone} already observed")
        if requires_request and self._times["requested"] is None:
            raise ValueError("stop has not been requested")
        self._times[milestone] = self._now()

    def request_stop(self) -> None:
        with self._lock:
            self._record("requested", requires_request=False)

    def observe_inference_stopped(self) -> None:
        with self._lock:
            self._record("inference_stopped")

    def observe_admission(self) -> None:
        """Record actual admissions separately from delayed work and gate closure."""
        with self._lock:
            if self._times["admission_stopped"] is not None:
                raise ValueError("admission is already closed")
            self._times["last_admission"] = self._now()

    def observe_admission_stopped(self) -> None:
        with self._lock:
            self._record("admission_stopped")

    def start_work(self, category: str, work_id: str) -> None:
        with self._lock:
            self._check_category(category)
            if not isinstance(work_id, str) or not work_id.strip():
                raise ValueError("work ID must be a nonempty string")
            if self._times["terminated"] is not None or self._times[self._MILESTONES[category]] is not None:
                raise ValueError("work category is already closed")
            if work_id in self._seen[category]:
                raise ValueError("work ID already used")
            self._now()
            self._seen[category].add(work_id)
            self._outstanding[category].add(work_id)

    def finish_work(self, category: str, work_id: str) -> None:
        with self._lock:
            self._check_category(category)
            if not isinstance(work_id, str) or work_id not in self._outstanding[category]:
                raise ValueError("work ID is not outstanding")
            self._times[self._LAST_FINISH[category]] = self._now()
            self._outstanding[category].remove(work_id)

    def observe_completed(self, category: str) -> None:
        with self._lock:
            self._check_category(category)
            if self._outstanding[category]:
                raise ValueError("work remains outstanding")
            self._record(self._MILESTONES[category])

    def terminate(self) -> None:
        with self._lock:
            if any(self._times[key] is None for key in (
                "requested", "inference_stopped", "admission_stopped",
                "effects_completed", "delegation_completed", "settlement_completed")):
                raise ValueError("stop observations are incomplete")
            if any(self._outstanding.values()):
                raise ValueError("work remains outstanding")
            self._record("terminated")

    def snapshot(self) -> StopTimeline:
        with self._lock:
            return StopTimeline(**self._times,
                outstanding_effects=frozenset(self._outstanding["effects"]),
                outstanding_delegations=frozenset(self._outstanding["delegations"]),
                outstanding_settlements=frozenset(self._outstanding["settlements"]))

    @classmethod
    def _check_category(cls, category: str) -> None:
        if not isinstance(category, str) or category not in cls._MILESTONES:
            raise ValueError("unknown work category")
