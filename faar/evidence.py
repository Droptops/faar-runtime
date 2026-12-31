"""Host-only evidence snapshots for v2 approvals. No callback supplies policy or witnesses."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from .attestation import AttestationVerifier, has_signing_api
from .canonical import canonical_hash, parse_bounded_decimal
from .gates import evaluate_authority, evaluate_capability, evaluate_risk
from .models import (Attestation, AttestationKind, AuthorityDecision, CapabilityGrant,
                     Intent, RiskSnapshot, Verdict)


@dataclass(frozen=True)
class AttestedContext:
    authority: AuthorityDecision
    risk: RiskSnapshot
    authority_attestation: Attestation
    risk_attestation: Attestation


@dataclass(frozen=True)
class Fact:
    name: str
    value: str
    source: str
    observed_at: datetime
    valid_until: datetime


@dataclass(frozen=True)
class ExpectedEffect:
    action: str
    target: str
    amount: str

    @classmethod
    def primary(cls, intent: Intent) -> ExpectedEffect:
        payload = intent.payload
        amount = parse_bounded_decimal(payload.get("amount_usd", payload.get("notional_usd")))
        return cls(intent.primitive.value.lower(), payload.get("target", intent.venue),
                   "none" if amount is None else f"USD {amount:f}")


@dataclass(frozen=True)
class Snapshot:
    context: AttestedContext
    permit_signer: str
    facts: tuple[Fact, ...]
    required_disclosures: tuple[str, ...]
    prerequisites: tuple[str, ...]
    effects: tuple[ExpectedEffect, ...]


def _label(value: object) -> bool:
    return type(value) is str and 0 < len(value) <= 512 and value.strip() == value and value.isprintable()


def _labels(items: tuple[str, ...]) -> bool:
    return type(items) is tuple and len(items) <= 128 and all(map(_label, items)) and len(set(items)) == len(items)


@dataclass(frozen=True)
class EvidencePolicy:
    """The host resolves policy and authenticated facts independently for each request.

    The resolver must be local, read-only and consistent through the permit claim.
    Do not re-enter the store or perform network calls while holding its write lock.
    """
    trust: AttestationVerifier
    trusted_sources: frozenset[str]
    resolve: Callable[[Intent, CapabilityGrant, int, int], Snapshot]
    clock: Callable[[], datetime] = lambda: datetime.now(UTC)

    def current(self, intent: Intent, grant: CapabilityGrant, epoch: int, attempt: int,
                *, through: datetime | None = None) -> Snapshot:
        now = self.clock()
        if (now.utcoffset() is None or (through is not None and
                (through.utcoffset() is None or through <= now)) or has_signing_api(self.trust)
                or type(self.trusted_sources) is not frozenset or not self.trusted_sources
                or not all(map(_label, self.trusted_sources))):
            raise ValueError("INVALID_EVIDENCE_POLICY")
        s = self.resolve(intent, grant, epoch, attempt)
        if (type(s) is not Snapshot or type(s.context) is not AttestedContext or not _label(s.permit_signer)
                or not _labels(s.required_disclosures) or not _labels(s.prerequisites)
                or not s.required_disclosures or type(s.facts) is not tuple or len(s.facts) > 256
                or type(s.effects) is not tuple or not 1 <= len(s.effects) <= 128
                or s.effects[0] != ExpectedEffect.primary(intent)
                or any(type(e) is not ExpectedEffect or not all(map(_label, (e.action, e.target, e.amount)))
                       for e in s.effects) or len(set(s.effects)) != len(s.effects)):
            raise ValueError("INVALID_EVIDENCE_MANIFEST")
        facts = {}
        for f in s.facts:
            if (type(f) is not Fact or not all(map(_label, (f.name, f.source, f.value)))
                    or f.name in facts or f.source not in self.trusted_sources
                    or not isinstance(f.observed_at, datetime) or not isinstance(f.valid_until, datetime)
                    or f.observed_at.utcoffset() is None or f.valid_until.utcoffset() is None
                    or not f.observed_at <= now < f.valid_until
                    or (through is not None and f.valid_until <= through)):
                raise ValueError("INVALID_OR_STALE_WITNESS")
            facts[f.name] = f.value
        if (set(facts) != set(s.required_disclosures).union(s.prerequisites)
                or any(facts[name] != "satisfied" for name in s.prerequisites)):
            raise ValueError("INCOMPLETE_OR_UNSATISFIED_EVIDENCE")
        ctx = s.context
        for attestation, kind, subject in (
            (ctx.authority_attestation, AttestationKind.AUTHORITY, ctx.authority),
            (ctx.risk_attestation, AttestationKind.RISK, ctx.risk),
        ):
            ok, _ = self.trust.verify(attestation, kind=kind, subject=subject, intent=intent, now=now)
            if not ok:
                raise ValueError("INVALID_EVIDENCE_ATTESTATION")
        if any(d.verdict != Verdict.ALLOW for d in (
            evaluate_authority(ctx.authority), evaluate_capability(intent, grant, now),
            evaluate_risk(intent, grant, ctx.risk, now),
        )):
            raise ValueError("EVIDENCE_NOT_EXECUTABLE")
        return s

    def dispatch_hash(self, intent: Intent, grant: CapabilityGrant, epoch: int, attempt: int,
                      through: datetime, context: AttestedContext | None, signer: str | None) -> str:
        s = self.current(intent, grant, epoch, attempt, through=through)
        if s.permit_signer != signer or canonical_hash(s.context) != canonical_hash(context):
            raise ValueError("DISPATCH_EVIDENCE_MISMATCH")
        return canonical_hash(s)
