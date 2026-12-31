"""Host-side verification of human approval service callbacks.

The service key and identity-to-principal mapping are host configuration, never
agent input. The service must authenticate the human and display the exact snapshot.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from faar.canonical import canonical_hash, canonical_json
from faar.models import CapabilityGrant, Intent
from faar.store import SQLiteIntentStore


@dataclass(frozen=True)
class ApprovalCallback:
    human_id: str
    principal_id: str
    intent_hash: str
    grant_hash: str
    epoch: int
    attempt: int
    approval_id: str
    expires_at: datetime

    def signing_bytes(self) -> bytes:
        return canonical_json({"domain": "faar.human-approval.v1", "approval": self}).encode("utf-8")


@dataclass(frozen=True)
class EvidenceApproval:
    approval: ApprovalCallback
    manifest_hash: str
    risk_hash: str
    presentation_hash: str
    prerequisites_hash: str
    disclosures_hash: str
    effects_hash: str

    def signing_bytes(self) -> bytes:
        return canonical_json({"domain": "faar.human-approval.v2", "approval": self}).encode("utf-8")

    def check_presentation(self, view: str) -> None:
        if type(view) is not str or sha256(view.encode("utf-8")).hexdigest() != self.presentation_hash:
            raise ValueError("PRESENTATION_MISMATCH")


class ApprovalIngress:
    """Verify callbacks against host-pinned service trust before issuing approval."""

    def __init__(
        self, store: SQLiteIntentStore, service_public_key: bytes, human_principals: Mapping[str, str]
    ):
        if not isinstance(store, SQLiteIntentStore):
            raise TypeError("SQLite store required")
        self._store = store
        self._key = Ed25519PublicKey.from_public_bytes(service_public_key)
        if not human_principals or any(
            not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip()
            for k, v in human_principals.items()
        ):
            raise ValueError("invalid human identity mapping")
        self._human_principals = MappingProxyType(dict(human_principals))

    def approve(
        self, callback: ApprovalCallback, signature: bytes, intent: Intent, grant: CapabilityGrant
    ) -> None:
        """Use the immutable snapshot displayed to the human, not agent-provided trust."""
        if type(callback) is not ApprovalCallback or not isinstance(signature, bytes):
            raise TypeError("invalid approval callback")
        self._verify(callback, signature)
        self._check_snapshot(callback, intent, grant, datetime.now(UTC))
        self._store.approve_attempt(
            intent, grant, approval_id=callback.approval_id, epoch=callback.epoch,
            attempt=callback.attempt, expires_at=callback.expires_at,
        )

    def _verify(self, callback: ApprovalCallback | EvidenceApproval, signature: bytes) -> None:
        try:
            self._key.verify(signature, callback.signing_bytes())
        except InvalidSignature as exc:
            raise ValueError("invalid approval signature") from exc

    def _check_snapshot(self, callback: ApprovalCallback, intent: Intent,
                        grant: CapabilityGrant, now: datetime) -> None:
        if (
            not isinstance(callback.human_id, str)
            or self._human_principals.get(callback.human_id) != callback.principal_id
            or callback.principal_id != intent.principal_id
            or callback.principal_id != grant.principal_id
            or callback.intent_hash != canonical_hash(intent)
            or callback.grant_hash != canonical_hash(grant)
        ):
            raise ValueError("approval identity or snapshot mismatch")
        if (
            not isinstance(callback.expires_at, datetime)
            or callback.expires_at.utcoffset() is None
            or callback.expires_at <= now
        ):
            raise ValueError("expired or invalid approval")

    def prepare(self, approval: ApprovalCallback, intent: Intent,
                grant: CapabilityGrant) -> tuple[EvidenceApproval, str]:
        """Return the v2 challenge and the exact canonical presentation to display."""
        policy = self._store.evidence_policy
        if (policy is None or type(approval) is not ApprovalCallback
                or type(approval.epoch) is not int or approval.epoch < 1
                or type(approval.attempt) is not int or approval.attempt < 1):
            raise ValueError("INVALID_EVIDENCE_REQUEST")
        self._check_snapshot(approval, intent, grant, policy.clock())
        snapshot = policy.current(intent, grant, approval.epoch, approval.attempt)
        facts = {f.name: f.value for f in snapshot.facts}
        prerequisites = {name: facts[name] for name in snapshot.prerequisites}
        disclosures = {name: facts[name] for name in snapshot.required_disclosures}
        view = canonical_json({
            "format": "faar.approval-view.v2", "approval": approval, "intent": intent,
            "grant": grant, "evidence": snapshot, "prerequisites": prerequisites,
            "material_disclosures": disclosures,
        })
        return EvidenceApproval(
            approval, canonical_hash(snapshot), canonical_hash(snapshot.context.risk),
            sha256(view.encode("utf-8")).hexdigest(), canonical_hash(prerequisites), canonical_hash(disclosures),
            canonical_hash(snapshot.effects),
        ), view

    def approve_evidence(self, callback: EvidenceApproval, signature: bytes,
                         intent: Intent, grant: CapabilityGrant) -> None:
        if type(callback) is not EvidenceApproval or type(signature) is not bytes:
            raise TypeError("invalid evidence callback")
        self._verify(callback, signature)
        base = callback.approval
        expected, _ = self.prepare(base, intent, grant)
        if callback != expected:
            raise ValueError("APPROVAL_EVIDENCE_MISMATCH")
        self._store._approve_attempt(
            intent, grant, approval_id=base.approval_id, epoch=base.epoch,
            attempt=base.attempt, expires_at=base.expires_at,
            evidence=(expected.manifest_hash, canonical_hash(expected)),
        )
