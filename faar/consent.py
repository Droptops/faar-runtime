"""Host-side verification of human approval service callbacks.

The service key and identity-to-principal mapping are host configuration, never
agent input. The service must authenticate the human and display the exact snapshot.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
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
        if not isinstance(callback, ApprovalCallback) or not isinstance(signature, bytes):
            raise TypeError("invalid approval callback")
        try:
            self._key.verify(signature, callback.signing_bytes())
        except InvalidSignature as exc:
            raise ValueError("invalid approval signature") from exc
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
            or callback.expires_at <= datetime.now(UTC)
        ):
            raise ValueError("expired or invalid approval")
        self._store.approve_attempt(
            intent,
            grant,
            approval_id=callback.approval_id,
            epoch=callback.epoch,
            attempt=callback.attempt,
            expires_at=callback.expires_at,
        )
