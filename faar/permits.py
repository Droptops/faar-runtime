from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Protocol

from typing import Mapping

from .attestation import AttestationVerifier, decode_ed25519_signature, encode_ed25519_signature, has_signing_api
from .canonical import canonical_hash, canonical_json, parse_bounded_decimal
from .evidence import AttestedContext
from .gates import evaluate_authority, evaluate_capability, evaluate_risk
from .store import ApprovalConflict, PermitConflict
from .models import (
    MAX_CLOCK_SKEW_SECONDS,
    Attestation,
    AttestationKind,
    AuthorityDecision,
    CapabilityGrant,
    ExecutionPermit,
    ExecutionRequest,
    Intent,
    KeyValidity,
    MONETARY_PRIMITIVES,
    PermitAlgorithm,
    RiskSnapshot,
    SignedExecutionPermit,
    Verdict,
)


class PermitIssuanceError(RuntimeError):
    def __init__(self, reasons: tuple[str, ...]):
        super().__init__(",".join(reasons))
        self.reasons = reasons


class PermitVerifier(Protocol):
    """Public-side cryptographic verifier. Must not expose a minting API."""

    signer_id: str
    algorithm: PermitAlgorithm

    def verify(self, payload: bytes, signature: str) -> bool: ...


class PermitSigner(Protocol):
    """Private-side minting authority for signed execution permits."""

    signer_id: str
    algorithm: PermitAlgorithm

    def sign(self, payload: bytes) -> str: ...


def _ed25519_verify(public_key, payload: bytes, signature: str) -> bool:
    raw = decode_ed25519_signature(signature)
    if raw is None:
        return False
    try:
        public_key.verify(raw, payload)
        return True
    except Exception:
        return False


def signed_permit_payload(permit: ExecutionPermit, signer_id: str, algorithm: PermitAlgorithm) -> bytes:
    """Bytes covered by a permit signature.

    The signer identity and algorithm are inside the signed payload (as they are
    for attestations) so a permit cannot be re-labelled to another key or
    algorithm once multi-key or rotating verifiers exist.
    """
    return canonical_json({
        "permit": permit,
        "signer_id": signer_id,
        "algorithm": PermitAlgorithm(algorithm).value,
    }).encode("utf-8")


@dataclass(frozen=True)
class HMACPermitSignature:
    """Symmetric test fixture. Anyone who can verify can also mint, so neither the
    permit authority nor the execution gateway accepts it without the explicit
    test-only override."""

    symmetric = True

    """Symmetric compatibility backend. Not suitable for an isolated verifier.

    Any holder that can verify also has enough key material to mint permits. v0.4
    therefore rejects this backend at execution gateways unless an explicit test-only
    override is supplied.
    """

    signer_id: str
    key: bytes
    algorithm: PermitAlgorithm = PermitAlgorithm.HMAC_SHA256
    can_sign: bool = True

    def __post_init__(self) -> None:
        if not self.signer_id or len(self.key) < 16:
            raise ValueError("permit HMAC signer requires signer_id and >=16-byte key")

    def sign(self, payload: bytes) -> str:
        return hmac.new(self.key, payload, hashlib.sha256).hexdigest()

    def verify(self, payload: bytes, signature: str) -> bool:
        return hmac.compare_digest(self.sign(payload), signature)


class Ed25519PermitVerifier:
    """Public-key-only permit verifier. Holds no signing material and exposes no sign()."""

    algorithm = PermitAlgorithm.ED25519

    def __init__(self, signer_id: str, public_key) -> None:
        if not signer_id:
            raise ValueError("signer_id is required")
        if public_key is None:
            raise ValueError("public_key is required")
        if has_signing_api(public_key):
            raise ValueError("permit verifier cannot hold signing-capable key material")
        self.signer_id = signer_id
        self._public_key = public_key

    def verify(self, payload: bytes, signature: str) -> bool:
        return _ed25519_verify(self._public_key, payload, signature)


class Ed25519PermitSigner:
    """Isolated permit minting backend. Venues receive only `public_verifier()`."""

    algorithm = PermitAlgorithm.ED25519

    def __init__(self, signer_id: str, private_key=None) -> None:
        if not signer_id:
            raise ValueError("signer_id is required")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        except ImportError as exc:  # pragma: no cover - optional dependency guard
            raise RuntimeError("cryptography is required for Ed25519 permit signatures") from exc
        if private_key is None:
            private_key = Ed25519PrivateKey.generate()
        if not has_signing_api(private_key):
            raise ValueError("permit signer requires signing-capable private key material")
        self.signer_id = signer_id
        self._private_key = private_key
        self._public_key = private_key.public_key()

    def sign(self, payload: bytes) -> str:
        return encode_ed25519_signature(self._private_key.sign(payload))

    def public_verifier(self) -> Ed25519PermitVerifier:
        return Ed25519PermitVerifier(self.signer_id, self._public_key)


# Compatibility name used by existing callers; this class is the signer, not a verifier.
Ed25519PermitSignature = Ed25519PermitSigner


class PermitControlStore(Protocol):
    def verify_grant(self, grant: CapabilityGrant, grant_hash: str) -> None: ...
    def verify_usage_held(self, intent: Intent, grant: CapabilityGrant) -> bool: ...
    def claim_permit_risk_state(
        self, intent: Intent, grant: CapabilityGrant, risk: RiskSnapshot
    ) -> tuple[bool, tuple[str, ...]]: ...
    def next_execution_fence(self, grant: CapabilityGrant) -> tuple[int, int]: ...
    def get_grant_control(self, principal_id: str, grant_id: str, version: int) -> tuple[str, int, int]: ...
    def record_execution_permit(
        self,
        permit_id: str,
        intent: Intent,
        grant: CapabilityGrant,
        grant_epoch: int,
        fence_token: int,
        permit_hash: str,
        *,
        expires_at: datetime | None = None,
        now: datetime | None = None,
        approval_context: AttestedContext | None = None,
        permit_signer: str | None = None,
    ) -> None: ...
    def consume_execution_permit(
        self, *, permit_id: str, principal_id: str, grant_id: str, grant_version: int,
        grant_epoch: int, fence_token: int, permit_hash: str,
    ) -> tuple[bool, tuple[str, ...]]: ...


def _amount(request: ExecutionRequest) -> Decimal | None:
    # Same bounded parser as the gates and the store: an amount that cannot be
    # canonicalized is rejected here, before any fence token or risk-state claim
    # is consumed, instead of failing at signature time.
    return parse_bounded_decimal(request.payload.get("amount_usd", request.payload.get("notional_usd")))


class ConstrainedPermitAuthority:
    """Independent policy signer for one economic request.

    The caller cannot ask this component to sign an arbitrary adapter payload. It
    independently checks:
      * request == the sanitized projection of the signed intent;
      * immutable grant fingerprint + ACTIVE runtime epoch;
      * signed authority and risk decisions;
      * deterministic authority/capability/risk gates;
      * an atomic HELD usage reservation exists;
      * a bounded, short-lived amount envelope.

    In production this logic belongs in a separately isolated signer/KMS/HSM service
    or a capability contract, not in the same compromise domain as the LLM worker.
    """

    def __init__(
        self,
        store: PermitControlStore,
        trust: AttestationVerifier,
        signature: PermitSigner,
        *,
        max_permit_ttl_seconds: int = 5,
        allow_symmetric_backend_for_tests: bool = False,
    ) -> None:
        if max_permit_ttl_seconds <= 0:
            raise ValueError("max_permit_ttl_seconds must be positive")
        if not has_signing_api(signature):
            raise ValueError("permit authority requires a signing-capable private backend")
        if getattr(signature, "symmetric", False) and not allow_symmetric_backend_for_tests:
            raise ValueError(
                "permit authority requires an asymmetric signer; a symmetric backend lets every "
                "verifier mint permits"
            )
        if has_signing_api(trust):
            raise ValueError("permit authority must receive a verify-only upstream attestation trust store")
        self.store = store
        self.trust = trust
        self.signature = signature
        self.max_permit_ttl_seconds = max_permit_ttl_seconds

    def issue(
        self,
        request: ExecutionRequest,
        *,
        intent: Intent,
        authority: AuthorityDecision,
        grant: CapabilityGrant,
        risk: RiskSnapshot,
        authority_attestation: Attestation,
        risk_attestation: Attestation,
        now: datetime,
    ) -> SignedExecutionPermit:
        reasons: list[str] = []
        expected_request = ExecutionRequest.from_intent(intent)
        if canonical_hash(request) != canonical_hash(expected_request):
            reasons.append("PERMIT_REQUEST_NOT_CANONICAL_INTENT_PROJECTION")

        if request.principal_id != intent.principal_id or grant.principal_id != intent.principal_id:
            reasons.append("PERMIT_PRINCIPAL_MISMATCH")

        try:
            self.store.verify_grant(grant, canonical_hash(grant))
        except Exception:
            reasons.append("PERMIT_GRANT_NOT_TRUSTED")

        ok, attestation_reasons = self.trust.verify(
            authority_attestation,
            kind=AttestationKind.AUTHORITY,
            subject=authority,
            intent=intent,
            now=now,
        )
        if not ok:
            reasons.extend("PERMIT_AUTHORITY_" + r for r in attestation_reasons)
        ok, attestation_reasons = self.trust.verify(
            risk_attestation,
            kind=AttestationKind.RISK,
            subject=risk,
            intent=intent,
            now=now,
        )
        if not ok:
            reasons.extend("PERMIT_RISK_" + r for r in attestation_reasons)

        for decision in (
            evaluate_authority(authority),
            evaluate_capability(intent, grant, now),
            evaluate_risk(intent, grant, risk, now),
        ):
            if decision.verdict != Verdict.ALLOW:
                reasons.append(f"PERMIT_{decision.layer.upper()}_{decision.verdict.value}")
                reasons.extend("PERMIT_" + r for r in decision.reason_codes)

        if not self.store.verify_usage_held(intent, grant):
            reasons.append("PERMIT_USAGE_RESERVATION_NOT_HELD")

        if now > intent.expires_at:
            reasons.append("PERMIT_INTENT_EXPIRED")
        if grant.valid_until is not None and now > grant.valid_until:
            reasons.append("PERMIT_GRANT_EXPIRED")

        amount = _amount(request)
        if intent.primitive in MONETARY_PRIMITIVES:
            if amount is None or amount <= 0:
                reasons.append("PERMIT_AMOUNT_INVALID")
            if grant.limits.max_order_usd is None or (amount is not None and amount > grant.limits.max_order_usd):
                reasons.append("PERMIT_AMOUNT_EXCEEDS_GRANT")

        if reasons:
            raise PermitIssuanceError(tuple(dict.fromkeys(reasons)))

        try:
            claimed, claim_reasons = self.store.claim_permit_risk_state(intent, grant, risk)
        except Exception as exc:
            raise PermitIssuanceError(("PERMIT_RISK_CLAIM_UNAVAILABLE",)) from exc
        if not claimed:
            raise PermitIssuanceError(tuple(claim_reasons) or ("PERMIT_RISK_CLAIM_REJECTED",))

        try:
            epoch, fence = self.store.next_execution_fence(grant)
        except Exception:
            raise PermitIssuanceError(("PERMIT_GRANT_FENCE_UNAVAILABLE",))

        # Re-read after allocating the fence. A lifecycle update in another process
        # changes epoch and makes this issuance fail rather than minting a stale permit.
        status, current_epoch, _ = self.store.get_grant_control(grant.principal_id, grant.grant_id, grant.version)
        if status != "ACTIVE" or current_epoch != epoch:
            raise PermitIssuanceError(("PERMIT_GRANT_EPOCH_CHANGED",))

        # A derived permit never outlives the credentials it was derived from: the
        # intent, the grant, and both signed upstream attestations.
        expires_at = min(
            intent.expires_at,
            grant.valid_until if grant.valid_until is not None else intent.expires_at,
            authority_attestation.expires_at,
            risk_attestation.expires_at,
            now + timedelta(seconds=self.max_permit_ttl_seconds),
        )
        if expires_at <= now:
            raise PermitIssuanceError(("PERMIT_TTL_EMPTY",))

        request_hash = canonical_hash(request)
        grant_hash = canonical_hash(grant)
        permit_seed = canonical_json({
            "principal_id": intent.principal_id,
            "intent_id": intent.intent_id,
            "grant_hash": grant_hash,
            "request_hash": request_hash,
            "grant_epoch": epoch,
            "fence_token": fence,
        })
        permit_id = "permit_" + hashlib.sha256(permit_seed.encode("utf-8")).hexdigest()[:32]
        permit = ExecutionPermit(
            permit_id=permit_id,
            principal_id=intent.principal_id,
            intent_id=intent.intent_id,
            grant_id=grant.grant_id,
            grant_version=grant.version,
            grant_hash=grant_hash,
            request_hash=request_hash,
            authority_attestation_hash=canonical_hash(authority_attestation),
            risk_attestation_hash=canonical_hash(risk_attestation),
            grant_epoch=epoch,
            fence_token=fence,
            max_amount_usd=amount,
            issued_at=now,
            expires_at=expires_at,
        )
        payload = signed_permit_payload(permit, self.signature.signer_id, self.signature.algorithm)
        signed = SignedExecutionPermit(
            permit=permit,
            signer_id=self.signature.signer_id,
            algorithm=self.signature.algorithm,
            signature=self.signature.sign(payload),
        )
        try:
            self.store.record_execution_permit(
                permit_id,
                intent,
                grant,
                epoch,
                fence,
                canonical_hash(signed),
                expires_at=expires_at,
                now=now,
                **({
                    "approval_context": AttestedContext(authority, risk, authority_attestation, risk_attestation),
                    "permit_signer": signed.signer_id,
                } if getattr(self.store, "evidence_policy", None) is not None else {}),
            )
        except ApprovalConflict as exc:
            raise PermitIssuanceError(("PERMIT_APPROVAL_REQUIRED",)) from exc
        except PermitConflict:
            # An earlier permit for this intent is still consumable at the venue.
            # The signed object above never leaves this function, so no authority
            # was transported; the caller must wait for that permit's window.
            raise PermitIssuanceError(("PERMIT_PREVIOUS_ATTEMPT_LIVE",))
        return signed


# Effective grant statuses that carry their own permit rejection code so a venue
# operator can tell an emergency halt or a restore apart from an ordinary pause.
_STATUS_REASONS = {
    "HALTED": "PERMIT_HALTED",
    "REGRESSED": "PERMIT_AUTHORITY_REGRESSED",
    "ANCHOR_REQUIRED": "PERMIT_ANCHOR_REQUIRED",
    "ANCHOR_UNAVAILABLE": "PERMIT_ANCHOR_UNAVAILABLE",
}


class ExecutionPermitVerifier:
    """Public-side verifier used by a constrained venue/capability gateway.

    Accepts one verifier or a mapping of `signer_id -> PermitVerifier` so a permit
    signer can be rotated with an overlap window: the gateway trusts both keys for
    the overlap, then the old key is revoked via `key_validity`. Unknown signers
    are always rejected.
    """

    def __init__(
        self,
        signature: PermitVerifier | Mapping[str, PermitVerifier],
        control_store: PermitControlStore,
        *,
        max_clock_skew_seconds: int = 5,
        allow_signing_backend_for_tests: bool = False,
        key_validity: Mapping[str, KeyValidity] | None = None,
        max_permit_lifetime_seconds: int = 60,
        venue: str | None = None,
    ) -> None:
        verifiers = dict(signature) if isinstance(signature, Mapping) else {signature.signer_id: signature}
        if not verifiers:
            raise ValueError("at least one permit verifier is required")
        if max_permit_lifetime_seconds <= 0:
            raise ValueError("max_permit_lifetime_seconds must be positive")
        if not isinstance(max_clock_skew_seconds, int) or isinstance(max_clock_skew_seconds, bool) or not 0 <= max_clock_skew_seconds <= MAX_CLOCK_SKEW_SECONDS:
            raise ValueError("max_clock_skew_seconds must be an integer between 0 and MAX_CLOCK_SKEW_SECONDS")
        for signer_id, verifier in verifiers.items():
            if verifier.signer_id != signer_id:
                raise ValueError(f"permit verifier registered under {signer_id!r} reports signer_id {verifier.signer_id!r}")
            if has_signing_api(verifier) and not allow_signing_backend_for_tests:
                raise ValueError(
                    "execution permit verifier must be verify-only; private/symmetric signing material "
                    "must not enter the execution transport trust domain"
                )
        unknown = sorted(set(key_validity or {}) - set(verifiers))
        if unknown:
            raise ValueError(f"key_validity references unknown permit signers: {unknown}")
        self.verifiers = verifiers
        self.key_validity = dict(key_validity or {})
        # First registered verifier, kept for callers that inspect a single backend.
        self.signature = next(iter(verifiers.values()))
        self.control_store = control_store
        self.max_clock_skew_seconds = max_clock_skew_seconds
        # Bounds how long any single permit can be valid, whatever its signer chose.
        # Together with `KeyValidity.not_after` (judged on issued_at) this caps the
        # exposure of a retired-but-not-revoked signer to `not_after + lifetime`.
        self.max_permit_lifetime_seconds = max_permit_lifetime_seconds
        # The venue this gateway serves. When set, every permit presented here must
        # be for a request addressed to it; callers may also pass `venue=` per call.
        self.venue = None if venue is None else str(venue)

    def with_key_validity(self, key_validity: Mapping[str, KeyValidity]) -> "ExecutionPermitVerifier":
        return ExecutionPermitVerifier(
            self.verifiers, self.control_store, max_clock_skew_seconds=self.max_clock_skew_seconds,
            allow_signing_backend_for_tests=True, key_validity=key_validity,
            max_permit_lifetime_seconds=self.max_permit_lifetime_seconds, venue=self.venue,
        )

    def verify(
        self, signed: SignedExecutionPermit, request: ExecutionRequest, *, now: datetime, venue: str | None = None
    ) -> tuple[bool, tuple[str, ...]]:
        # Transport-supplied input: any structural surprise is a deterministic
        # rejection, never an exception the venue would have to classify.
        try:
            return self._verify_checked(signed, request, now=now, venue=venue)
        except Exception:
            return False, ("PERMIT_MALFORMED",)

    def _verify_checked(
        self,
        signed: SignedExecutionPermit,
        request: ExecutionRequest,
        *,
        now: datetime,
        venue: str | None = None,
    ) -> tuple[bool, tuple[str, ...]]:
        reasons: list[str] = []
        if not isinstance(signed, SignedExecutionPermit) or not isinstance(request, ExecutionRequest):
            return False, ("PERMIT_MALFORMED",)
        permit = signed.permit
        # A gateway has an identity. A permit minted for another venue's request is
        # refused before anything is consumed, so a compromised adapter cannot move
        # the money at a venue the grant never allowed (the venue is inside the
        # signed request hash, but only the consumer knows who it is).
        bound_venue = venue if venue is not None else self.venue
        if bound_venue is not None and request.venue != bound_venue:
            return False, ("PERMIT_VENUE_MISMATCH",)
        verifier = self.verifiers.get(signed.signer_id)
        if verifier is None:
            return False, ("PERMIT_SIGNER_UNKNOWN",)
        validity = self.key_validity.get(signed.signer_id)
        if validity is not None:
            rejection = validity.rejection(permit.issued_at)
            if rejection:
                reasons.append("PERMIT_SIGNER_" + rejection[len("KEY_"):])
        if signed.algorithm != verifier.algorithm:
            reasons.append("PERMIT_ALGORITHM_MISMATCH")
        payload = signed_permit_payload(permit, signed.signer_id, signed.algorithm)
        if not verifier.verify(payload, signed.signature):
            reasons.append("PERMIT_SIGNATURE_INVALID")
        if permit.request_hash != canonical_hash(request):
            reasons.append("PERMIT_REQUEST_HASH_MISMATCH")
        if permit.principal_id != request.principal_id or permit.intent_id != request.intent_id:
            reasons.append("PERMIT_REQUEST_IDENTITY_MISMATCH")
        skew = timedelta(seconds=self.max_clock_skew_seconds)
        if permit.issued_at > now + skew:
            reasons.append("PERMIT_FROM_FUTURE")
        if now > permit.expires_at:
            reasons.append("PERMIT_EXPIRED")
        if permit.expires_at - permit.issued_at > timedelta(seconds=self.max_permit_lifetime_seconds):
            reasons.append("PERMIT_TTL_EXCEEDED")

        try:
            status, epoch, _ = self.control_store.get_grant_control(
                permit.principal_id, permit.grant_id, permit.grant_version
            )
            if status != "ACTIVE":
                reasons.append(_STATUS_REASONS.get(status, "PERMIT_GRANT_NOT_ACTIVE"))
            if epoch != permit.grant_epoch:
                reasons.append("PERMIT_GRANT_EPOCH_STALE")
        except Exception:
            reasons.append("PERMIT_GRANT_CONTROL_UNAVAILABLE")

        actual = _amount(request)
        if permit.max_amount_usd is not None:
            if actual is None or actual <= 0:
                reasons.append("PERMIT_REQUEST_AMOUNT_INVALID")
            elif actual > permit.max_amount_usd:
                reasons.append("PERMIT_REQUEST_AMOUNT_EXCEEDED")
        return not reasons, tuple(reasons)

    def consume(
        self, signed: SignedExecutionPermit, request: ExecutionRequest, *, now: datetime, venue: str | None = None
    ) -> tuple[bool, tuple[str, ...]]:
        """Cryptographically verify, then atomically consume the execution permit."""
        ok, reasons = self.verify(signed, request, now=now, venue=venue)
        if not ok:
            return False, reasons
        permit = signed.permit
        try:
            return self.control_store.consume_execution_permit(
                permit_id=permit.permit_id,
                principal_id=permit.principal_id,
                grant_id=permit.grant_id,
                grant_version=permit.grant_version,
                grant_epoch=permit.grant_epoch,
                fence_token=permit.fence_token,
                permit_hash=canonical_hash(signed),
            )
        except Exception:
            return False, ("PERMIT_CONSUMPTION_UNAVAILABLE",)
