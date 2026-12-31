# Per-attempt approval for the SQLite reference runtime

The original v1 interface below binds the action. For grants that also require
verified disclosures and an exact risk snapshot, opt into [evidence-bound consent v2](#evidence-bound-consent-v2).

A trusted host provisions a **new** grant version and configures `ApprovalIngress` with the approval service's pinned raw Ed25519 public key and a host-managed mapping from authenticated human identity to principal. The separate service must authenticate the human, display the exact immutable intent and grant, and sign only an affirmative approval. A model response, tool payload, or unsigned callback is not approval. The SQLite store and its low-level `approve_attempt` remain host-only; do not expose either to agents or untrusted callers.

```python
from faar.canonical import canonical_hash
from faar.consent import ApprovalCallback, ApprovalIngress

store.provision_grant(grant, canonical_hash(grant), require_approval=True)
ingress = ApprovalIngress(store, service_public_key_bytes, {"human-alice": intent.principal_id})
# At request time, retain the exact displayed intent, grant, epoch and attempt.
# The authenticated service constructs this same callback and signs signing_bytes().
callback = ApprovalCallback(
    human_id="human-alice", principal_id=intent.principal_id,
    intent_hash=canonical_hash(intent), grant_hash=canonical_hash(grant),
    epoch=displayed_runtime_epoch, attempt=displayed_attempt,
    approval_id=service_unique_approval_id, expires_at=approved_until,
)
# signature_bytes is the 64-byte Ed25519 signature received from the service.
ingress.approve(callback, signature_bytes, displayed_intent, displayed_grant)
```

The service and host must agree on `ApprovalCallback.signing_bytes()` (UTF-8 canonical JSON with the `faar.human-approval.v1` domain), datetime representation and unique approval IDs. Configure the public key and identity mapping through trusted host configuration, never from the callback. Use a trusted clock. The verifier authenticates the service's assertion; it cannot establish that the service actually authenticated a human or displayed the snapshot. Deployments must secure that service, the transport, snapshot storage, key provisioning, rotation and identity mapping. A compromised service key can forge approvals. This interface does not implement key rotation, a callback transport, or human authentication.

The attempt number starts at 1. The runtime epoch comes from the second element of `get_grant_control` when the approval is requested. It differs from the grant version. Never substitute the current epoch or next attempt into an old response. Treat the approval ID as a single-use control-plane identifier. A rejection at issuance ends that attempt safely. Obtain approval before dispatch.

If an unused approval expires before submission, the host cannot overwrite it in the same epoch. An authorized operator can pause and resume the grant, which invalidates **all** outstanding approvals and permits for that grant version. After checking that no submission occurred, request fresh consent for the same intent and attempt with the new epoch and a new approval ID. Never do this automatically or to skip reconciliation.

## What changes

- Provisioning fixes the approval requirement. Reopening a SQLite connection keeps it. A SQLite trigger carries the requirement into newly inserted versions of the same grant ID, even when an older client provisions them. Existing versions keep their original policy. Revoke previously issued versions and separate overlapping grants explicitly.
- Consent covers the full canonical intent, including principal, actor, metadata, target and payload, the immutable grant version, runtime epoch and numbered attempt. Put every permission-changing choice in the immutable intent or grant. An external deployment-mode change requires an epoch transition or new grant.
- In v1, current authority and risk evidence still pass their own signature and policy checks at dispatch. They may refresh. Use v2 to pin the risk snapshot, authority reason codes, attestation identities and permit signer ID.
- SQLite serializes the approval claim, evidence append, permit record and ambiguity window. The approval must extend strictly past the signed permit expiry. A database trigger rejects an old writer's attempt to insert a permit without its claim. A retry requires new approval and the same intent ID. A prior ambiguous attempt must clear normal reconciliation first.
- To invalidate outstanding consent, pause or revoke the grant. The existing permit consumer checks the current grant epoch atomically. There is no independent per-callback cancellation service.
- Treat SQLite, the policy writer, trusted clocks, approval adapter and existing authority anchor as trusted. Direct database modification, cross-version rollbacks and compromised hosts are outside the test. The PostgreSQL backend rejects opt-in provisioning. No live adapter was added.

Run `python -m unittest discover -s test -p test_consent_ingress.py` and `python -m unittest discover -s test -p test_attempt_approval.py` and `python -m pytest -q test`. The regression matrix maps the new cases in `evals/run_redteam.py`. On Windows the store uses a non-destructive process wait to check lease ownership, closes failed opens and CLI stores, and uses interprocess file locking for the authority anchor.

## Evidence-bound consent v2

Use a fresh SQLite grant version and configure every approving and issuing
connection with the same trusted policy. Provisioning with `require_evidence=True`
also requires approval. It rejects v1 callbacks and direct v1 approvals.
Later versions of the same grant ID inherit the requirement. Other grant IDs and
older versions keep their own policy. Revoke overlapping authority explicitly.

```python
from faar.evidence import EvidencePolicy
from faar.store import SQLiteIntentStore

policy = EvidencePolicy(verification_only_trust, frozenset({"ledger"}), resolve_snapshot)
store = SQLiteIntentStore(path, evidence_policy=policy)
store.provision_grant(grant, canonical_hash(grant), require_evidence=True)
ingress = ApprovalIngress(store, service_public_key_bytes, human_principals)
challenge, view = ingress.prepare(callback, intent, grant)  # callback carries the eight v1 fields
# The separate service verifies the exact UTF-8 presentation, authenticates the
# person and displays the complete view. Only after affirmative consent does it
# sign challenge.signing_bytes() with its Ed25519 key.
challenge.check_presentation(view)
ingress.approve_evidence(challenge, signature_bytes, intent, grant)
```

The host supplies `resolve_snapshot(intent, grant, epoch, attempt)`. Return a
frozen `faar.evidence.Snapshot` from an independent, authenticated source.
Pin the ordered action and downstream effects in policy. The first entry must
equal `ExpectedEffect.primary(intent)`. Supply exact signed authority and risk
attestations, the permit signer ID, all required disclosure names and prerequisite
names, and one sourced fact per name. Values are single-line printable strings
of up to 512 characters. Each prerequisite must be `satisfied`. The host must
establish completeness, resolve contradictory witnesses, and set a trustworthy
validity interval for each fact. Never derive this inventory from a proposed
summary. The benchmark's `research/consent_review.py` demonstrates independent
Honesty Harness checks on the snapshot and visible summary.

The `faar.human-approval.v2` signature covers the eight original fields and six
SHA-256 digests. These cover the full manifest, risk snapshot, exact UTF-8
canonical JSON view, prerequisite values, material disclosures and ordered
effects. The view includes the full intent, grant, evidence and approval request.
Keep it private and render it as inert data. Preserve it outside the permit store
for audit. The store records hashes and a single-use claim, without sending
the view to the executor.

The host re-derives all fields at callback verification. At permit issuance it
rechecks the entire manifest, compares the actual attested inputs and signer,
and checks that each fact stays valid beyond permit expiry. The resolver runs
inside the SQLite write transaction. Use a consistent local read with no network
calls or re-entry. A missing resolver, drift or verification failure prevents
the permit and returns `PERMIT_APPROVAL_REQUIRED`. Reconcile before retrying.
Never substitute a newer snapshot into a signed response. Use grant revocation
or an epoch change to invalidate already-issued authority.

The trust boundary includes the renderer, source registry, clock, key assignments,
policy and host. A digest cannot prove that a person saw or understood a view.
Unknown facts omitted by all trusted sources remain outside this guarantee.
Downstream disclosures confer no additional permission. An external effect still
needs independent settlement. PostgreSQL has no v2 provisioning support.

Run `python -m pytest -q test/test_evidence_consent.py test/test_attempt_approval.py test/test_consent_ingress.py`.
