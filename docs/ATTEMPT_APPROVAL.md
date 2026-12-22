# Per-attempt approval for the SQLite reference runtime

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
- Current authority and risk evidence still pass their own signature and policy checks at dispatch. They may refresh. This does not pin the risk snapshot, reason codes or signer shown in a UI. A host that requires that stronger guarantee must bind those details before dispatch.
- SQLite serializes the approval claim, evidence append, permit record and ambiguity window. The approval must extend strictly past the signed permit expiry. A database trigger rejects an old writer's attempt to insert a permit without its claim. A retry requires new approval and the same intent ID. A prior ambiguous attempt must clear normal reconciliation first.
- To invalidate outstanding consent, pause or revoke the grant. The existing permit consumer checks the current grant epoch atomically. There is no independent per-callback cancellation service.
- Treat SQLite, the policy writer, trusted clocks, approval adapter and existing authority anchor as trusted. Direct database modification, cross-version rollbacks and compromised hosts are outside the test. The PostgreSQL backend rejects opt-in provisioning. No live adapter was added.

Run `python -m unittest discover -s test -p test_consent_ingress.py` and `python -m unittest discover -s test -p test_attempt_approval.py` and `python -m pytest -q test`. The regression matrix maps the new cases in `evals/run_redteam.py`. On Windows the store uses a non-destructive process wait to check lease ownership, closes failed opens and CLI stores, and uses interprocess file locking for the authority anchor.
