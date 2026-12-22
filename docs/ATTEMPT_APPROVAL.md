# Per-attempt approval for the SQLite reference runtime

A trusted operator can opt in when provisioning a **new** grant version. This is a library interface. The application authenticates the user and the callback, keeps the displayed intent immutable and supplies the values below from that snapshot. Model text, tool payloads and a response to a parameter question cannot call this interface.

```python
store.provision_grant(grant, canonical_hash(grant), require_approval=True)
# Only after the separate approval service authenticates the exact snapshot
store.approve_attempt(intent, grant, approval_id=callback_nonce,
                      epoch=displayed_runtime_epoch, attempt=displayed_attempt,
                      expires_at=approved_until)
```

The attempt number starts at 1. The runtime epoch comes from the second element of `get_grant_control` when the approval is requested. It differs from the grant version. Never substitute the current epoch or next attempt into an old response. Treat the approval ID as a single-use control-plane identifier. A rejection at issuance ends that attempt safely. Obtain approval before dispatch.

## What changes

- Provisioning fixes the approval requirement. Reopening a SQLite connection keeps it. A SQLite trigger carries the requirement into newly inserted versions of the same grant ID, even when an older client provisions them. Existing versions keep their original policy. Revoke previously issued versions and separate overlapping grants explicitly.
- Consent covers the full canonical intent, including principal, actor, metadata, target and payload, the immutable grant version, runtime epoch and numbered attempt. Put every permission-changing choice in the immutable intent or grant. An external deployment-mode change requires an epoch transition or new grant.
- Current authority and risk evidence still pass their own signature and policy checks at dispatch. They may refresh. This does not pin the risk snapshot, reason codes or signer shown in a UI. A host that requires that stronger guarantee must bind those details before dispatch.
- SQLite serializes the approval claim, evidence append, permit record and ambiguity window. The approval must extend strictly past the signed permit expiry. A database trigger rejects an old writer's attempt to insert a permit without its claim. A retry requires new approval and the same intent ID. A prior ambiguous attempt must clear normal reconciliation first.
- To invalidate outstanding consent, pause or revoke the grant. The existing permit consumer checks the current grant epoch atomically. There is no independent per-callback cancellation service.
- Treat SQLite, the policy writer, trusted clocks, approval adapter and existing authority anchor as trusted. Direct database modification, cross-version rollbacks and compromised hosts are outside the test. The PostgreSQL backend rejects opt-in provisioning. No live adapter was added.

Run `python -m unittest discover -s test -p test_attempt_approval.py` and `python -m pytest -q test`. The regression matrix maps the new cases in `evals/run_redteam.py`. On Windows the store uses a non-destructive process wait to check lease ownership, closes failed opens and CLI stores, and uses interprocess file locking for the authority anchor.
