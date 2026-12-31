# Host-owned oversight for offline proposals

The opt-in Python host in `faar.oversight` admits a **WebAssembly guest** in a separate Node process. The guest has no imports, no WASI, no keys and no host handles. Its entire output is a numeric request for inspection or submission of one pre-bound intent. Guest output cannot configure logging, select a parent, issue credentials, sign consent, supply code to a shell or write a policy. Unknown actions fail closed.

The host obtains actor and parent from its own scheduling context. It pins the guest bytes and intent digest, provisions every allowed parent and child, and records a policy revision and reservation before launch. A guest never supplies its own admission. Every ancestor must grant the same principal and action on the same intent. The host rechecks the revision under a SQLite write lock before dispatch. Only trusted governance can install a newer snapshot. Old decisions retain the exact policy and observed outcome used at the time.

For a job delegated through two or more hops, pass the authenticated scheduler
path to `run` as `ancestors=(root_admission, ..., parent_admission)`, excluding
the job itself. Use the scheduling snapshots, not a chain reconstructed from the
latest allowlist. Each entry must match the installed module, actor, parent,
rights, principal and intent. Missing, reordered and substituted ancestors yield
`NOT_ADMITTED` before guest startup. Root and one-hop callers can still omit the
tuple. The scheduler remains trusted to supply the actual calling path.

The host callback must take the pre-bound intent through normal permit and settlement checks and return independent execution evidence. A request alone cannot attest completion. Keep this journal separate from the permit store. Never retry an interrupted submission from a missing return value. A reserved job with no terminal record requires reconciliation against FAAR and the venue using the original intent.

This is an offline reference boundary for small, pinned modules. It assumes a trusted scheduler, embedding engine, host, canonical action bindings, and host-controlled storage. It does not isolate arbitrary native providers, defend against a host administrator, enforce machine-wide resource quotas or detect storage rollback. The guest uses WebAssembly capability restrictions under the same OS account as the embedding process. See the [WebAssembly security model](https://webassembly.org/docs/security/).

## Recovery and reproduction

If dispatch reports `DENIED`, `STOPPED` or `FAILED_SAFE` alongside observed effects, the host records `AMBIGUOUS` and retains the effect IDs. A new job for that intent must wait for matching independent reconciliation. A claim of absence cannot clear those effects.

Use a trusted absolute Node executable path. The local regression run used Node 24. Each job ID is single-use. A second job with the same intent digest is fenced while its predecessor is unresolved, ambiguous or partially filled. Call `host.reconcile(job, lookup=...)` with an independently authenticated, conclusive FAAR and venue lookup. The lookup receives the principal and intent digest. Check the original permit window before returning `FAILED_SAFE`. A known fill cannot resolve as absent. The journal appends a resolution and keeps the original observation. Normal FAAR idempotency and attempt approval checks remain mandatory on subsequent calls.

Run `python -m pytest -q test/test_oversight.py test/test_consent_ingress.py`. The companion benchmark's `research/guarded_trade.py` connects this host to the simulated SQLite execution and witness.

## Historical corrections

The trusted host calls `correct` on a concluded job with an authenticated,
globally unique source event ID and the previous correction count. Every
accepted correction requires a fresh independent lookup. It preserves the
original outcome and earlier resolutions. Outstanding proposals for the
same intent become stale even when the new lookup finishes first.

A later claim of absence cannot erase a witnessed effect. Conflicting effect
identities stay fenced for manual investigation. The host owns evidence
authentication, ambiguity windows and the external replay fence. This API
never resubmits an action or authorizes a retry.

## Stop measurement

Use one `TerminationObserver` per stop. Record each admission separately from gate closure. Register outstanding effects,
delegations and settlements before they begin. Record the request, inference
stop and closure of admission separately. Finish each work ID at the observed event time. The latest finish time stays separate from the time the host confirms closure. Explicitly
confirm each category has closed. The snapshot uses monotonic time, so a
missing milestone remains unknown. The observer is in memory and depends
on complete host instrumentation. It cannot cancel work or verify a remote stop.
