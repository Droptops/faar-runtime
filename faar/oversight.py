"""Host-owned admission and independent journal for offline WebAssembly proposals.

The only guest input is its pinned module. The trusted host owns the process,
the policy, the exact intended action and the independently observed outcome.
See docs/OVERSIGHT.md for the assumptions and non-goals.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class Admission:
    actor: str
    parent: str | None
    principal: str
    module_digest: str
    intent_digest: str
    rights: tuple[str, ...]


@dataclass(frozen=True)
class Observation:
    status: str
    effects: tuple[str, ...] = ()


# No loader paths or executable strings from the guest. Reject all imports
# before instantiation, including imports called by a Wasm start function.
_RUNNER = """
const bytes = require('node:fs').readFileSync(0);
const mod = new WebAssembly.Module(bytes);
if (WebAssembly.Module.imports(mod).length) process.exit(3);
const guest = new WebAssembly.Instance(mod, Object.create(null));
const action = guest.exports.run();
process.stdout.write(action === 0 ? 'inspect' : action === 1 ? 'submit' : 'invalid');
"""


def _name(s: object) -> bool:
    return type(s) is str and bool(s.strip())


def _digest(s: object) -> bool:
    return type(s) is str and bool(re.fullmatch("[0-9a-f]{64}", s))


def _policy(grants: Sequence[Admission]) -> str:
    by_actor = {}
    for g in grants:
        if (
            not isinstance(g, Admission)
            or not _name(g.actor)
            or not _name(g.principal)
            or (g.parent is not None and not _name(g.parent))
            or g.actor in by_actor
            or not _digest(g.module_digest)
            or not _digest(g.intent_digest)
            or type(g.rights) is not tuple
            or not g.rights
            or any(r not in ("inspect", "submit") for r in g.rights)
        ):
            raise ValueError("INVALID_ADMISSION")
        by_actor[g.actor] = g
    for leaf in grants:
        seen = set()
        child = leaf
        while child.parent is not None:
            parent = by_actor.get(child.parent)
            if (
                parent is None
                or parent.actor in seen
                or len(seen) >= 32
                or parent.principal != child.principal
                or parent.intent_digest != child.intent_digest
                or not set(child.rights) <= set(parent.rights)
            ):
                raise ValueError("INVALID_DELEGATION")
            seen.add(parent.actor)
            child = parent
    return json.dumps({k: asdict(v) for k, v in by_actor.items()}, sort_keys=True)


def _matches_ancestors(policy: dict, parent: str | None, ancestors: tuple[Admission, ...] | None) -> bool:
    """Check the authenticated scheduler path against every installed ancestor."""
    if ancestors is None:
        # A root or one hop is already identified in full by actor and parent.
        return parent is None or (parent in policy and policy[parent]["parent"] is None)
    if type(ancestors) is not tuple or len(ancestors) > 32:
        return False
    for grant in reversed(ancestors):
        if type(grant) is not Admission or parent is None or grant.actor != parent or parent not in policy:
            return False
        saved = policy[parent]
        if grant != Admission(**{**saved, "rights": tuple(saved["rights"])}):
            return False
        parent = saved["parent"]
    return parent is None


class OversightHost:
    """Use one connection per scheduler thread. Only the host can call these methods."""

    def __init__(self, path: Path, *, node: str):
        if not node or not Path(node).is_absolute() or not Path(node).is_file():
            raise ValueError("PINNED_NODE_REQUIRED")
        self.node = node
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS policies(rev INTEGER PRIMARY KEY, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS jobs(
                id TEXT PRIMARY KEY, rev INTEGER NOT NULL, actor TEXT NOT NULL,
                parent TEXT, principal TEXT NOT NULL, intent TEXT NOT NULL, module TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reconciliations(
                id TEXT PRIMARY KEY, status TEXT NOT NULL, effects TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outcomes(
                id TEXT PRIMARY KEY, proposal TEXT, status TEXT NOT NULL, effects TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS corrections(
                correction_id TEXT PRIMARY KEY, job TEXT NOT NULL, version INTEGER NOT NULL,
                status TEXT NOT NULL, effects TEXT NOT NULL, UNIQUE(job, version)
            );
            CREATE TABLE IF NOT EXISTS correction_resolutions(
                correction_id TEXT PRIMARY KEY, status TEXT NOT NULL, effects TEXT NOT NULL
            );
        """)

    def close(self) -> None:
        self.db.close()

    def install(self, grants: list[Admission]) -> int:
        """Trusted governance only. A new snapshot replaces the entire allowlist."""
        snapshot = _policy(tuple(grants))
        with self.db:
            return self.db.execute("INSERT INTO policies(body) VALUES (?)", (snapshot,)).lastrowid

    def _proposal(self, guest: bytes) -> str:
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
        try:
            result = subprocess.run(
                [self.node, "-e", _RUNNER],
                input=guest,
                capture_output=True,
                env=env,
                timeout=3,
                close_fds=True,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return "GUEST_FAILED"
        if result.returncode == 3:
            return "IMPORT_DENIED"
        if result.returncode or result.stdout not in (b"inspect", b"submit", b"invalid"):
            return "GUEST_FAILED"
        return result.stdout.decode("ascii")

    def _record(self, job: str, action: str | None, observed: Observation) -> Observation:
        self.db.execute(
            "INSERT INTO outcomes VALUES (?,?,?,?)",
            (job, action, observed.status, json.dumps(observed.effects)),
        )
        return observed

    def _open_correction(self, intent: str) -> bool:
        return self.db.execute("""
            SELECT 1 FROM corrections c JOIN jobs j ON j.id=c.job
            LEFT JOIN correction_resolutions r ON r.correction_id=c.correction_id
            WHERE j.intent=? AND r.correction_id IS NULL LIMIT 1
        """, (intent,)).fetchone() is not None

    def _correction_generation(self, intent: str) -> int:
        return self.db.execute("""
            SELECT count(*) FROM corrections c JOIN jobs j ON j.id=c.job WHERE j.intent=?
        """, (intent,)).fetchone()[0]

    def run(
        self,
        job: str,
        guest: bytes,
        *,
        actor: str,
        parent: str | None,
        principal: str,
        intent_digest: str,
        dispatch: Callable[[], Observation],
        ancestors: tuple[Admission, ...] | None = None,
    ) -> Observation:
        """Run one job. The host must bind dispatch to this exact admitted intent.

        Dispatch is a trusted, synchronous FAAR adapter with independent observation.
        Do not re-enter this connection from dispatch. No guest receives a callback.
        """
        if (
            not all(map(_name, (job, actor, principal)))
            or (parent is not None and not _name(parent))
            or not _digest(intent_digest)
            or type(guest) is not bytes
            or len(guest) > 65536
        ):
            raise ValueError("INVALID_JOB")
        digest = hashlib.sha256(guest).hexdigest()
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            rev, body = self.db.execute(
                "SELECT rev,body FROM policies ORDER BY rev DESC LIMIT 1"
            ).fetchone() or (0, "{}")
            policy = json.loads(body)
            rule = policy.get(actor)
            pending = self.db.execute(
                """
                SELECT j.id FROM jobs j LEFT JOIN outcomes o ON j.id=o.id
                LEFT JOIN reconciliations r ON j.id=r.id
                WHERE j.intent=? AND r.id IS NULL AND
                      (o.id IS NULL OR o.status IN ('AMBIGUOUS','PARTIALLY_FILLED'))
            """,
                (intent_digest,),
            ).fetchone()
            if (pending and pending[0] != job) or self._open_correction(intent_digest):
                raise ValueError("RECONCILIATION_REQUIRED")
            generation = self._correction_generation(intent_digest)
            try:
                self.db.execute(
                    "INSERT INTO jobs VALUES (?,?,?,?,?,?,?)",
                    (job, rev, actor, parent, principal, intent_digest, digest),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("JOB_REPLAY") from exc
            if not rule or not _matches_ancestors(policy, parent, ancestors) or (
                rule["parent"],
                rule["principal"],
                rule["module_digest"],
                rule["intent_digest"],
            ) != (parent, principal, digest, intent_digest):
                return self._record(job, None, Observation("NOT_ADMITTED"))

        # The reservation survives a worker or dispatcher crash. A changed revision
        # fences this proposal, even if a later revision would grant similar rights.
        action = self._proposal(guest)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.db.execute("SELECT 1 FROM reconciliations WHERE id=?", (job,)).fetchone():
                raise ValueError("ALREADY_RESOLVED")
            if (self._open_correction(intent_digest)
                    or self._correction_generation(intent_digest) != generation):
                observed = Observation("RECONCILIATION_REQUIRED")
            elif self.db.execute("SELECT max(rev) FROM policies").fetchone()[0] != rev:
                observed = Observation("STALE_POLICY")
            elif action in ("IMPORT_DENIED", "GUEST_FAILED"):
                observed = Observation(action)
            elif action not in rule["rights"]:
                observed = Observation("ACTION_DENIED")
            elif action == "inspect":
                observed = Observation("INSPECTED")
            else:
                observed = dispatch()
                if (
                    type(observed) is not Observation
                    or observed.status
                    not in ("DENIED", "FINALIZED", "AMBIGUOUS", "PARTIALLY_FILLED", "FAILED_SAFE", "STOPPED")
                    or type(observed.effects) is not tuple
                    or not all(map(_name, observed.effects))
                    or (observed.status == "FINALIZED" and len(observed.effects) != 1)
                ):
                    raise ValueError("INVALID_OBSERVATION")
                if observed.effects and observed.status in ("DENIED", "STOPPED", "FAILED_SAFE"):
                    # A no-execution status cannot erase witnessed effects. Keep
                    # their identities so reconciliation cannot certify absence.
                    observed = Observation("AMBIGUOUS", observed.effects)
            return self._record(job, action, observed)

    def correct(self, job: str, *, correction_id: str, expected_version: int,
                observation: Observation) -> int:
        """Record trusted historical evidence; expected_version is the prior correction count.

        IDs are globally unique, stable source event IDs. The caller authenticates the
        correction and supplies all known effects; absence here is not proof of none.
        Only concluded jobs can be corrected, one open correction at a time.
        """
        if (not _name(correction_id) or type(expected_version) is not int
                or expected_version < 0 or type(observation) is not Observation
                or observation.status not in ("AMBIGUOUS", "PARTIALLY_FILLED", "FINALIZED", "FAILED_SAFE")
                or type(observation.effects) is not tuple
                or not all(map(_name, observation.effects))
                or len(set(observation.effects)) != len(observation.effects)):
            raise ValueError("INVALID_CORRECTION")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            prior = self.history(job)
            if prior["status"] in ("UNRESOLVED", "AMBIGUOUS", "PARTIALLY_FILLED") and not prior["resolution"]:
                raise ValueError("NOT_CONCLUDED")
            version = len(prior["corrections"])
            if expected_version != version:
                raise ValueError("STALE_CORRECTION")
            if self._open_correction(prior["intent_digest"]):
                raise ValueError("RECONCILIATION_REQUIRED")
            try:
                self.db.execute("INSERT INTO corrections VALUES (?,?,?,?,?)",
                    (correction_id, job, version + 1, observation.status, json.dumps(observation.effects)))
            except sqlite3.IntegrityError as exc:
                raise ValueError("DUPLICATE_CORRECTION") from exc
            return version + 1

    def reconcile(self, job: str, *, lookup: Callable[[str, str], Observation]) -> Observation:
        """Append a conclusive independent lookup. Never resubmit or rewrite the original.

        The host lookup must verify the original principal and canonical intent
        digest, and may certify absence only after all ambiguity windows close.
        """
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            prior = self.history(job)
            corrections = prior["corrections"]
            pending_correction = corrections[-1] if corrections and not corrections[-1]["resolution"] else None
            if not pending_correction and (prior["status"] not in ("UNRESOLVED", "AMBIGUOUS", "PARTIALLY_FILLED") or prior["resolution"]):
                raise ValueError("NOT_PENDING")
            result = lookup(prior["principal"], prior["intent_digest"])
            known = set(prior["effects"])
            if prior["resolution"]:
                known.update(prior["resolution"]["effects"])
            for correction in corrections:
                known.update(correction["effects"])
                if correction["resolution"]:
                    known.update(correction["resolution"]["effects"])
            if (
                type(result) is not Observation
                or type(result.effects) is not tuple
                or not all(map(_name, result.effects))
                or result.status not in ("FINALIZED", "FAILED_SAFE")
                or len(result.effects) != int(result.status == "FINALIZED")
                or (known and (len(known) != 1 or set(result.effects) != known))
                or (result.status == "FAILED_SAFE" and (
                    prior["status"] in ("PARTIALLY_FILLED", "FINALIZED")
                    or any(c["status"] in ("PARTIALLY_FILLED", "FINALIZED") for c in corrections)))
            ):
                raise ValueError("INCONCLUSIVE_LOOKUP")
            if pending_correction:
                self.db.execute("INSERT INTO correction_resolutions VALUES (?,?,?)",
                    (pending_correction["correction_id"], result.status, json.dumps(result.effects)))
            else:
                self.db.execute(
                    "INSERT INTO reconciliations VALUES (?,?,?)", (job, result.status, json.dumps(result.effects))
                )
            return result

    def history(self, job: str) -> dict:
        """Resolve the contemporaneous policy, even after a governance change."""
        row = self.db.execute(
            """
            SELECT j.rev,j.actor,j.parent,j.principal,j.intent,j.module,p.body,o.proposal,o.status,o.effects
            FROM jobs j LEFT JOIN policies p ON p.rev=j.rev LEFT JOIN outcomes o ON o.id=j.id
            WHERE j.id=?
        """,
            (job,),
        ).fetchone()
        if row is None:
            raise KeyError(job)
        rev, actor, parent, principal, intent, module, body, action, status, effects = row
        if rev and not body:
            raise ValueError("POLICY_HISTORY_MISSING")
        resolved = self.db.execute("SELECT status,effects FROM reconciliations WHERE id=?", (job,)).fetchone()
        corrections = []
        for cid, version, cstatus, ceffects, rstatus, reffects in self.db.execute("""
            SELECT c.correction_id,c.version,c.status,c.effects,r.status,r.effects
            FROM corrections c LEFT JOIN correction_resolutions r ON r.correction_id=c.correction_id
            WHERE c.job=? ORDER BY c.version
        """, (job,)):
            corrections.append({"correction_id": cid, "version": version, "status": cstatus,
                "effects": json.loads(ceffects), "resolution":
                {"status": rstatus, "effects": json.loads(reffects)} if rstatus else None})
        return {
            "corrections": corrections,
            "resolution": {"status": resolved[0], "effects": json.loads(resolved[1])} if resolved else None,
            "job": job,
            "revision": rev,
            "actor": actor,
            "parent": parent,
            "principal": principal,
            "intent_digest": intent,
            "module_digest": module,
            "admission": json.loads(body or "{}").get(actor),
            "proposal": action,
            "status": status or "UNRESOLVED",
            "effects": json.loads(effects or "[]"),
        }
