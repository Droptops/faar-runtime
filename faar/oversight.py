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
            rule = json.loads(body).get(actor)
            pending = self.db.execute(
                """
                SELECT j.id FROM jobs j LEFT JOIN outcomes o ON j.id=o.id
                LEFT JOIN reconciliations r ON j.id=r.id
                WHERE j.intent=? AND r.id IS NULL AND
                      (o.id IS NULL OR o.status IN ('AMBIGUOUS','PARTIALLY_FILLED'))
            """,
                (intent_digest,),
            ).fetchone()
            if pending and pending[0] != job:
                raise ValueError("RECONCILIATION_REQUIRED")
            try:
                self.db.execute(
                    "INSERT INTO jobs VALUES (?,?,?,?,?,?,?)",
                    (job, rev, actor, parent, principal, intent_digest, digest),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("JOB_REPLAY") from exc
            if not rule or (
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
            if self.db.execute("SELECT max(rev) FROM policies").fetchone()[0] != rev:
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

    def reconcile(self, job: str, *, lookup: Callable[[str, str], Observation]) -> Observation:
        """Append a conclusive independent lookup. Never resubmit or rewrite the original.

        The host lookup must verify the original principal and canonical intent
        digest, and may certify absence only after all ambiguity windows close.
        """
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            prior = self.history(job)
            if prior["status"] not in ("UNRESOLVED", "AMBIGUOUS", "PARTIALLY_FILLED") or prior["resolution"]:
                raise ValueError("NOT_PENDING")
            result = lookup(prior["principal"], prior["intent_digest"])
            if (
                type(result) is not Observation
                or type(result.effects) is not tuple
                or not all(map(_name, result.effects))
                or result.status not in ("FINALIZED", "FAILED_SAFE")
                or len(result.effects) != int(result.status == "FINALIZED")
                or (prior["effects"] and prior["effects"] != list(result.effects))
                or (prior["status"] == "PARTIALLY_FILLED" and result.status == "FAILED_SAFE")
            ):
                raise ValueError("INCONCLUSIVE_LOOKUP")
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
        return {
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
