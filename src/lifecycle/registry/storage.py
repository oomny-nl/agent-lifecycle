"""SQLite storage of the registry: SCIM resources, tokens and the hash-chained audit log."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from lifecycle.audit_log import (
    GENESIS,
    ChainCheck,
    chain_hash,
    read_anchor,
    verify_against_anchor,
)
from lifecycle.clock import iso
from lifecycle.registry.scim import ScimError, is_agent

SCHEMA = """
CREATE TABLE IF NOT EXISTS resources (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, key TEXT UNIQUE,
    content TEXT NOT NULL, version INTEGER NOT NULL, created TEXT NOT NULL, changed TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
    hash TEXT PRIMARY KEY, principal TEXT NOT NULL, subject TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    number INTEGER PRIMARY KEY, record TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL
);
"""


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class AuditLogError(Exception):
    """The audit log cannot be extended safely (anchor error or blocked state)."""


class Storage:
    """One SQLite connection; the registry runs as one process with one asyncio lock.

    Args:
        path: Database file.
        anchor: Anchor file on a separate volume.
        base_url: External base URL for `meta.location`.
    """

    def __init__(self, path: Path, anchor: Path | None, base_url: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._anchor = anchor
        if anchor is not None:
            anchor.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        self.base_url = base_url
        self.blocked: str | None = None
        self._queue: list[tuple[int, str]] = []
        self._in_transaction = False  # only `transaction()` opens and closes transactions
        last_anchor = read_anchor(anchor) if anchor is not None else None
        # Head of the chain according to the anchor: the last record this registry anchored itself.
        self._head: tuple[int, str] | None = last_anchor[-1] if last_anchor else None

    @contextmanager
    def transaction(self) -> Generator[None]:
        """One SQLite transaction; a nested call reuses the outer one.

        Log records inside the transaction are anchored only after the commit; the caller gets
        success only when both commit and anchor write have succeeded (DESIGN 4.6). An error,
        including a failed commit, rolls the transaction back and drops its log records.
        """
        if self._in_transaction:
            yield
            return
        self._require_no_open_transaction()
        self._db.execute("BEGIN IMMEDIATE")
        self._in_transaction = True
        try:
            yield
            self._db.execute("COMMIT")
        except BaseException as error:
            self._roll_back(error)
            raise
        finally:
            self._in_transaction = False
        self._anchor_queue()

    def _roll_back(self, error: BaseException) -> None:
        """Roll back an open transaction; if that fails, the audit log is blocked."""
        self._queue.clear()
        if not self._db.in_transaction:
            return
        try:
            self._db.execute("ROLLBACK")
        except sqlite3.Error as rollback_error:
            self.blocked = f"rollback after {type(error).__name__} failed: {rollback_error}"
            error.add_note(f"{self.blocked}; the registry refuses further appends until a restart")

    def _require_no_open_transaction(self) -> None:
        """Refuse to write on a connection that is still in an unfinished transaction.

        Otherwise a following change or log record would end up in that transaction: not committed
        and not anchored, while the caller gets success.
        """
        if self._db.in_transaction:
            self.blocked = self.blocked or "database connection is still in a transaction"
            raise AuditLogError(
                f"{self.blocked}; the registry refuses further appends until a restart"
            )

    # Resources --------------------------------------------------------------------------------

    @staticmethod
    def _key(kind: str, resource: dict[str, Any]) -> str | None:
        if kind == "User":
            return f"user:{str(resource['userName']).lower()}"
        return f"group:{str(resource['displayName']).lower()}"

    def _meta(self, kind: str, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "resourceType": kind,
            "created": row["created"],
            "lastModified": row["changed"],
            "location": f"{self.base_url}/scim/v2/{kind}s/{row['id']}",
            "version": f'W/"{row["version"]}"',
        }

    def _row_to_resource(self, row: sqlite3.Row) -> dict[str, Any]:
        resource = json.loads(row["content"])
        resource["id"] = row["id"]
        resource["meta"] = self._meta(row["kind"], row)
        return resource

    def fetch(self, kind: str, id_: str) -> dict[str, Any] | None:
        """One resource, or None."""
        row = self._db.execute(
            "SELECT * FROM resources WHERE id = ? AND kind = ?", (id_, kind)
        ).fetchone()
        return self._row_to_resource(row) if row else None

    def all(self, kind: str) -> list[dict[str, Any]]:
        """All resources of a kind, in order of creation."""
        rows = self._db.execute(
            "SELECT * FROM resources WHERE kind = ? ORDER BY created, id", (kind,)
        ).fetchall()
        return [self._row_to_resource(r) for r in rows]

    def agents(self) -> list[dict[str, Any]]:
        """All agents."""
        return [u for u in self.all("User") if is_agent(u)]

    def create(self, kind: str, resource: dict[str, Any], now: str) -> dict[str, Any]:
        """Store a new resource with a server-generated id and meta.

        Raises:
            ScimError: `409 uniqueness` if the userName or displayName already exists.
        """
        id_ = str(uuid.uuid4())
        content = {k: v for k, v in resource.items() if k not in ("id", "meta")}
        try:
            self._db.execute(
                "INSERT INTO resources (id, kind, key, content, version, created, changed)"
                " VALUES (?, ?, ?, ?, 1, ?, ?)",
                (id_, kind, self._key(kind, resource), json.dumps(content), now, now),
            )
        except sqlite3.IntegrityError as error:
            raise ScimError(409, f"{kind} with this name already exists", "uniqueness") from error
        return self._must_exist(kind, id_)

    def replace(self, kind: str, id_: str, resource: dict[str, Any], now: str) -> dict[str, Any]:
        """Replace the content of an existing resource and increase its version."""
        content = {k: v for k, v in resource.items() if k not in ("id", "meta")}
        try:
            self._db.execute(
                "UPDATE resources SET key = ?, content = ?, version = version + 1, changed = ?"
                " WHERE id = ? AND kind = ?",
                (self._key(kind, resource), json.dumps(content), now, id_, kind),
            )
        except sqlite3.IntegrityError as error:
            raise ScimError(409, f"{kind} with this name already exists", "uniqueness") from error
        return self._must_exist(kind, id_)

    def _must_exist(self, kind: str, id_: str) -> dict[str, Any]:
        saved = self.fetch(kind, id_)
        if saved is None:
            raise RuntimeError(f"{kind} {id_} was just written but cannot be read back")
        return saved

    def remove(self, kind: str, id_: str) -> bool:
        """Remove a resource; True if something was removed."""
        cursor = self._db.execute("DELETE FROM resources WHERE id = ? AND kind = ?", (id_, kind))
        return cursor.rowcount == 1

    # Tokens -----------------------------------------------------------------------------------

    def token_for(self, principal: str, subject: str | None, path: Path) -> str:
        """Return the token of a principal; create it if the file does not exist yet.

        The file in the secrets directory is what the client reads; the hash in the database is
        what the registry checks. If the file already exists (restart), it is reused.
        """
        if path.exists():
            token = path.read_text(encoding="utf-8").strip()
        else:
            token = secrets.token_urlsafe(32)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(token, encoding="utf-8")
            os.chmod(path, 0o600)
        self._db.execute(
            "INSERT OR REPLACE INTO tokens (hash, principal, subject) VALUES (?, ?, ?)",
            (_hash(token), principal, subject),
        )
        return token

    def revoke_tokens(self, subject: str) -> None:
        """Remove the tokens of an owner (when the user is deleted)."""
        self._db.execute("DELETE FROM tokens WHERE subject = ?", (subject,))

    def principal_of(self, token: str) -> tuple[str, str | None] | None:
        """(principal, subject) for a token, or None."""
        row = self._db.execute(
            "SELECT principal, subject FROM tokens WHERE hash = ?", (_hash(token),)
        ).fetchone()
        return (row["principal"], row["subject"]) if row else None

    # Audit log --------------------------------------------------------------------------------

    def log(self, record: dict[str, Any], timestamp: Any) -> dict[str, Any]:
        """Append a record to the hash chain and anchor it.

        Args:
            record: Content (without `timestamp`, `number`, `previous`, `hash`).
            timestamp: Registry time (datetime).

        Raises:
            AuditLogError: In the blocked state, or if the anchor write fails (sets that state).
            ValueError: If the record contains a field that the audit log sets itself.
        """
        reserved = sorted({"timestamp", "number", "previous", "hash"} & set(record))
        if reserved:
            raise ValueError(f"the audit log sets {reserved} itself; leave them out of the record")
        if self.blocked:
            raise AuditLogError(f"audit log is blocked: {self.blocked}")
        if not self._in_transaction:
            self._require_no_open_transaction()
        record = {"timestamp": iso(timestamp), **record}
        last = self._db.execute(
            "SELECT number, hash FROM audit_log ORDER BY number DESC LIMIT 1"
        ).fetchone()
        self._verify_head((last["number"], last["hash"]) if last else None)
        previous = last["hash"] if last else GENESIS
        h = chain_hash(previous, record)
        cursor = self._db.execute(
            "INSERT INTO audit_log (record, previous, hash) VALUES (?, ?, ?)",
            (json.dumps(record, ensure_ascii=False, sort_keys=True), previous, h),
        )
        number = int(cursor.lastrowid or 0)
        self._queue.append((number, h))
        if not self._in_transaction:
            self._anchor_queue()
        return {"number": number, **record, "previous": previous, "hash": h}

    def _verify_head(self, last: tuple[int, str] | None) -> None:
        """Refuse an append if the last record in the database is not the expected one.

        Expected is the last record logged in the running transaction, otherwise the last anchored
        one. A record that was added outside the registry blocks the audit log.
        """
        expected = self._queue[-1] if self._queue else self._head
        if last != expected:
            self.blocked = f"chain head {last} differs from the expected record {expected}"
            raise AuditLogError(
                f"{self.blocked}; the registry refuses further appends until a restart"
            )

    def _anchor_queue(self) -> None:
        """Write the anchors of all records just committed with one fsync."""
        lines, self._queue = self._queue, []
        if not lines:
            return
        if self._anchor is None:
            self._head = lines[-1]
            return
        try:
            with self._anchor.open("a", encoding="utf-8") as file:
                file.writelines(f"{number} {h}\n" for number, h in lines)
                file.flush()
                os.fsync(file.fileno())
            self._head = lines[-1]
        except OSError as error:
            self.blocked = str(error)
            raise AuditLogError(
                f"anchor write failed ({error}); the registry refuses further appends until a "
                "restart"
            ) from error

    def verify_at_start(self) -> ChainCheck:
        """Check chain and anchor before the registry accepts requests.

        Any deviation refuses to start, including an unanchored tail: the chain cannot tell a crash
        between commit and anchor write from a correctly hashed record that was appended (DESIGN
        4.6). That is why the registry never anchors afterwards by itself.

        Raises:
            AuditLogError: If chain or anchor are not valid or records are not anchored.
        """
        records = self.audit_log()
        anchor = read_anchor(self._anchor) if self._anchor is not None else None
        if self._anchor is not None and records and not anchor:
            raise AuditLogError("audit log has records but the anchor is empty; cannot be verified")
        outcome = verify_against_anchor(records, anchor) if anchor else ChainCheck(True, "intact")
        if not outcome.intact:
            raise AuditLogError(f"audit log not intact at start: {outcome.reason}")
        if outcome.not_anchored:
            raise AuditLogError(
                f"{outcome.not_anchored} audit log record(s) not anchored; the registry does not "
                "start until an administrator has assessed the tail (DESIGN 4.6)"
            )
        self._head = (records[-1]["number"], records[-1]["hash"]) if records else None
        return outcome

    def audit_log(self) -> list[dict[str, Any]]:
        """All records in order."""
        rows = self._db.execute("SELECT * FROM audit_log ORDER BY number").fetchall()
        return [
            {
                "number": r["number"],
                **json.loads(r["record"]),
                "previous": r["previous"],
                "hash": r["hash"],
            }
            for r in rows
        ]
