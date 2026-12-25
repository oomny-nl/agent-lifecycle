"""Hash chain of the audit log: compute, anchor and verify.

Every record contains the hash of the previous one (SHA-256 over `previous || canonical JSON`).
Changing or omitting a record breaks the chain. The anchor (number and hash per record, on a
separate volume) also catches omitted tail records and an emptied table. Tamper-evident, not
tamper-proof: whoever can rewrite log and anchor can change both.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
TECHNICAL = ("number", "previous", "hash")


def canonical(record: dict[str, Any]) -> str:
    """Canonical JSON of a record (sorted keys, no whitespace)."""
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def chain_hash(previous: str, record: dict[str, Any]) -> str:
    """Hash of an audit record, chained to the previous hash."""
    return hashlib.sha256((previous + canonical(record)).encode()).hexdigest()


def verify_chain(records: list[dict[str, Any]]) -> tuple[bool, int | None]:
    """Verify the hash chain.

    Args:
        records: Records in order, each with `number`, `previous`, `hash` and the content.

    Returns:
        (True, None) if the chain is intact, else (False, number of the first wrong record).
    """
    previous = GENESIS
    for record in records:
        content = {k: v for k, v in record.items() if k not in TECHNICAL}
        if record["previous"] != previous or chain_hash(previous, content) != record["hash"]:
            return False, record["number"]
        previous = record["hash"]
    return True, None


def read_anchor(path: Path) -> list[tuple[int, str]] | None:
    """Anchor lines (number, hash); None if the file is missing."""
    if not path.exists():
        return None
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        number, h = line.split()
        entries.append((int(number), h))
    return entries


@dataclass(frozen=True)
class ChainCheck:
    """Outcome of the check of chain and anchor.

    Attributes:
        intact: True if chain and anchor are right.
        reason: `intact` or the reason for rejection.
        error_record: Number of the first wrong record, if the chain breaks.
        not_anchored: Number of records after the last anchor (at most 1 after a crash between
            commit and anchor write; more is an incident in production).
    """

    intact: bool
    reason: str
    error_record: int | None = None
    not_anchored: int = 0


def _anchor_mismatch(
    records: list[dict[str, Any]], anchor: list[tuple[int, str]]
) -> ChainCheck | None:
    hashes = {r["number"]: r["hash"] for r in records}
    for number, h in anchor:
        if number not in hashes:
            return ChainCheck(
                False, f"record {number} is in the anchor but missing from the log", number
            )
        if hashes[number] != h:
            return ChainCheck(False, f"record {number} differs from the anchor", number)
    # Every record up to the last anchor has to be anchored itself: otherwise an inserted record
    # with a correct hash, on which a later legitimate record was built, would go unnoticed.
    anchored = {number for number, _ in anchor}
    last = anchor[-1][0]
    for record in records:
        if record["number"] <= last and record["number"] not in anchored:
            number = record["number"]
            reason = f"record {number} precedes the last anchor but is not anchored"
            return ChainCheck(False, reason, number)
    return None


def verify_against_anchor(
    records: list[dict[str, Any]], anchor: list[tuple[int, str]] | None
) -> ChainCheck:
    """Verify chain and anchor.

    A log without an anchor is no evidence and is rejected; only an empty environment without
    records and without an anchor counts as intact.
    """
    if not records and not anchor:
        return ChainCheck(True, "intact")
    if not anchor:
        return ChainCheck(False, "anchor missing or empty; the log cannot be verified")
    intact, error = verify_chain(records)
    if not intact:
        return ChainCheck(False, f"chain broken at record {error}", error)
    mismatch = _anchor_mismatch(records, anchor)
    if mismatch is not None:
        return mismatch
    last_anchor = anchor[-1][0]
    tail = [r["number"] for r in records if r["number"] > last_anchor]
    if tail:
        return ChainCheck(
            True, f"intact; {len(tail)} record(s) after the anchor not anchored", None, len(tail)
        )
    return ChainCheck(True, "intact")
