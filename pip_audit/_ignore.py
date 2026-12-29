"""
Parsing for pip-audit's `.pip-audit-ignore` file.

Each non-comment, non-blank line is an advisory ID, optionally followed by an
expiry date in `YYYY-MM-DD` form and an optional trailing `#` comment:

    # never expires (backwards compatible with plain ID lists)
    GHSA-w596-4wvx-j9j6
    GHSA-abcd-1234-5678 2026-12-31 # expires at the end of that day
    CVE-2024-1234 2025-01-01 # trailing comment after the date

An entry with no date never expires. An entry whose date is before today is
"expired" and is not applied. Today's date itself is still active (inclusive).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@dataclass(frozen=True)
class IgnoreEntry:
    """One parsed line of an ignore file."""

    advisory_id: str
    # None means "never expires".
    expire_date: date | None = None

    def is_expired(self, today: date) -> bool:
        """Whether this entry has expired as of `today` (dates are inclusive)."""
        return self.expire_date is not None and self.expire_date < today


@dataclass
class ParsedIgnoreFile:
    """Result of parsing an ignore file."""

    active: list[IgnoreEntry] = field(default_factory=list)
    expired: list[IgnoreEntry] = field(default_factory=list)
    # (line number, raw line, reason) for lines that could not be parsed.
    errors: list[tuple[int, str, str]] = field(default_factory=list)

    @property
    def active_ids(self) -> set[str]:
        return {entry.advisory_id for entry in self.active}


def _strip_comment(line: str) -> str:
    """Drop a trailing `#` comment (and everything after it) from `line`."""
    return line.split("#", 1)[0]


def parse_ignore_line(line: str) -> IgnoreEntry | None:
    """
    Parse a single ignore-file line.

    Returns None for blank/comment-only lines. Raises ValueError for
    malformed content lines (bad date, or extra fields).
    """
    stripped = _strip_comment(line).strip()
    if not stripped:
        return None
    fields = stripped.split()
    advisory_id = fields[0]
    if len(fields) == 1:
        return IgnoreEntry(advisory_id=advisory_id)
    if len(fields) > 2:
        raise ValueError(f"expected at most 2 fields, got {len(fields)}: {stripped!r}")
    date_str = fields[1]
    if not _DATE_RE.match(date_str):
        raise ValueError(f"invalid expiry date {date_str!r}")
    try:
        expire_date = date.fromisoformat(date_str)
    except ValueError as e:
        raise ValueError(f"invalid expiry date {date_str!r}: {e}") from e
    return IgnoreEntry(advisory_id=advisory_id, expire_date=expire_date)


def parse_ignore_file(path: Path, today: date | None = None) -> ParsedIgnoreFile:
    """
    Parse the ignore file at `path`, classifying entries as active or expired
    relative to `today` (defaults to the current date).
    """
    if today is None:
        today = date.today()
    parsed = ParsedIgnoreFile()
    text = path.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), start=1):
        try:
            entry = parse_ignore_line(line)
        except ValueError as e:
            parsed.errors.append((lineno, line, str(e)))
            continue
        if entry is None:
            continue
        if entry.is_expired(today):
            parsed.expired.append(entry)
        else:
            parsed.active.append(entry)
    return parsed
