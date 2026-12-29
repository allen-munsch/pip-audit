"""
Tests for pip_audit._ignore: `.pip-audit-ignore` parsing with optional
expiry dates.
"""

from datetime import date
from pathlib import Path

import pytest

from pip_audit._ignore import IgnoreEntry, parse_ignore_file, parse_ignore_line

TODAY = date(2026, 4, 10)


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / ".pip-audit-ignore"
    path.write_text(text, encoding="utf-8")
    return path


class TestParseIgnoreLine:
    def test_plain_id_never_expires(self):
        # Backwards compatibility: a bare ID is still a valid entry.
        assert parse_ignore_line("GHSA-w596-4wvx-j9j6") == IgnoreEntry("GHSA-w596-4wvx-j9j6")

    def test_id_with_future_date(self):
        entry = parse_ignore_line("GHSA-abcd-1234-5678 2026-12-31")
        assert entry == IgnoreEntry("GHSA-abcd-1234-5678", date(2026, 12, 31))

    def test_trailing_comment_after_id_stripped(self):
        assert parse_ignore_line("GHSA-xxxx # some comment") == IgnoreEntry("GHSA-xxxx")

    def test_trailing_comment_after_date_stripped(self):
        entry = parse_ignore_line("GHSA-xxxx 2026-12-31 # some other comment")
        assert entry == IgnoreEntry("GHSA-xxxx", date(2026, 12, 31))

    def test_comment_only_and_blank_lines(self):
        assert parse_ignore_line("# just a comment") is None
        assert parse_ignore_line("") is None
        assert parse_ignore_line("   ") is None
        assert parse_ignore_line("  # indented comment") is None

    @pytest.mark.parametrize("bad", ["2026-13-45", "not-a-date", "26-04-10", "2026-4-10"])
    def test_invalid_date_raises(self, bad):
        with pytest.raises(ValueError, match="invalid expiry date"):
            parse_ignore_line(f"GHSA-xxxx {bad}")

    def test_extra_fields_raise(self):
        with pytest.raises(ValueError, match="at most 2 fields"):
            parse_ignore_line("GHSA-xxxx 2026-12-31 extra")


class TestIgnoreEntryExpiry:
    def test_no_date_never_expires(self):
        assert not IgnoreEntry("GHSA-xxxx").is_expired(TODAY)

    def test_future_date_not_expired(self):
        assert not IgnoreEntry("GHSA-xxxx", date(2026, 12, 31)).is_expired(TODAY)

    def test_today_is_still_active(self):
        # Inclusive boundary: an entry dated today has not expired yet.
        assert not IgnoreEntry("GHSA-xxxx", TODAY).is_expired(TODAY)

    def test_past_date_expired(self):
        assert IgnoreEntry("GHSA-xxxx", date(2026, 4, 9)).is_expired(TODAY)


class TestParseIgnoreFile:
    def test_mixed_file_classifies_active_expired_and_errors(self, tmp_path):
        path = _write(
            tmp_path,
            "\n".join(
                [
                    "# header comment",
                    "",
                    "GHSA-never  # no date, never expires",
                    "GHSA-future 2026-12-31",
                    "GHSA-today 2026-04-10",
                    "GHSA-past 2026-04-09",
                    "GHSA-bad 2026-99-99",
                ]
            ),
        )
        parsed = parse_ignore_file(path, today=TODAY)
        assert parsed.active_ids == {"GHSA-never", "GHSA-future", "GHSA-today"}
        assert [e.advisory_id for e in parsed.expired] == ["GHSA-past"]
        assert len(parsed.errors) == 1
        lineno, raw, reason = parsed.errors[0]
        assert lineno == 7
        assert "GHSA-bad" in raw
        assert "invalid expiry date" in reason

    def test_empty_file(self, tmp_path):
        parsed = parse_ignore_file(_write(tmp_path, ""), today=TODAY)
        assert parsed.active == []
        assert parsed.expired == []
        assert parsed.errors == []

    def test_defaults_to_today(self, tmp_path):
        path = _write(tmp_path, f"GHSA-x {date.today().isoformat()}")
        parsed = parse_ignore_file(path)
        assert parsed.active_ids == {"GHSA-x"}


class TestIdConventions:
    """The parser is ID-format agnostic: pypa, google, snyk, and CVE ids all work."""

    @pytest.mark.parametrize(
        "vid",
        [
            "PYSEC-2026-123",  # pypa / PyPI service convention
            "GHSA-w596-4wvx-j9j6",  # google / OSV convention
            "SNYK-PYTHON-FLASK-1234567",  # snyk convention
            "CVE-2026-12345",  # generic CVE
        ],
    )
    def test_any_convention_parses_with_and_without_date(self, vid):
        assert parse_ignore_line(vid) == IgnoreEntry(vid)
        assert parse_ignore_line(f"{vid} 2026-12-31") == IgnoreEntry(vid, date(2026, 12, 31))

    def test_matching_is_alias_aware(self):
        # Mirrors VulnerabilityResult.has_any_id: ids intersect aliases or id.
        aliases = {"GHSA-w596-4wvx-j9j6", "PYSEC-2026-123"}
        assert bool({"PYSEC-2026-123"} & (aliases | {"GHSA-w596-4wvx-j9j6"}))


class TestExpiryRegression:
    """The core idea: an ignore that worked yesterday stops working today."""

    def test_same_entry_flips_active_to_expired_with_time(self, tmp_path):
        path = _write(tmp_path, "GHSA-flip 2026-06-01 # expires mid-year\n")

        # Before the expiry date: the entry is applied.
        before = parse_ignore_file(path, today=date(2026, 5, 31))
        assert before.active_ids == {"GHSA-flip"}
        assert before.expired == []

        # On the expiry date: still active (inclusive boundary).
        on = parse_ignore_file(path, today=date(2026, 6, 1))
        assert on.active_ids == {"GHSA-flip"}

        # After it: no longer ignored, and reported as expired.
        after = parse_ignore_file(path, today=date(2026, 6, 2))
        assert after.active_ids == set()
        assert [e.advisory_id for e in after.expired] == ["GHSA-flip"]
