"""Tests for `pakunoda.volatility3._location`.

The bug this module exists to fix was reported against a real dump path
containing a space, so the percent-decoding cases are the point; the rest pin
the decisions that make decoding safe to apply unconditionally.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from pakunoda.volatility3._location import dump_path_from_location


class TestPercentDecoding:
    """The reported defect: `.replace("file://", "")` is not URL decoding."""

    def test_a_space_survives_the_round_trip(self) -> None:
        """`Path.as_uri()` is what Volatility used to build the location."""
        original = Path("/data/my dump.lime")
        assert dump_path_from_location(original.as_uri()) == original

    @pytest.mark.parametrize(
        "name",
        [
            "my dump.lime",  # space -- the reported case
            "100%full.lime",  # a literal % must survive as %25 -> %
            "dump#1.lime",  # would otherwise be read as a URL fragment
            "a?b.lime",  # would otherwise be read as a query string
            "Grüße.lime",  # non-ASCII, percent-encoded as UTF-8
            "back\\slash.lime",  # legal in a POSIX filename
        ],
    )
    def test_awkward_names_round_trip(self, name: str) -> None:
        original = Path("/data") / name
        assert dump_path_from_location(original.as_uri()) == original

    def test_the_old_implementation_would_have_failed_these(self) -> None:
        """Guards the regression rather than merely asserting the new result.

        Without this, a future "simplification" back to `.replace()` would keep
        every test above green for the plain-path cases and break only the ones
        nobody runs on their laptop.
        """
        uri = Path("/data/my dump.lime").as_uri()
        old = Path(uri.replace("file://", ""))
        assert old != dump_path_from_location(uri)
        assert "%20" in str(old)


class TestNonLocalLocations:
    """Declining beats guessing: these do not name a file this process can open."""

    def test_a_remote_scheme_is_declined(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING):
            assert dump_path_from_location("http://example.com/dump.lime") is None
        assert "not a local file" in caplog.text

    def test_a_foreign_host_is_declined(self, caplog: pytest.LogCaptureFixture) -> None:
        """A same-named local file is not the file the URL asked for."""
        with caplog.at_level(logging.WARNING):
            assert dump_path_from_location("file://otherhost/data/x.lime") is None
        assert "not this machine" in caplog.text

    @pytest.mark.parametrize("host", ["", "localhost"])
    def test_the_two_local_hosts_are_accepted(self, host: str) -> None:
        assert dump_path_from_location(f"file://{host}/data/x.lime") == Path("/data/x.lime")


class TestBarePaths:
    """A path handed in without a scheme is the caller's own argument."""

    def test_a_bare_path_is_not_decoded(self) -> None:
        """Decoding here would rewrite a filename that legitimately holds %20."""
        assert dump_path_from_location("/data/literal%20name.lime") == Path(
            "/data/literal%20name.lime"
        )

    def test_a_bare_path_with_a_real_space_is_untouched(self) -> None:
        assert dump_path_from_location("/data/my dump.lime") == Path("/data/my dump.lime")

    def test_a_windows_drive_letter_is_not_mistaken_for_a_scheme(self) -> None:
        """`urlparse` reads `C:\\...` as scheme 'c'; rejecting it would break Windows."""
        assert dump_path_from_location(r"C:\dumps\x.lime") == Path(r"C:\dumps\x.lime")
