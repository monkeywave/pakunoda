"""Tests for `profile_selector.load_profile_isf`.

It is mocked everywhere else in the suite, so the loader itself was untested.
That is how it kept two defects: it caught `json.JSONDecodeError` but not
`UnicodeDecodeError`, so a binary file in the donor cache raised out of a
function documented to warn and return None; and its ``result: dict`` was an
unchecked annotation, so a manifest naming a JSON *list* returned one typed as
a dict and failed later somewhere unrelated. Both are pinned below.
"""

from __future__ import annotations

import json
import logging
import lzma
from typing import TYPE_CHECKING

from pakunoda.profile_selector import load_profile_isf
from tests.conftest import isf, lime_header

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _entry(path: Path) -> dict[str, str]:
    """A manifest entry naming *path* absolutely, as a harvest entry does."""
    return {"filename": path.name, "isf_path": str(path)}


class TestLoadProfileIsf:
    def test_a_plain_profile_loads(self, tmp_path: Path) -> None:
        path = tmp_path / "donor.json"
        path.write_text(json.dumps(isf()))

        assert load_profile_isf(_entry(path)) == isf()

    def test_an_xz_profile_loads(self, tmp_path: Path) -> None:
        """The cache stores some donors compressed."""
        path = tmp_path / "donor.json.xz"
        path.write_bytes(lzma.compress(json.dumps(isf()).encode()))

        assert load_profile_isf(_entry(path)) == isf()

    def test_xz_content_under_a_json_name_loads(self, tmp_path: Path) -> None:
        """Dispatch is on magic now, so a mis-named cache entry still works."""
        path = tmp_path / "donor.json"
        path.write_bytes(lzma.compress(json.dumps(isf()).encode()))

        assert load_profile_isf(_entry(path)) == isf()

    def test_a_binary_file_warns_instead_of_raising(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The `UnicodeDecodeError` hole: this used to propagate."""
        path = tmp_path / "donor.json"
        path.write_bytes(lime_header(0, 0xFFF) + b"\x00" * 0x1000)

        with caplog.at_level(logging.WARNING):
            assert load_profile_isf(_entry(path)) is None
        assert "Failed to load profile ISF" in caplog.text

    def test_a_json_list_is_not_returned_as_a_dict(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The unchecked-annotation hole: a list used to be handed back."""
        path = tmp_path / "donor.json"
        path.write_text("[1, 2, 3]")

        with caplog.at_level(logging.WARNING):
            assert load_profile_isf(_entry(path)) is None

    def test_malformed_json_warns(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        path = tmp_path / "donor.json"
        path.write_text('{"metadata":')

        with caplog.at_level(logging.WARNING):
            assert load_profile_isf(_entry(path)) is None

    def test_a_missing_file_warns(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        with caplog.at_level(logging.WARNING):
            assert load_profile_isf(_entry(tmp_path / "absent.json")) is None
        assert "not found" in caplog.text

    def test_an_entry_naming_no_file_is_none(self) -> None:
        assert load_profile_isf({}) is None
