"""Relocation of the donor profile cache via ``PAKUNODA_CACHE_DIR``.

The donor cache is roughly 15 GB and is not shipped, so its root has to be the
operator's choice. These tests pin the three properties that makes possible:
the unchanged default, the honoured override, and the empty-means-unset rule.

They also pin the property that the rest of the suite silently depends on --
that `PROFILE_MANIFEST_PATH` and `ISF_CACHE_DIR` stay module-level `Path`
objects, because 28 sites across three other test modules rebind them with
`patch.object` / `monkeypatch.setattr`.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

import pakunoda.donor_index as _di
import pakunoda.profile_selector as _ps


class TestCacheRootDefault:
    """With the variable unset, nothing about the paths may change."""

    def test_default_root_is_dot_cache_pakunoda(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv(_ps.CACHE_DIR_ENV_VAR, raising=False)

        assert _ps._cache_root() == Path.home() / ".cache/pakunoda"

    def test_default_manifest_and_isf_paths_are_unchanged(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The exact paths every existing install already uses."""
        monkeypatch.delenv(_ps.CACHE_DIR_ENV_VAR, raising=False)
        root = _ps._cache_root()

        assert root / "profile_manifest.json" == (
            Path.home() / ".cache/pakunoda/profile_manifest.json"
        )
        assert root / "isf_profiles" == Path.home() / ".cache/pakunoda/isf_profiles"


class TestCacheRootOverride:
    """A set variable relocates both paths together."""

    def test_absolute_value_is_honoured(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv(_ps.CACHE_DIR_ENV_VAR, str(tmp_path / "donors"))

        assert _ps._cache_root() == tmp_path / "donors"

    def test_tilde_prefixed_value_is_expanded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A shell that did not expand ``~`` must not yield a literal ``~`` dir."""
        monkeypatch.setenv(_ps.CACHE_DIR_ENV_VAR, "~/somewhere/donors")

        root = _ps._cache_root()

        assert root == Path.home() / "somewhere/donors"
        assert "~" not in str(root)

    def test_root_is_not_symlink_resolved(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Symlinking the cache root stays the documented relocation trick."""
        target = tmp_path / "real"
        target.mkdir()
        link = tmp_path / "link"
        link.symlink_to(target)
        monkeypatch.setenv(_ps.CACHE_DIR_ENV_VAR, str(link))

        assert _ps._cache_root() == link


class TestCacheRootBlankValues:
    """Exporting the variable empty means "unset", not "here"."""

    @pytest.mark.parametrize("blank", ["", " \t\n "])
    def test_blank_value_falls_back_to_default(
        self, monkeypatch: pytest.MonkeyPatch, blank: str
    ) -> None:
        """The hazard: a blank value must not resolve to the CWD or to ``/``.

        Both cases go through one branch -- `str.strip()` treats every kind of
        whitespace alike -- so two values cover it. Asserting the default
        outright rules out the CWD and root by construction.
        """
        monkeypatch.setenv(_ps.CACHE_DIR_ENV_VAR, blank)

        assert _ps._cache_root() == Path.home() / ".cache/pakunoda"

    def test_surrounding_whitespace_is_stripped(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv(_ps.CACHE_DIR_ENV_VAR, f"  {tmp_path / 'donors'}\n")

        assert _ps._cache_root() == tmp_path / "donors"


class TestConstantsStayPatchable:
    """The property the 28 `patch.object` sites elsewhere depend on.

    It is no longer only those sites. `tests/conftest.py`'s autouse
    `bundled_donor_index_disabled` rebinds `donor_index.BUNDLED_INDEX_PATH`
    and `donor_index.CACHE_INDEX_PATH` with `monkeypatch.setattr` for **every
    test in the suite**, so if either of those stops being a module-level
    `Path` -- computed inside a function, turned into a `str`, or read through
    a property -- the fixture silently stops hiding the 11,123-row bundled
    catalogue and roughly 22 "nothing was selected" assertions start answering
    from upstream rows. That failure has no error of its own, which is why it
    is pinned here.
    """

    @pytest.mark.parametrize(
        ("module", "name"),
        [
            (_ps, "PROFILE_MANIFEST_PATH"),
            (_ps, "ISF_CACHE_DIR"),
            (_di, "BUNDLED_INDEX_PATH"),
            (_di, "CACHE_INDEX_PATH"),
        ],
    )
    def test_constant_is_a_module_level_path(self, module: object, name: str) -> None:
        value = getattr(module, name)

        assert isinstance(value, Path)
        assert not callable(value)

    @pytest.mark.parametrize("name", ["BUNDLED_INDEX_PATH", "CACHE_INDEX_PATH"])
    def test_index_constant_is_rebindable_by_patch_object(
        self, name: str, tmp_path: Path
    ) -> None:
        """Exactly the manoeuvre the autouse fixture performs on both."""
        original = getattr(_di, name)
        substitute = tmp_path / "elsewhere.json.gz"

        with patch.object(_di, name, substitute):
            assert getattr(_di, name) == substitute
        assert getattr(_di, name) == original

    def test_constants_hang_off_one_shared_root(self) -> None:
        assert _ps.PROFILE_MANIFEST_PATH.parent == _ps.ISF_CACHE_DIR.parent
        assert _ps.PROFILE_MANIFEST_PATH.name == "profile_manifest.json"
        assert _ps.ISF_CACHE_DIR.name == "isf_profiles"

    def test_constants_are_rebindable_by_patch_object(self, tmp_path: Path) -> None:
        """Exactly the manoeuvre the other three test modules perform."""
        substitute = tmp_path / "cache"

        with patch.object(_ps, "ISF_CACHE_DIR", substitute):
            assert _ps.ISF_CACHE_DIR == substitute  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs
        assert _ps.ISF_CACHE_DIR != substitute  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs
