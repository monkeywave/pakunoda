"""`symbol_synthesis.translation.walker_at_pgd`: the init_mm confirmation's walker (R251)."""

from __future__ import annotations

from typing import TYPE_CHECKING
from unittest.mock import MagicMock, sentinel

from pakunoda.symbol_synthesis import translation

if TYPE_CHECKING:
    import pytest


class TestWalkerAtPgd:
    def test_it_forwards_to_the_builder_with_no_fallback_anchors(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        build = MagicMock(return_value=sentinel.walker)
        monkeypatch.setattr(translation, "_build_verified_walker", build)
        walker = translation.walker_at_pgd(
            sentinel.dump,
            sentinel.translator,
            sentinel.init_task,
            sentinel.arch,
            4096,
            0xFFFF_FFFF_8240_A000,
        )
        assert walker is sentinel.walker
        build.assert_called_once_with(
            sentinel.dump,
            sentinel.translator,
            sentinel.init_task,
            0xFFFF_FFFF_8240_A000,
            sentinel.arch,
            page_size=4096,
        )

    def test_a_declined_build_is_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(translation, "_build_verified_walker", MagicMock(return_value=None))
        assert (
            translation.walker_at_pgd(
                sentinel.dump,
                sentinel.translator,
                sentinel.init_task,
                sentinel.arch,
                None,
                0x1000,
            )
            is None
        )


class TestImportLayering:
    def test_no_submodule_imports_the_pipeline(self) -> None:
        """The pipeline calls the synthesis; an import back would invert the layering."""
        from pathlib import Path

        package = Path(translation.__file__).parent
        offenders = [
            p.name
            for p in package.glob("*.py")
            if "from pakunoda.pipeline" in p.read_text()
            or "import pakunoda.pipeline" in p.read_text()
        ]
        assert offenders == []
