"""Wiring of `ArchDefinition.text_from_stext` into the merged symbol table (roadmap R243).

The hook itself is tested in `tests/unit/arch/test_text_from_stext.py`. Here
only the gap-fill around it is: the gap predicate, the frame round trip
(`_stext`/`_end` reshifted in, `_text` de-shifted out), the decline, and the
post-merge pipeline step (no-op on a complete table, provenance record, lazy
reads). The arm64 numbers are the Debian 6.1 dump's.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING
from unittest.mock import MagicMock

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.mips import MIPS32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.errors import PakunodaError
from pakunoda.init_task import InitTaskResult
from pakunoda.pipeline import PipelineResult
from pakunoda.pipeline_stages import merged_tiers, synthesis_stage
from pakunoda.pipeline_stages.keys import (
    ETEXT_KEY,
    ETEXT_NO_ANCHOR,
    TEXT_FROM_STEXT_DECLINED,
    TEXT_FROM_STEXT_KEY,
    TEXT_FROM_STEXT_PROVENANCE,
)
from pakunoda.symbol_synthesis.text_bounds import recover_text_symbol, text_bound_gap

if TYPE_CHECKING:
    from collections.abc import Callable

    import pytest

X86_STEXT = 0xFFFF_FFFF_8100_0000
X86_SHIFT = 0x0100_0000
ARM64_TEXT = 0xFFFF_8000_0800_0000
ARM64_STEXT = 0xFFFF_8000_0801_0000
ARM64_IMAGE_SIZE = 0x1AA_0000
ARM64_END = ARM64_TEXT + ARM64_IMAGE_SIZE
ARM64_SHIFT = 0x20_0000


def _image_header(image_size: int = ARM64_IMAGE_SIZE) -> bytes:
    """A 0x40-byte arm64 Image header carrying the magic and *image_size*."""
    header = bytearray(0x40)
    header[0x10:0x18] = struct.pack("<Q", image_size)
    header[0x38:0x3C] = b"ARM\x64"
    return bytes(header)


def _reader(base: int, blob: bytes) -> Callable[[int, int], bytes | None]:
    """A runtime-VA `read_va` over *blob* mapped at *base*; None outside it."""

    def read_va(va: int, n: int) -> bytes | None:
        start = va - base
        if start < 0 or start + n > len(blob):
            return None
        return blob[start : start + n]

    return read_va


def _never_read(va: int, n: int) -> bytes | None:
    raise AssertionError("must not read")


class TestTextSymbolGap:
    def test_gap_when_only_stext(self) -> None:
        assert text_bound_gap({"_stext", "_end"}, "_text")

    def test_no_gap_when_text_present(self) -> None:
        assert not text_bound_gap({"_text", "_stext"}, "_text")

    def test_no_gap_without_stext(self) -> None:
        assert not text_bound_gap({"_end"}, "_text")


class TestRecoverTextSymbol:
    def test_noop_when_text_present(self) -> None:
        symbols = {"_text": X86_STEXT, "_stext": X86_STEXT}
        assert recover_text_symbol(X86_64Arch(), symbols, 0, _never_read) is None

    def test_x86_64_equals_stext_in_link_frame(self) -> None:
        symbols = {"_stext": X86_STEXT}
        assert recover_text_symbol(X86_64Arch(), symbols, X86_SHIFT, _never_read) == X86_STEXT

    def test_aarch64_reads_runtime_frame_and_deshifts(self) -> None:
        symbols = {"_stext": ARM64_STEXT, "_end": ARM64_END}
        read = _reader(ARM64_TEXT + ARM64_SHIFT, _image_header())
        assert recover_text_symbol(AArch64Arch(), symbols, ARM64_SHIFT, read) == ARM64_TEXT

    def test_aarch64_declines_on_image_size_mismatch(self) -> None:
        symbols = {"_stext": ARM64_STEXT, "_end": ARM64_END + 0x1000}
        read = _reader(ARM64_TEXT, _image_header())
        assert recover_text_symbol(AArch64Arch(), symbols, 0, read) is None

    def test_declines_when_hook_answers_none(self) -> None:
        symbols = {"_stext": 0x8000_1000}
        assert recover_text_symbol(MIPS32Arch(), symbols, 0, _never_read) is None


_ANCHOR = InitTaskResult(
    va=0xFFFF_8000_0A00_0000, phys=0x4A00_0000, va_to_pa_delta=0xFFFF_7FFF_C000_0000
)


def _merge(
    arch: object,
    symbols: dict[str, int],
    *,
    kaslr_shift: int = 0,
) -> PipelineResult:
    result = PipelineResult()
    merged_tiers._merge_text_symbol(
        synthesis_stage._post_merge_tier_inputs(
            result,
            MagicMock(),
            arch,  # type: ignore[arg-type]
            symbols,
            None,
            kaslr_shift,
            _ANCHOR,
        )
    )
    return result


class TestMergeTextSymbol:
    def test_noop_on_complete_table(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            merged_tiers, "recover_text_symbol", MagicMock(side_effect=AssertionError)
        )
        symbols = {"_text": X86_STEXT, "_stext": X86_STEXT}
        result = _merge(X86_64Arch(), symbols)
        assert TEXT_FROM_STEXT_KEY not in result.metadata
        assert symbols == {"_text": X86_STEXT, "_stext": X86_STEXT}

    def test_x86_64_adopts_without_building_reads(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            synthesis_stage, "post_merge_context", MagicMock(side_effect=AssertionError)
        )
        symbols = {"_stext": X86_STEXT}
        result = _merge(X86_64Arch(), symbols, kaslr_shift=X86_SHIFT)
        assert symbols["_text"] == X86_STEXT
        assert result.metadata[TEXT_FROM_STEXT_KEY] == {
            "provenance": TEXT_FROM_STEXT_PROVENANCE,
            "symbols": ["_text"],
        }

    def test_aarch64_reads_through_post_merge_reader(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        reads = MagicMock()
        reads.return_value.reader.raw = _reader(ARM64_TEXT, _image_header())
        monkeypatch.setattr(synthesis_stage, "post_merge_context", reads)
        monkeypatch.setattr(synthesis_stage, "BTFTypeTable", MagicMock)
        result = PipelineResult()
        symbols = {"_stext": ARM64_STEXT, "_end": ARM64_END}
        merged_tiers._merge_text_symbol(
            synthesis_stage._post_merge_tier_inputs(
                result, MagicMock(), AArch64Arch(), symbols, MagicMock(), 0, _ANCHOR
            )
        )
        assert symbols["_text"] == ARM64_TEXT
        assert reads.call_count == 1
        assert reads.call_args.args[2] is _ANCHOR

    def test_records_refusal_when_declined(self) -> None:
        symbols = {"_stext": 0x8000_1000}
        result = _merge(MIPS32Arch(), symbols)
        assert "_text" not in symbols
        assert result.metadata[TEXT_FROM_STEXT_KEY]["refusal"] == TEXT_FROM_STEXT_DECLINED

    # R243 (2026-10-09): unreadable reads no longer decline an aligned
    # `_stext`; arm64's linker layout (`_stext` = `_text` + 64 KiB) answers.
    def test_aarch64_without_btf_reads_nothing_and_falls_back_to_the_layout(self) -> None:
        symbols = {"_stext": ARM64_STEXT, "_end": ARM64_END}
        result = _merge(AArch64Arch(), symbols)
        assert symbols["_text"] == ARM64_TEXT
        assert result.metadata[TEXT_FROM_STEXT_KEY]["symbols"] == ["_text"]

    def test_aarch64_without_btf_declines_a_misaligned_stext(self) -> None:
        symbols = {"_stext": ARM64_STEXT + 0x8, "_end": ARM64_END}
        result = _merge(AArch64Arch(), symbols)
        assert "_text" not in symbols
        assert result.metadata[TEXT_FROM_STEXT_KEY]["symbols"] == []


# `_etext` (KALLSYMS=n): the gap predicate and the post-merge step around
# `recover_etext_symbol`; the recovery itself is tested in
# `tests/unit/recovery/test_etext.py`.
X86_ETEXT = 0xFFFF_FFFF_8200_3142


class TestEtextSymbolGap:
    def test_gap_when_only_stext(self) -> None:
        assert text_bound_gap({"_stext"}, "_etext")

    def test_no_gap_when_etext_present(self) -> None:
        assert not text_bound_gap({"_stext", "_etext"}, "_etext")

    def test_no_gap_without_stext(self) -> None:
        assert not text_bound_gap({"_text"}, "_etext")


def _merge_etext(symbols: dict[str, int], btf: object = None) -> PipelineResult:
    result = PipelineResult()
    merged_tiers._merge_etext_symbol(
        synthesis_stage._post_merge_tier_inputs(
            result,
            MagicMock(),
            X86_64Arch(),
            symbols,
            btf,  # type: ignore[arg-type]
            0,
            _ANCHOR,
        )
    )
    return result


class TestMergeEtextSymbol:
    def test_noop_on_complete_table(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            merged_tiers, "recover_etext_symbol", MagicMock(side_effect=AssertionError)
        )
        symbols = {"_stext": X86_STEXT, "_etext": X86_ETEXT}
        assert ETEXT_KEY not in _merge_etext(symbols).metadata

    def test_refuses_without_btf_anchor(self) -> None:
        symbols = {"_stext": X86_STEXT}
        result = _merge_etext(symbols)
        assert "_etext" not in symbols
        assert result.metadata[ETEXT_KEY]["refusal"] == ETEXT_NO_ANCHOR

    def test_adopts_recovered_value(self, monkeypatch: pytest.MonkeyPatch) -> None:
        recover = MagicMock(return_value=(X86_ETEXT, ""))
        context = MagicMock()
        monkeypatch.setattr(merged_tiers, "recover_etext_symbol", recover)
        monkeypatch.setattr(synthesis_stage, "post_merge_context", context)
        monkeypatch.setattr(synthesis_stage, "BTFTypeTable", MagicMock)
        symbols = {"_stext": X86_STEXT}
        result = _merge_etext(symbols, MagicMock())
        assert symbols["_etext"] == X86_ETEXT
        assert result.metadata[ETEXT_KEY]["symbols"] == ["_etext"]
        assert context.call_args.args[2] is _ANCHOR
        assert recover.call_args.args[0] is context.return_value

    def test_records_a_failed_recovery(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            merged_tiers, "recover_etext_symbol", MagicMock(side_effect=PakunodaError("boom"))
        )
        monkeypatch.setattr(synthesis_stage, "post_merge_context", MagicMock())
        monkeypatch.setattr(synthesis_stage, "BTFTypeTable", MagicMock)
        symbols = {"_stext": X86_STEXT}
        result = _merge_etext(symbols, MagicMock())
        assert result.metadata[ETEXT_KEY]["refusal"] == "_etext recovery failed: boom"

    def test_records_refusal(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            merged_tiers, "recover_etext_symbol", MagicMock(return_value=(None, "no"))
        )
        monkeypatch.setattr(synthesis_stage, "post_merge_context", MagicMock())
        monkeypatch.setattr(synthesis_stage, "BTFTypeTable", MagicMock)
        symbols = {"_stext": X86_STEXT}
        result = _merge_etext(symbols, MagicMock())
        assert "_etext" not in symbols
        assert result.metadata[ETEXT_KEY]["refusal"] == "no"


def test_page_table_text_end_without_walker_is_none() -> None:
    from pakunoda.symbol_synthesis.translation import _page_table_text_end

    assert _page_table_text_end(None, X86_STEXT, X86_64Arch()) is None
