"""The vmcoreinfo-directed kallsyms fast path, and its fall-back to the search.

Since Linux 6.0 the running kernel's vmcoreinfo note prints
``SYMBOL(kallsyms_*)`` for every table the decode needs. `KallsymsScanner`
tries those tables first and keeps the result only when the existing decode
accepts it, every table it located is where the note says, and the decoded
``_stext`` is the note's. Each test below stubs the decode (it has its own
suites) and pins one acceptance rule or one fall-back.
"""

from __future__ import annotations

from types import MappingProxyType, SimpleNamespace
from typing import TYPE_CHECKING, Any

from pakunoda.arch.registry import X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.translate import X86_64_START_KERNEL_MAP
from pakunoda.core.vmcoreinfo import RunningKernelNote, running_kernel_note
from pakunoda.errors import OutOfBoundsError
from pakunoda.pipeline import PipelineResult
from pakunoda.pipeline_stages import vmcoreinfo as vmcoreinfo_stage
from pakunoda.profile_selector import vmcoreinfo_note_hint
from pakunoda.scanners.kallsyms_directed import (
    PATH_SCAN,
    PATH_VMCOREINFO_DIRECTED,
    TABLE_PROVENANCE_KEY,
    anchor_disagreement,
    locate_tables_from_note,
    stext_disagreement,
)
from pakunoda.scanners.kallsyms_scanner import (
    CONTAINER_FORWARD_BASE_RELATIVE,
    DecodedTable,
    KallsymsScanner,
    ResolvedBase,
    TableAnchors,
)
from tests.conftest import banner_result

if TYPE_CHECKING:
    import pytest

CONFIG = PakunodaConfig()
PHYS_BASE = 0x2_0000_0000
#: x86_64's image delta for `PHYS_BASE`: ``va = phys + DELTA``.
DELTA = X86_64_START_KERNEL_MAP - PHYS_BASE
TOKEN_TABLE_PHYS = PHYS_BASE + 0x1000
#: 256 tokens of ``a_`` -- three bytes each with the NUL -- end exactly here.
TOKEN_INDEX_PHYS = TOKEN_TABLE_PHYS + 3 * 256
NUM_SYMS_PHYS = PHYS_BASE + 0x400
STEXT = 0xFFFFFFFF81000000 + 0x2E00000
SLIDE = 0x2E00000


def _note_symbols() -> dict[str, int]:
    return {
        "kallsyms_token_table": TOKEN_TABLE_PHYS + DELTA,
        "kallsyms_token_index": TOKEN_INDEX_PHYS + DELTA,
        "kallsyms_num_syms": NUM_SYMS_PHYS + DELTA,
        "_stext": STEXT,
    }


def _note(
    symbols: dict[str, int] | None = None,
    numbers: dict[str, int] | None = None,
    kernel_offset: int | None = SLIDE,
) -> RunningKernelNote:
    return RunningKernelNote(
        osrelease="6.8.0-52-generic",
        kernel_offset=kernel_offset,
        symbols=MappingProxyType(_note_symbols() if symbols is None else symbols),
        note_phys=0x1000,
        numbers=MappingProxyType({"phys_base": PHYS_BASE} if numbers is None else numbers),
    )


class _BytesDump:
    """`MemoryDump.read` over one buffer mapped at `PHYS_BASE`."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self, phys: int, size: int) -> bytes:
        start = phys - PHYS_BASE
        if start < 0 or start + size > len(self._data):
            raise OutOfBoundsError(f"{phys:#x}+{size:#x}")
        return self._data[start : start + size]


def _token_dump() -> _BytesDump:
    """A token table of 256 ``a_`` tokens followed by its index."""
    table = b"a_\x00" * 256
    index = b"".join((3 * i).to_bytes(2, "little") for i in range(256))
    buffer = bytearray(0x2000)
    start = TOKEN_TABLE_PHYS - PHYS_BASE
    buffer[start : start + len(table) + len(index)] = table + index
    return _BytesDump(bytes(buffer))


def _decoded(
    stext: int = STEXT, frame: str = "runtime", num_syms_phys: int = NUM_SYMS_PHYS
) -> DecodedTable:
    """A kernel-sized decode with enough Vol3 symbols to be decisive."""
    symbols = {f"sym_{i}": 0xFFFFFFFF81000000 + i for i in range(12_000)}
    symbols.update(dict.fromkeys(VOL3_REQUIRED_SYMBOLS[:4], 18446744071595622400))
    symbols["_stext"] = stext
    return DecodedTable(
        symbols=symbols,
        symbol_types=dict.fromkeys(symbols, "T"),
        base=ResolvedBase(
            0xFFFFFFFF81000000,
            "stub",
            frame,  # type: ignore[arg-type]
            container=CONTAINER_FORWARD_BASE_RELATIVE,
        ),
        anchors=TableAnchors(
            num_syms=num_syms_phys,
            token_table=TOKEN_TABLE_PHYS,
            token_index=TOKEN_INDEX_PHYS,
        ),
    )


def _searched() -> ScanResult:
    return ScanResult(
        offset=0x1234,
        scanner_name="kallsyms",
        confidence=0.9,
        evidence=(),
        artifact_type="kallsyms",
        metadata={"symbols": {}, "num_symbols": 0},
    )


def _scan(
    monkeypatch: pytest.MonkeyPatch,
    *,
    note: RunningKernelNote | None,
    decoded: DecodedTable | None = None,
    dump: Any = None,
    directed: bool = True,
) -> tuple[list[ScanResult], list[int]]:
    """Run `_scan` with the decode and the search stubbed; count searches."""
    searches: list[int] = []

    def fake_search(*_args: Any, **_kwargs: Any) -> list[ScanResult]:
        searches.append(1)
        return [_searched()]

    scanner = KallsymsScanner(vmcoreinfo_note=note, vmcoreinfo_directed=directed)
    monkeypatch.setattr(scanner, "_scan_by_search", fake_search)
    monkeypatch.setattr(
        scanner,
        "_try_decode_symbols",
        lambda *_a, **_k: _decoded() if decoded is None else decoded,
    )
    results = scanner._scan(
        _token_dump() if dump is None else dump,
        X86_64,
        CONFIG,  # type: ignore[arg-type]
    )
    return results, searches


def _refusal(results: list[ScanResult]) -> str:
    provenance = results[0].metadata[TABLE_PROVENANCE_KEY]
    assert provenance["path"] == PATH_SCAN
    return str(provenance["directed_refusal"])


class TestDirectedPathAccepted:
    def test_note_located_table_skips_the_search(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results, searches = _scan(monkeypatch, note=_note())
        assert searches == []
        assert len(results) == 1
        assert results[0].offset == TOKEN_TABLE_PHYS
        assert results[0].metadata[TABLE_PROVENANCE_KEY] == {
            "path": PATH_VMCOREINFO_DIRECTED,
            "directed_refusal": None,
        }

    def test_link_frame_table_is_compared_through_kernel_offset(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        link = _decoded(stext=STEXT - SLIDE, frame="link")
        results, searches = _scan(monkeypatch, note=_note(), decoded=link)
        assert searches == []
        assert results[0].metadata[TABLE_PROVENANCE_KEY]["path"] == (PATH_VMCOREINFO_DIRECTED)


class TestFallsBackToTheSearch:
    def test_without_a_note(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results, searches = _scan(monkeypatch, note=None)
        assert searches == [1]
        assert "no running-kernel vmcoreinfo note" in _refusal(results)

    def test_when_disabled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results, searches = _scan(monkeypatch, note=_note(), directed=False)
        assert searches == [1]
        assert _refusal(results) == "disabled"

    def test_note_missing_kallsyms_symbols(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results, searches = _scan(monkeypatch, note=_note(symbols={"_stext": STEXT}))
        assert searches == [1]
        assert "kallsyms_token_table" in _refusal(results)

    def test_note_without_image_delta(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results, searches = _scan(monkeypatch, note=_note(numbers={}))
        assert searches == [1]
        assert "image delta" in _refusal(results)

    def test_stext_mismatch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results, searches = _scan(
            monkeypatch, note=_note(), decoded=_decoded(stext=STEXT + 0x200000)
        )
        assert searches == [1]
        assert "_stext" in _refusal(results)

    def test_table_not_where_the_note_says(self, monkeypatch: pytest.MonkeyPatch) -> None:
        moved = _decoded(num_syms_phys=NUM_SYMS_PHYS + 8)
        results, searches = _scan(monkeypatch, note=_note(), decoded=moved)
        assert searches == [1]
        assert "kallsyms_num_syms" in _refusal(results)

    def test_unreadable_tables(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results, searches = _scan(monkeypatch, note=_note(), dump=_BytesDump(b"\x00" * 0x100))
        assert searches == [1]
        assert "unreadable" in _refusal(results)

    def test_bytes_that_are_not_a_token_index(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results, searches = _scan(monkeypatch, note=_note(), dump=_BytesDump(b"\x00" * 0x2000))
        assert searches == [1]
        assert "token index" in _refusal(results)

    def test_decoder_declines(self, monkeypatch: pytest.MonkeyPatch) -> None:
        empty = DecodedTable(symbols={}, symbol_types={}, base=None)
        results, searches = _scan(monkeypatch, note=_note(), decoded=empty)
        assert searches == [1]
        assert "decoder declined" in _refusal(results)

    def test_table_too_small_to_be_decisive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        small = DecodedTable(
            symbols={"_stext": STEXT},
            symbol_types={"_stext": "T"},
            base=_decoded().base,
            anchors=_decoded().anchors,
        )
        results, searches = _scan(monkeypatch, note=_note(), decoded=small)
        assert searches == [1]
        assert "not decisive" in _refusal(results)


class TestNoteHelpers:
    def test_locate_translates_every_kallsyms_symbol(self) -> None:
        location = locate_tables_from_note(_note(), X86_64)
        assert not isinstance(location, str)
        assert location.token_table == TOKEN_TABLE_PHYS
        assert location.token_index == TOKEN_INDEX_PHYS
        assert location.expected_phys["kallsyms_num_syms"] == NUM_SYMS_PHYS
        assert "_stext" not in location.expected_phys

    def test_locate_refuses_a_negative_offset(self) -> None:
        symbols = _note_symbols() | {"kallsyms_names": DELTA - 1}
        assert "below physical zero" in str(locate_tables_from_note(_note(symbols=symbols), X86_64))

    def test_anchor_disagreement_ignores_unmeasured_names(self) -> None:
        assert anchor_disagreement({"kallsyms_names": 1}, {"kallsyms_num_syms": 2}) is None
        assert anchor_disagreement({"kallsyms_names": 1}, {"kallsyms_names": 1}) is None

    def test_stext_refusals(self) -> None:
        assert "lacks SYMBOL(_stext)" in str(
            stext_disagreement(_note(symbols={}), {"_stext": STEXT}, "runtime")
        )
        assert "lacks _stext" in str(stext_disagreement(_note(), {}, "runtime"))
        assert "frame None" in str(stext_disagreement(_note(), {"_stext": STEXT}, None))
        no_offset = _note(kernel_offset=None)
        assert "frame 'link'" in str(stext_disagreement(no_offset, {"_stext": STEXT}, "link"))


def _vmcoreinfo_scan() -> ScanResult:
    return ScanResult(
        offset=0x5000,
        scanner_name="vmcoreinfo",
        confidence=0.95,
        evidence=(),
        artifact_type="vmcoreinfo",
        metadata={
            "osrelease": "6.8.0-52-generic",
            "kernel_offset": SLIDE,
            "symbols": {"_stext": STEXT},
            "numbers": {"phys_base": PHYS_BASE},
        },
    )


class TestNoteCarriesNumbers:
    def test_running_kernel_note_keeps_the_number_map(self) -> None:
        note = running_kernel_note([_vmcoreinfo_scan()], arch=X86_64, releases={"6.8.0-52-generic"})
        assert note is not None
        assert dict(note.numbers) == {"phys_base": PHYS_BASE}


class TestPipelineSettlesTheDirectingNote:
    def _settle(self, monkeypatch: pytest.MonkeyPatch, result: PipelineResult) -> list[int]:
        sweeps: list[int] = []

        def fake_scan(*_args: Any, **_kwargs: Any) -> list[ScanResult]:
            sweeps.append(1)
            return [_vmcoreinfo_scan()]

        monkeypatch.setattr(
            "pakunoda.scanners.vmcoreinfo_scanner.VMCoreinfoScanner.can_run",
            lambda *_a, **_k: True,
        )
        monkeypatch.setattr(
            "pakunoda.scanners.vmcoreinfo_scanner.VMCoreinfoScanner.scan", fake_scan
        )
        clock = SimpleNamespace(begin=lambda _stage: None, check=lambda _a: None)
        vmcoreinfo_stage._settle_kallsyms_directing_note(
            result,
            SimpleNamespace(),
            X86_64,
            CONFIG,
            clock,  # type: ignore[arg-type]
        )
        return sweeps

    def test_single_release_dump_gets_its_note(self, monkeypatch: pytest.MonkeyPatch) -> None:
        result = PipelineResult(scan_results=[banner_result(version="6.8.0-52-generic")])
        result.kernel_version = "6.8.0-52-generic"
        assert self._settle(monkeypatch, result) == [1]
        assert result.kallsyms_directing_note is not None
        assert result.running_kernel is None
        assert vmcoreinfo_note_hint(result) is result.kallsyms_directing_note

    def test_running_kernel_is_reused_without_a_sweep(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result = PipelineResult()
        result.running_kernel = _note()
        assert self._settle(monkeypatch, result) == []
        assert result.kallsyms_directing_note is result.running_kernel

    def test_no_release_no_note(self, monkeypatch: pytest.MonkeyPatch) -> None:
        result = PipelineResult()
        assert self._settle(monkeypatch, result) == []
        assert result.kallsyms_directing_note is None

    def test_hint_on_a_stand_in_result(self) -> None:
        assert vmcoreinfo_note_hint(SimpleNamespace()) is None
