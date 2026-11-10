"""The public probe API: each wrapper reaches the internal it names with the right arguments.

The internals have their own tests; these pin the *contract* -- argument
resolution (an arch name or a definition), the open/close lifecycle, what
each probe forwards, and how `find_page_table_root` composes the note forms a
caller may hold. Page tables are the synthetic ones `test_paging_root` uses.
"""

from __future__ import annotations

import dataclasses
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

import pytest

import pakunoda
from pakunoda import probes
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import RunningKernelNote, VMCoreinfoFacts
from pakunoda.init_task import SwapperCommHits
from pakunoda.paging_root import (
    WIDTH_ASSUMED,
    WIDTH_FROM_CALLER,
    WIDTH_FROM_SELF_TEST,
    WIDTH_FROM_VMCOREINFO,
    PagingResult,
)
from tests.conftest import run_python
from tests.unit.test_paging_root import DELTA, INIT_TASK, _tables

if TYPE_CHECKING:
    from pathlib import Path

_BANNER = (
    b"Linux version 6.1.0-21-amd64 (debian-kernel@lists.debian.org) "
    b"(gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) "
    b"#1 SMP PREEMPT_DYNAMIC Debian 6.1.94-1 (2024-06-21)\x00"
)


@pytest.fixture
def banner_image(tmp_path: Path) -> Path:
    path = tmp_path / "image.raw"
    path.write_bytes(b"\x00" * 1000 + _BANNER + b"\x00" * 1000)
    return path


def _note_result(symbols: dict[str, int], numbers: dict[str, int], **extra: Any) -> ScanResult:
    return ScanResult(
        offset=0x5000,
        scanner_name="vmcoreinfo",
        confidence=0.9,
        evidence=("osrelease_found",),
        artifact_type="vmcoreinfo",
        metadata={"osrelease": "6.1.0", "symbols": symbols, "numbers": numbers, **extra},
    )


class TestPackageExports:
    def test_probes_and_paging_result_are_public(self) -> None:
        assert {"probes", "PagingResult", "extract_isf"} <= set(pakunoda.__all__)
        assert pakunoda.PagingResult is PagingResult

    def test_import_pakunoda_does_not_import_the_scanners(self) -> None:
        """The exports are lazy: a bare ``import pakunoda`` must stay cheap (~1.5 ms, not ~60)."""
        code = (
            "import sys, pakunoda; "
            "print(sorted(m for m in ('pakunoda.probes', 'pakunoda.paging_root', "
            "'pakunoda.scanners.btf_scanner', 'pakunoda.pipeline', "
            "'pakunoda.pipeline_stages.result', 'pakunoda.pipeline_stages.clock', "
            "'pakunoda.isf', 'pakunoda.btf', 'pakunoda.checks', 'pakunoda.errors', "
            "'pakunoda.config', 'pakunoda.generators.isf_validator') "
            "if m in sys.modules))"
        )
        assert run_python(code).stdout.strip() == "[]"

    def test_lazy_exports_resolve_cache_and_list(self) -> None:
        assert pakunoda.probes is probes
        assert "probes" in vars(pakunoda) and "PagingResult" in vars(pakunoda)
        assert {"probes", "PagingResult"} <= set(dir(pakunoda))

    def test_an_unknown_name_is_an_attribute_error(self) -> None:
        with pytest.raises(AttributeError, match="no attribute 'no_such_probe'"):
            pakunoda.no_such_probe  # noqa: B018 -- the access is the test


class TestDetectArch:
    def test_a_banner_names_its_architecture(self) -> None:
        assert probes.detect_arch(_BANNER.decode()) == "x86_64"

    def test_the_name_resolves(self) -> None:
        name = probes.detect_arch(_BANNER.decode())
        assert name is not None and probes.resolve_arch(name).name == name

    def test_text_naming_no_architecture_is_none(self) -> None:
        assert probes.detect_arch("not a banner") is None


class TestPagingFormatExport:
    def test_is_the_page_table_walker_s_format(self) -> None:
        from pakunoda.core.pagetable import PagingFormat

        assert probes.PagingFormat is PagingFormat
        assert {"PagingFormat", "detect_arch"} <= set(probes.__all__)


class TestResolveArch:
    def test_a_name_resolves(self) -> None:
        assert probes.resolve_arch("x86_64").name == "x86_64"

    def test_a_definition_passes_through(self) -> None:
        arch = X86_64Arch()
        assert probes.resolve_arch(arch) is arch

    def test_an_unknown_name_raises(self) -> None:
        with pytest.raises(ValueError, match="unknown architecture"):
            probes.resolve_arch("pdp11")


class TestOpenDump:
    def test_returned_open_and_closable(self, banner_image: Path) -> None:
        dump = probes.open_dump(banner_image)
        assert dump.read(1000, 13) == b"Linux version"
        dump.close()  # type: ignore[attr-defined]
        dump.close()  # type: ignore[attr-defined]  # idempotent

    def test_a_with_block_reuses_the_open_mapping_and_closes_it(self, banner_image: Path) -> None:
        dump = probes.open_dump(str(banner_image))
        with dump as entered:
            assert entered is dump
            assert entered.read(1000, 5) == b"Linux"
        with pytest.raises(Exception):  # noqa: B017,PT011 -- any refusal of a closed map
            dump.read(1000, 5)

    def test_reentering_after_close_reopens(self, banner_image: Path) -> None:
        dump = probes.open_dump(banner_image)
        dump.close()  # type: ignore[attr-defined]
        with dump:
            assert dump.read(1000, 5) == b"Linux"


class TestScanners:
    def test_scan_banners_and_best_banner_agree(self, banner_image: Path) -> None:
        with probes.open_dump(banner_image) as dump:
            banners = probes.scan_banners(dump)
            best = probes.best_banner(dump)
        assert banners and banners[0].artifact_type == "banner"
        assert best is not None and best.offset == banners[0].offset == 1000

    def test_scan_vmcoreinfo_keeps_the_best_by_default(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        three = [_note_result({}, {}) for _ in range(3)]
        monkeypatch.setattr(probes.VMCoreinfoScanner, "scan", lambda *a, **k: three)
        assert probes.scan_vmcoreinfo(object(), "x86_64") == three[:1]  # type: ignore[arg-type]
        assert probes.scan_vmcoreinfo(object(), "x86_64", first_only=False) == three  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        ("probe", "scanner"),
        [
            ("scan_kallsyms", "KallsymsScanner"),
            ("scan_btf", "BTFScanner"),
        ],
    )
    def test_hints_arch_and_deadline_are_forwarded(
        self,
        monkeypatch: pytest.MonkeyPatch,
        probe: str,
        scanner: str,
    ) -> None:
        seen: dict[str, Any] = {}

        class _Fake:
            def __init__(self, banner_phys_hints: Any = None) -> None:
                seen["hints"] = banner_phys_hints

            def scan(self, dump: Any, arch: Any, config: Any, deadline: Any) -> list[ScanResult]:
                seen.update(arch=arch.name, deadline=deadline)
                return []

        monkeypatch.setattr(probes, scanner, _Fake)
        deadline = object()
        assert getattr(probes, probe)(object(), "x86_64", deadline, banner_hints=[0x40]) == []
        assert seen == {"hints": [0x40], "arch": "x86_64", "deadline": deadline}
        getattr(probes, probe)(object(), "x86_64")
        assert seen["hints"] is None and seen["deadline"] is None

    def test_find_init_task_forwards_shift_and_symbols(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        seen: list[Any] = []
        # Nothing ranked -> find_init_task falls back to the legacy sweep, which
        # is what forwards the shift and the link-frame symbols.
        monkeypatch.setattr(probes, "rank_init_task_bases", lambda *args, **kwargs: ())
        monkeypatch.setattr(probes, "scan_swapper_comm_hits", lambda dump: SwapperCommHits())
        monkeypatch.setattr(
            probes,
            "synthesize_init_task_va",
            lambda *args, **kwargs: seen.append(args) or INIT_TASK,
        )
        found = probes.find_init_task(object(), "x86_64", kaslr_shift=0x10, symbols={"a": 1})  # type: ignore[arg-type]
        assert found == dataclasses.replace(INIT_TASK, verified=False)
        _, arch, shift, symbols = seen[0]
        assert (arch.name, shift, symbols) == ("x86_64", 0x10, {"a": 1})


class TestFindPageTableRoot:
    def test_symbols_route_self_tests_la57(self) -> None:
        tables = _tables(57)
        result = probes.find_page_table_root(
            tables.dump,
            "x86_64",
            INIT_TASK,  # type: ignore[arg-type]
            symbols={"init_top_pgt": tables.root + DELTA},
        )
        assert result is not None
        assert (result.source, result.levels, result.la57_source, result.verified) == (
            "symbols:init_top_pgt",
            5,
            WIDTH_FROM_SELF_TEST,
            True,
        )

    def test_a_scanned_note_supplies_root_and_depth(self) -> None:
        tables = _tables(57)
        note = _note_result(
            {"swapper_pg_dir": tables.root + DELTA},
            {"pgtable_l5_enabled": 1},
            pagesize=4096,
        )
        result = probes.find_page_table_root(
            tables.dump,
            "x86_64",
            INIT_TASK,
            vmcoreinfo=note,  # type: ignore[arg-type]
        )
        assert result is not None
        assert (result.source, result.levels, result.la57_source, result.verified) == (
            "vmcoreinfo:swapper_pg_dir",
            5,
            WIDTH_FROM_VMCOREINFO,
            True,
        )

    def test_accepted_facts_are_moved_to_the_runtime_frame(self) -> None:
        tables = _tables(48)
        shift = 0x20_0000
        facts = VMCoreinfoFacts(
            osrelease="6.1.0",
            kernel_offset=shift,
            symbols=MappingProxyType({"swapper_pg_dir": tables.root + DELTA - shift}),
            numbers=MappingProxyType({"pgtable_l5_enabled": 0}),
            page_size=4096,
            cross_validated=True,
            compared_symbols=3,
        )
        result = probes.find_page_table_root(
            tables.dump,
            "x86_64",
            INIT_TASK,
            vmcoreinfo=facts,  # type: ignore[arg-type]
        )
        assert result is not None
        assert (result.pgd_phys, result.levels, result.verified) == (tables.root, 4, True)

    def test_a_running_kernel_note_is_read_as_runtime(self) -> None:
        tables = _tables(48)
        note = RunningKernelNote(
            osrelease="6.1.0",
            kernel_offset=None,
            note_phys=0,
            symbols=MappingProxyType({"swapper_pg_dir": tables.root + DELTA}),
        )
        result = probes.find_page_table_root(
            tables.dump,
            X86_64Arch(),
            INIT_TASK,
            vmcoreinfo=note,  # type: ignore[arg-type]
        )
        assert result is not None
        assert (result.levels, result.la57_source, result.verified) == (
            4,
            WIDTH_FROM_SELF_TEST,
            True,
        )

    def test_an_explicit_width_wins(self) -> None:
        tables = _tables(48)
        result = probes.find_page_table_root(
            tables.dump,
            "x86_64",
            INIT_TASK,
            va_bits=48,  # type: ignore[arg-type]
            symbols={"init_top_pgt": tables.root + DELTA},
        )
        assert result is not None
        assert (result.la57_source, result.verified) == (WIDTH_FROM_CALLER, True)

    def test_with_nothing_given_the_note_is_scanned_for(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        tables = _tables(57)
        note = _note_result({"swapper_pg_dir": tables.root + DELTA}, {"pgtable_l5_enabled": 1})
        monkeypatch.setattr(probes, "scan_vmcoreinfo", lambda dump, arch: [note])
        result = probes.find_page_table_root(tables.dump, "x86_64", INIT_TASK)  # type: ignore[arg-type]
        assert result is not None and result.source == "vmcoreinfo:swapper_pg_dir"

    def test_init_task_is_located_when_not_given(self, monkeypatch: pytest.MonkeyPatch) -> None:
        tables = _tables(57)
        monkeypatch.setattr(probes, "find_init_task", lambda dump, arch: INIT_TASK)
        result = probes.find_page_table_root(
            tables.dump,
            "x86_64",
            symbols={"init_top_pgt": tables.root + DELTA},  # type: ignore[arg-type]
        )
        assert result is not None and result.verified

    def test_without_init_task_the_root_is_unverified_and_the_depth_assumed(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        tables = _tables(57)
        monkeypatch.setattr(probes, "find_init_task", lambda dump, arch: None)
        phys_base = 0x1000
        root_va = tables.root + 0xFFFF_FFFF_8000_0000 - phys_base
        note = _note_result({"swapper_pg_dir": root_va}, {"phys_base": phys_base})
        result = probes.find_page_table_root(tables.dump, "x86_64", vmcoreinfo=note)  # type: ignore[arg-type]
        assert result is not None
        assert (result.pgd_phys, result.la57_source, result.verified) == (
            tables.root,
            WIDTH_ASSUMED,
            False,
        )

    def test_a_note_naming_no_release_contributes_nothing(self) -> None:
        tables = _tables(48)
        note = _note_result({"swapper_pg_dir": tables.root + DELTA}, {})
        note.metadata["osrelease"] = ""
        assert (
            probes.find_page_table_root(
                tables.dump,
                "x86_64",
                INIT_TASK,
                vmcoreinfo=note,  # type: ignore[arg-type]
            )
            is None
        )
