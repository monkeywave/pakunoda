"""Materialising the names a kernel defines as other names.

On x86_64 ``swapper_pg_dir`` is a preprocessor alias -- ``#define
swapper_pg_dir init_top_pgt`` in ``arch/x86/include/asm/pgtable_64.h``, renamed
from ``init_level4_pgt`` by commit 65ade2f872b4 in 4.13. A macro emits no
kallsyms entry, so the name is absent from every x86_64 kallsyms table ever
decoded here: 159,050 names on the 6.12.48 dump and not one of them, absent
from the dwarf2json ground truth for 6.14, count zero in every x86_64 ISF in
the corpus. The value, meanwhile, is sitting under ``init_top_pgt``.

These tests pin the supply mechanism and the two places it touches something
that was already delicate: the vmcoreinfo consistency check, whose premise is
that the symbols it compares are independent observations, and ``needed``,
which decides whether the independent pointer-following derivation still runs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

if TYPE_CHECKING:
    from collections.abc import Mapping

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import VMCOREINFO_ARTIFACT, select_vmcoreinfo
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.init_task import InitTaskResult
from pakunoda.pipeline import SYMBOL_ALIASES_KEY, Pipeline, PipelineResult, _apply_symbol_aliases
from pakunoda.pipeline_stages import merged_tiers
from pakunoda.pipeline_stages import vmcoreinfo as vmcoreinfo_stage
from tests.conftest import (
    banner_result,
    btf_result,
    kallsyms_result,
    mock_dump_context,
    mock_type_store,
    mock_type_table,
)

#: x86_64 link-frame addresses. `_stext` is the architecture's own
#: `default_stext`, so the KASLR shift reads as zero and nothing below has to
#: reason about two frames at once.
STEXT = 0xFFFF_FFFF_8100_0000
INIT_TOP_PGT = 0xFFFF_FFFF_8202_2000
INIT_LEVEL4_PGT = 0xFFFF_FFFF_8203_3000
ALREADY_KNOWN_PGD = 0xFFFF_FFFF_8204_4000


class TestApplySymbolAliases:
    def test_fills_swapper_pg_dir_from_init_top_pgt(self) -> None:
        """The x86_64 case in one assertion: the name is unfindable, the value is not."""
        symbols = {"_stext": STEXT, "init_top_pgt": INIT_TOP_PGT}

        aliased = _apply_symbol_aliases(symbols, X86_64)

        assert symbols["swapper_pg_dir"] == INIT_TOP_PGT
        assert aliased == {"swapper_pg_dir": "init_top_pgt"}

    def test_prefers_init_top_pgt_when_both_spellings_are_present(self) -> None:
        """Ordering is the 4.13 rename boundary, not a preference.

        No real kernel carries both spellings, so this table cannot occur in
        the wild. It is constructed anyway because the ordering is only
        observable when they collide, and a silent reordering of the tuple
        would otherwise change which release the profile describes with no
        test noticing.
        """
        symbols = {
            "init_top_pgt": INIT_TOP_PGT,
            "init_level4_pgt": INIT_LEVEL4_PGT,
        }

        aliased = _apply_symbol_aliases(symbols, X86_64)

        assert symbols["swapper_pg_dir"] == INIT_TOP_PGT
        assert aliased == {"swapper_pg_dir": "init_top_pgt"}

    def test_falls_back_to_init_level4_pgt_on_a_pre_4_13_kernel(self) -> None:
        symbols = {"_stext": STEXT, "init_level4_pgt": INIT_LEVEL4_PGT}

        aliased = _apply_symbol_aliases(symbols, X86_64)

        assert symbols["swapper_pg_dir"] == INIT_LEVEL4_PGT
        assert aliased == {"swapper_pg_dir": "init_level4_pgt"}

    def test_never_overrides_a_swapper_pg_dir_already_present(self) -> None:
        """The same "fills gaps only" invariant `_adopt_gap_symbols` enforces.

        An override would leave the profile's two halves based differently,
        which is invisible from inside the profile and which Volatility cannot
        detect at all.
        """
        symbols = {
            "init_top_pgt": INIT_TOP_PGT,
            "swapper_pg_dir": ALREADY_KNOWN_PGD,
        }

        aliased = _apply_symbol_aliases(symbols, X86_64)

        assert symbols["swapper_pg_dir"] == ALREADY_KNOWN_PGD
        assert aliased == {}

    def test_is_a_no_op_when_no_source_spelling_was_recovered(self) -> None:
        symbols = {"_stext": STEXT}

        aliased = _apply_symbol_aliases(symbols, X86_64)

        assert symbols == {"_stext": STEXT}
        assert aliased == {}

    def test_is_idempotent(self) -> None:
        """The second pass finds the target filled and reports nothing.

        `_execute` calls this once, but the report is what
        `SYMBOL_ALIASES_KEY` publishes and what `needed` subtracts, so a second
        application quietly re-reporting the same name would double-count in
        both.
        """
        symbols = {"_stext": STEXT, "init_top_pgt": INIT_TOP_PGT}

        first = _apply_symbol_aliases(symbols, X86_64)
        snapshot = dict(symbols)
        second = _apply_symbol_aliases(symbols, X86_64)

        assert first == {"swapper_pg_dir": "init_top_pgt"}
        assert second == {}
        assert symbols == snapshot

    def test_aarch64_symbols_are_left_untouched(self) -> None:
        """ARM64's `swapper_pg_dir` is a real, separately linked symbol.

        All four ARM64 corpus profiles carry it and the ARM64 Vol3 fork reads
        it directly for TTBR1, so aliasing it would publish one address under a
        name that already has a different one.
        """
        symbols = {
            "_text": 0xFFFF_8000_8000_0000,
            "init_top_pgt": INIT_TOP_PGT,
        }

        aliased = _apply_symbol_aliases(symbols, AARCH64)

        assert "swapper_pg_dir" not in symbols
        assert aliased == {}

    def test_an_unknown_architecture_aliases_nothing(self) -> None:
        """`arch` is still None on a run whose detection failed."""
        symbols = {"init_top_pgt": INIT_TOP_PGT}

        assert _apply_symbol_aliases(symbols, None) == {}
        assert "swapper_pg_dir" not in symbols


# ---------------------------------------------------------------------------
# The vmcoreinfo interaction
# ---------------------------------------------------------------------------

RELEASE = "6.12.48-x86_64"


@pytest.fixture
def dump(tmp_path: Path) -> Any:
    path = tmp_path / "tiny.raw"
    path.write_bytes(b"\x00" * 8192)
    with MemoryDump(path) as opened:
        yield opened


def _note(**overrides: Any) -> ScanResult:
    """A vmcoreinfo note already in the link frame (KERNELOFFSET 0)."""
    metadata: dict[str, Any] = {
        "osrelease": RELEASE,
        "kernel_offset": 0,
        "symbols": {
            "_stext": STEXT,
            "swapper_pg_dir": INIT_TOP_PGT,
            "init_uts_ns": 0xFFFF_FFFF_8250_0000,
        },
        "numbers": {"pgtable_l5_enabled": 0},
        "pagesize": 4096,
    }
    metadata.update(overrides)
    return ScanResult(
        offset=0x1002FE018,
        scanner_name="vmcoreinfo",
        confidence=0.95,
        evidence=("osrelease_found",),
        artifact_type=VMCOREINFO_ARTIFACT,
        metadata=metadata,
    )


def _patch_scan(monkeypatch: pytest.MonkeyPatch, results: list[ScanResult]) -> None:
    monkeypatch.setattr(
        "pakunoda.scanners.vmcoreinfo_scanner.VMCoreinfoScanner.scan",
        lambda self, *a, **k: results,
    )


def _merge(dump: Any, symbols: dict[str, int], aliases: Mapping[str, str]) -> PipelineResult:
    result = PipelineResult()
    result.kernel_version = RELEASE
    vmcoreinfo_stage._merge_vmcoreinfo(
        result, dump, X86_64, PakunodaConfig(), symbols, aliases=aliases
    )
    return result


class TestAliasesAreWithheldFromTheNoteCheck:
    """`select_vmcoreinfo`'s premise is that the names it compares are
    independent observations from kallsyms. An alias is a restatement of
    another entry in the same table, so feeding it in lets our own derivation
    veto a real note -- and losing a note is measured to take `module_kset`,
    `modules` and `net_namespace_list` from a correct address to None and to
    lose `node_online_map` outright (see `_merge_vmcoreinfo`'s docstring)."""

    def test_the_aliased_name_never_reaches_select_vmcoreinfo(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen: list[set[str]] = []

        def spy(*args: Any, **kwargs: Any) -> Any:
            seen.append(set(kwargs["kallsyms_symbols"]))
            return select_vmcoreinfo(*args, **kwargs)

        monkeypatch.setattr(vmcoreinfo_stage, "select_vmcoreinfo", spy)
        _patch_scan(monkeypatch, [_note()])
        symbols = {"_stext": STEXT, "init_top_pgt": INIT_TOP_PGT}
        aliases = _apply_symbol_aliases(symbols, X86_64)

        _merge(dump, symbols, aliases)

        assert seen == [{"_stext", "init_top_pgt"}]

    def test_a_disagreeing_alias_would_otherwise_reject_the_whole_note(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The control: pass the alias in and `_resolve_kernel_offset` sees two
        distinct displacements over the shared names and discards the note."""
        _patch_scan(monkeypatch, [_note()])
        symbols = {"_stext": STEXT, "init_top_pgt": 0xFFFF_FFFF_8299_9000}
        aliases = _apply_symbol_aliases(symbols, X86_64)

        result = _merge(dump, symbols, aliases={})

        assert result.vmcoreinfo is None
        assert any("distinct displacements" in w for w in result.warnings)
        assert aliases == {"swapper_pg_dir": "init_top_pgt"}

    def test_withholding_costs_nothing_when_the_note_agrees(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Cross-validation is `compared > 0`, and `_stext` alone satisfies it."""
        _patch_scan(monkeypatch, [_note()])
        symbols = {"_stext": STEXT, "init_top_pgt": INIT_TOP_PGT}
        aliases = _apply_symbol_aliases(symbols, X86_64)

        result = _merge(dump, symbols, aliases)

        assert result.vmcoreinfo is not None
        assert result.vmcoreinfo.cross_validated
        assert not any("alias disagreement" in w for w in result.warnings)


class TestAliasDisagreementIsLoudButNotFatal:
    def test_a_disagreement_warns_without_rejecting_the_note(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The check the withholding gave up, restored where it costs nothing.

        The note still carries every layout fact, so naming one symbol beats
        discarding all of them -- which is exactly what feeding the alias into
        `select_vmcoreinfo` would have done instead.
        """
        _patch_scan(monkeypatch, [_note()])
        symbols = {"_stext": STEXT, "init_top_pgt": 0xFFFF_FFFF_8299_9000}
        aliases = _apply_symbol_aliases(symbols, X86_64)

        result = _merge(dump, symbols, aliases)

        assert result.vmcoreinfo is not None
        assert not any("Vmcoreinfo rejected" in w for w in result.warnings)
        (warning,) = [w for w in result.warnings if "alias disagreement" in w]
        assert "swapper_pg_dir" in warning
        assert "init_top_pgt" in warning
        assert f"{INIT_TOP_PGT:#x}" in warning
        assert f"{0xFFFF_FFFF_8299_9000:#x}" in warning
        assert f"{INIT_TOP_PGT - 0xFFFF_FFFF_8299_9000:+#x}" in warning

    def test_the_alias_value_survives_the_disagreement(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """kallsyms outranks the note, and an alias is a kallsyms value."""
        _patch_scan(monkeypatch, [_note()])
        symbols = {"_stext": STEXT, "init_top_pgt": 0xFFFF_FFFF_8299_9000}
        aliases = _apply_symbol_aliases(symbols, X86_64)

        _merge(dump, symbols, aliases)

        assert symbols["swapper_pg_dir"] == 0xFFFF_FFFF_8299_9000

    def test_a_note_that_does_not_publish_the_target_says_nothing(
        self, dump: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_scan(monkeypatch, [_note(symbols={"_stext": STEXT})])
        symbols = {"_stext": STEXT, "init_top_pgt": INIT_TOP_PGT}
        aliases = _apply_symbol_aliases(symbols, X86_64)

        result = _merge(dump, symbols, aliases)

        assert result.vmcoreinfo is not None
        assert not any("alias disagreement" in w for w in result.warnings)


# ---------------------------------------------------------------------------
# The metadata record, through a real `_execute`
# ---------------------------------------------------------------------------


def _run(
    kallsyms_symbols: dict[str, int] | None,
    emitted: dict[str, int] | None = None,
    *,
    late_symbols: dict[str, int] | None = None,
) -> PipelineResult:
    """Drive `_execute` with every scanner stubbed, as the sibling suites do.

    *kallsyms_symbols* of ``None`` makes the kallsyms scan return no
    candidate at all, which is the path that skips the whole kallsyms branch.

    *late_symbols* stands in for the lowest tier, the page-cache System.map
    merge, which is stubbed to adopt exactly those names -- gap-fill only, the
    way the real merge does.

    *emitted* is filled with the symbol table that reached `ISFGenerator`,
    which is the only place the assembled table is observable when the
    generator itself is a stub.
    """

    def _stub_system_map(
        result: PipelineResult,
        dump: Any,
        arch: Any,
        config: Any,
        symbols: dict[str, int],
    ) -> None:
        for name, address in (late_symbols or {}).items():
            symbols.setdefault(name, address)

    with (
        patch.object(merged_tiers, "_merge_page_cache_system_map", _stub_system_map),
        patch("pakunoda.pipeline.MemoryDump") as mock_dump,
        patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
        patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        patch("pakunoda.pipeline_stages.btf.BTFScanner") as mock_btf,
        patch("pakunoda.pipeline_stages.btf.BTFParser") as mock_parser,
        patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner") as mock_kallsyms,
        patch("pakunoda.pipeline.ISFGenerator") as mock_generator,
        patch("pakunoda.pipeline_stages.emit.validate_isf") as mock_validate,
        patch(
            "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va",
            return_value=0xFFFF_FFFF_8140_0000,
        ),
        patch(
            "pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va",
            return_value=InitTaskResult(
                va=0xFFFF_FFFF_8200_0000,
                phys=0x200_0000,
                va_to_pa_delta=0xFFFF_FFFF_8000_0000,
            ),
        ),
        patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_data_symbols", return_value={}),
    ):
        mock_dump.return_value = mock_dump_context()
        mock_banner.return_value.scan.return_value = [banner_result()]
        mock_dtb.return_value.can_run.return_value = False
        mock_btf.return_value.scan.return_value = [btf_result()]
        mock_parser.return_value.parse.return_value = mock_type_table()
        mock_kallsyms.return_value.can_run.return_value = True
        mock_kallsyms.return_value.scan.return_value = (
            [] if kallsyms_symbols is None else [kallsyms_result(symbols=dict(kallsyms_symbols))]
        )
        mock_generator.return_value.generate.return_value = mock_type_store()
        mock_validate.return_value = ValidationResult(is_valid=True)

        result = Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))
        if emitted is not None:
            emitted.update(mock_generator.call_args.kwargs["symbols"] or {})
        return result


class TestMetadataRecord:
    def test_the_alias_is_recorded_with_the_source_it_came_from(self) -> None:
        """The value alone cannot say which spelling the kernel carried, and on
        x86_64 nothing else in the result can distinguish an aliased
        `swapper_pg_dir` from one kallsyms genuinely supplied -- which it never
        can, since the `#define` emits no entry."""
        result = _run({"_stext": STEXT, "init_top_pgt": INIT_TOP_PGT})

        assert result.metadata[SYMBOL_ALIASES_KEY] == {"swapper_pg_dir": "init_top_pgt"}

    def test_the_key_is_present_even_when_nothing_was_aliased(self) -> None:
        """Same convention as `VMCOREINFO_ADOPTED_KEY`: "aliased nothing" is a
        distinct, meaningful state from "aliasing never ran"."""
        result = _run({"_stext": STEXT})

        assert result.metadata[SYMBOL_ALIASES_KEY] == {}

    def test_the_scan_result_still_records_only_what_kallsyms_decoded(
        self,
    ) -> None:
        """`ScanResult.metadata["symbols"]` is the raw decode, and must stay so.

        The alias is written into the pipeline's working table, which used to
        be the scan result's own dict by reference. Letting it land there would
        make the recorded decode claim a name kallsyms cannot contain -- the
        same provenance inversion `KALLSYMS_PRE_MERGE_KEY` exists to prevent
        one level up.
        """
        result = _run({"_stext": STEXT, "init_top_pgt": INIT_TOP_PGT})

        (scan,) = [s for s in result.scan_results if s.scanner_name == "kallsyms"]
        assert set(scan.metadata["symbols"]) == {"_stext", "init_top_pgt"}

    def test_the_aliased_symbol_reaches_the_emitted_table(self) -> None:
        """It survives `find_layout_anomalies` and `omit_anomalous_symbols`:
        the alias carries its source's kernel-image address and is classified
        the same way, so it can only be dropped if the source is."""
        emitted: dict[str, int] = {}
        _run({"_stext": STEXT, "init_top_pgt": INIT_TOP_PGT}, emitted)

        assert emitted["swapper_pg_dir"] == INIT_TOP_PGT
        assert emitted["init_top_pgt"] == INIT_TOP_PGT


class TestAliasingIsAppliedAfterTheLastGapFillingTier:
    """The kallsyms-failure path, where aliasing once did not run at all.

    `_apply_symbol_aliases` used to be called only inside the kallsyms-success
    branch. A dump whose kallsyms scan finds nothing or returns a non-dict
    skips that branch entirely -- and both tiers below it can still supply
    `init_top_pgt` (x86_64 kernels emit `VMCOREINFO_SYMBOL(init_top_pgt)`, and
    a `/boot/System.map` carries it as a real `nm` entry) while NEITHER can
    ever supply `swapper_pg_dir`, because a `#define` emits no symbol there
    for exactly the reason it emits none in kallsyms. Without a second pass
    the page-table walker is starved on precisely those dumps.
    """

    def test_a_late_init_top_pgt_still_materialises_swapper_pg_dir(self) -> None:
        emitted: dict[str, int] = {}
        result = _run(None, emitted, late_symbols={"init_top_pgt": INIT_TOP_PGT})

        assert emitted["swapper_pg_dir"] == INIT_TOP_PGT
        assert result.metadata[SYMBOL_ALIASES_KEY] == {"swapper_pg_dir": "init_top_pgt"}

    def test_the_normal_path_is_unchanged_by_the_second_pass(self) -> None:
        """`_apply_symbol_aliases` fills gaps only, so the second call finds
        every target already present and reports nothing new."""
        result = _run({"_stext": STEXT, "init_top_pgt": INIT_TOP_PGT})

        assert result.metadata[SYMBOL_ALIASES_KEY] == {"swapper_pg_dir": "init_top_pgt"}
