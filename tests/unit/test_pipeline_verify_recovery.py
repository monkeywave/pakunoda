"""Tests for `PakunodaConfig.verify_data_symbol_recovery`.

The flag exists because a recovery that has never been checked against a known
answer is a guess with good documentation. By default the memory-content
recoveries run only where kallsyms is *missing* the symbols -- that is, only
where there is nothing to compare against -- and the emitted profile shows
kallsyms' value wherever both halves answer, so the recovered value is
unobservable from the ISF. Two gates stand in the way and the flag has to lift
both: the `init_task` anchor is computed only on demand, and the synthesis runs
only when something is missing. "On demand" is the part that changed -- the
anchor used to be computed only when `init_task` itself was absent, so a table
missing any of the other eight got no recovery at all; it now answers to any of
the nine. Both gates still close on a complete table, which is the case the
flag exists to reach.

Pinned here rather than left to the real-dump suite because the branch is about
control flow, not about memory content, and a stub says so more directly than
8.5 GB of dump does.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

from pakunoda.config import PakunodaConfig
from pakunoda.data_symbols import SYNTHESIZABLE_SYMBOLS
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.init_task import InitTaskResult
from pakunoda.pipeline import (
    KALLSYMS_PRE_MERGE_KEY,
    SYMBOL_REFUSALS_KEY,
    SYNTHESIZED_SYMBOLS_KEY,
    Pipeline,
    PipelineResult,
)
from tests.conftest import (
    banner_result,
    btf_result,
    kallsyms_result,
    mock_dump_context,
    mock_type_store,
    mock_type_table,
)

if TYPE_CHECKING:
    from collections.abc import Collection, Mapping

_STEXT = 0xFFFF_FFFF_8100_0000
_INIT_TASK = 0xFFFF_FFFF_8200_0000

#: What the stubbed recovery claims to have found. Deliberately *not* what the
#: stubbed kallsyms table carries for the same name, so the disagreement path
#: has something to report.
_RECOVERED_MODULES = 0xFFFF_FFFF_8300_0000
_KALLSYMS_MODULES = 0xFFFF_FFFF_8400_0000

#: A refusal the stubbed synthesis makes about a symbol kallsyms already has.
#: That combination is the one the warning channel is built to suppress, so it
#: is the only one that can prove the diagnostic channel is independent.
_REFUSED_SYMBOL = "socket_file_ops"
_REFUSAL_TEXT = "'socket_file_ops' was refused: no candidate cleared threshold."


def _complete_kallsyms_table() -> dict[str, int]:
    """A kallsyms table that leaves the synthesis with nothing to do.

    Every synthesizable name is present, which is the whole point: this is the
    `CONFIG_KALLSYMS_ALL=y` shape, and it is exactly the shape on which the
    recoveries used to be skipped and therefore never checked.
    """
    table = {"_stext": _STEXT, "init_task": _INIT_TASK}
    for index, name in enumerate(sorted(SYNTHESIZABLE_SYMBOLS)):
        table[name] = 0xFFFF_FFFF_8500_0000 + index * 0x1000
    table["modules"] = _KALLSYMS_MODULES
    return table


class _RecordingSynthesis:
    """Stands in for `synthesize_data_symbols`, recording whether it ran."""

    def __init__(self) -> None:
        self.calls: list[Collection[str] | None] = []
        #: The `symbols` argument each call received, recorded separately from
        #: `calls` because None and an empty table are the two things the
        #: caller has to keep apart and a single list of `needed` cannot say
        #: which arrived.
        self.symbol_tables: list[Mapping[str, int] | None] = []

    def __call__(
        self,
        *_args: Any,
        needed: Collection[str] | None = None,
        refusal_sink: dict[str, str] | None = None,
        symbols: Mapping[str, int] | None = None,
        **_kwargs: Any,
    ) -> dict[str, int]:
        self.calls.append(needed)
        self.symbol_tables.append(symbols)
        if refusal_sink is not None:
            refusal_sink[_REFUSED_SYMBOL] = _REFUSAL_TEXT
        return {"modules": _RECOVERED_MODULES}


def _run(*, verify: bool, symbols: dict[str, int]) -> tuple[
    PipelineResult, _RecordingSynthesis, Any, Any,
]:
    """Drive the pipeline over stubs and hand back what each collaborator saw.

    The ISF generator is stubbed, so the emitted profile cannot be inspected
    for the merge's outcome; the symbol table handed to that generator can, and
    it is the same dict.
    """
    synthesis = _RecordingSynthesis()
    anchor = InitTaskResult(
        va=_INIT_TASK, phys=0x200_0000, va_to_pa_delta=0xFFFF_FFFF_8000_0000,
    )
    with (
        patch("pakunoda.pipeline.MemoryDump") as mock_dump,
        patch("pakunoda.pipeline.LinuxBannerScanner") as mock_banner,
        patch("pakunoda.pipeline.DTBScanner") as mock_dtb,
        patch("pakunoda.pipeline.BTFScanner") as mock_btf,
        patch("pakunoda.pipeline.BTFParser") as mock_parser,
        patch("pakunoda.pipeline.KallsymsScanner") as mock_kallsyms,
        patch("pakunoda.pipeline.ISFGenerator") as mock_generator,
        patch("pakunoda.pipeline.validate_isf") as mock_validate,
        patch("pakunoda.pipeline.compute_banner_va", return_value=_STEXT),
        patch(
            "pakunoda.pipeline.synthesize_init_task_va", return_value=anchor,
        ) as mock_anchor,
        patch("pakunoda.pipeline.synthesize_data_symbols", side_effect=synthesis),
    ):
        mock_dump.return_value = mock_dump_context()
        mock_banner.return_value.scan.return_value = [banner_result()]
        mock_dtb.return_value.can_run.return_value = False
        mock_btf.return_value.scan.return_value = [btf_result()]
        mock_parser.return_value.parse.return_value = mock_type_table()
        mock_kallsyms.return_value.can_run.return_value = True
        mock_kallsyms.return_value.scan.return_value = [
            kallsyms_result(symbols=dict(symbols))
        ]
        mock_generator.return_value.generate.return_value = mock_type_store()
        mock_validate.return_value = ValidationResult(is_valid=True)

        result = Pipeline().run(
            Path("/fake/dump.raw"),
            PakunodaConfig(arch="x86_64", verify_data_symbol_recovery=verify),
        )
    return result, synthesis, mock_anchor, mock_generator


@pytest.fixture(scope="module")
def verified() -> tuple[PipelineResult, _RecordingSynthesis, Any, Any]:
    """One verification run over a kallsyms table that leaves nothing missing.

    Module-scoped because six tests assert on different facets of the same run
    and the setup literal was becoming the thing repeated rather than the
    assertion. Every consumer only reads, so sharing is safe; the two tests
    that need a *different* table build their own.
    """
    return _run(verify=True, symbols=_complete_kallsyms_table())


class TestDefaultBehaviourIsUnchanged:
    """Off by default, and off means exactly what it meant before the flag."""

    def test_complete_kallsyms_skips_the_recovery_entirely(self) -> None:
        _, synthesis, anchor, _ = _run(
            verify=False, symbols=_complete_kallsyms_table(),
        )
        assert synthesis.calls == []
        assert not anchor.called

    def test_a_missing_symbol_alone_is_now_enough(self) -> None:
        """A missing symbol triggers the recovery even when `init_task` is not.

        This assertion was inverted, and its old name -- ``..._is_not_enough``
        -- pinned the defect rather than the behaviour. The synthesis is
        anchored on `init_task`, and the anchor used to be computed only when
        kallsyms lacked *that one name*, so a kernel that published `init_task`
        and happened to be missing `modules` got no recovery at all. The
        docstring called that "surprising"; it was in fact the whole claim that
        recovery fires "whenever a required symbol is absent" failing silently.

        The gate now asks `_symbols_absent_entirely`, so demand for any of the
        nine opens it. `needed` is unchanged and still carries only what is
        genuinely wanted -- here, `modules` alone.
        """
        symbols = _complete_kallsyms_table()
        del symbols["modules"]
        _, synthesis, _, _ = _run(verify=False, symbols=symbols)
        assert synthesis.calls == [frozenset({"modules"})]

    def test_an_alias_is_not_a_missing_symbol(self) -> None:
        """`swapper_pg_dir` present only as an alias must not open the gate.

        The cost gate: on x86_64 `swapper_pg_dir` is a preprocessor alias of
        `init_top_pgt` and is therefore permanently in
        `_symbols_needing_recovery`'s answer. Gating on that set would fire the
        full-dump ``swapper/0`` sweep plus the synthesis on essentially every
        x86_64 dump -- measured at 15 of the 19 BTF-branch corpus images, where
        `init_task_synthesis` alone costs 3.663 s on one of them. Here the
        table carries `init_top_pgt` and no literal `swapper_pg_dir`, exactly
        as a real x86_64 kallsyms table does, and nothing may run.
        """
        symbols = _complete_kallsyms_table()
        del symbols["swapper_pg_dir"]
        symbols["init_top_pgt"] = 0xFFFF_FFFF_8500_0000
        _, synthesis, anchor, _ = _run(verify=False, symbols=symbols)
        assert synthesis.calls == []
        assert not anchor.called

    def test_the_pre_existing_trigger_still_works(self) -> None:
        """Both gates open: no `init_task`, and something else missing too."""
        symbols = _complete_kallsyms_table()
        del symbols["modules"]
        del symbols["init_task"]
        _, synthesis, _, _ = _run(verify=False, symbols=symbols)
        assert len(synthesis.calls) == 1
        assert synthesis.calls[0] == {"modules"}


class TestVerifyLiftsBothGates:
    """One gate is not enough: the anchor and the synthesis are separate."""

    def test_recovery_runs_even_with_nothing_missing(self, verified: Any) -> None:
        _, synthesis, _, _ = verified
        assert len(synthesis.calls) == 1
        assert synthesis.calls[0] == set()

    def test_the_init_task_anchor_is_computed_anyway(self, verified: Any) -> None:
        """Without this the recoveries have nothing to anchor on and never run.

        This is the half that made the flag's first draft useless: lifting the
        `needed` gate alone left the block behind `init_task_result is not
        None`, which is populated only when kallsyms lacks `init_task`.
        """
        _, _, anchor, _ = verified
        assert anchor.called

    def test_kallsyms_still_wins_the_merge(self, verified: Any) -> None:
        """Verifying must not let the recovery overwrite a known-good symbol."""
        _, _, _, generator = verified
        emitted = generator.call_args.kwargs["symbols"]
        assert emitted["modules"] == _KALLSYMS_MODULES

    def test_the_recovered_value_is_still_observable(self, verified: Any) -> None:
        """Losing the merge must not mean vanishing without trace."""
        result, _, _, _ = verified
        assert result.metadata[SYNTHESIZED_SYMBOLS_KEY] == {
            "modules": _RECOVERED_MODULES,
        }

    def test_the_disagreement_is_reported(self, verified: Any) -> None:
        """The point of running it at all: the two halves are compared."""
        result, _, _, _ = verified
        disagreements = [w for w in result.warnings if "base disagreement" in w]
        assert len(disagreements) == 1
        assert "modules" in disagreements[0]

    def test_no_disagreement_when_the_halves_agree(self) -> None:
        symbols = _complete_kallsyms_table()
        symbols["modules"] = _RECOVERED_MODULES
        result, _, _, _ = _run(verify=True, symbols=symbols)
        assert [w for w in result.warnings if "base disagreement" in w] == []


class TestAbstentionsCarryTheirCause:
    """R24(b): a refusal has to survive the channel that suppresses it.

    Under verification `needed` is empty by construction, so every refusal the
    synthesis makes is about a symbol the caller already has -- and the warning
    channel is correct to stay silent about all of them. That correctness is
    what made the corpus gate unable to explain a single one of its abstentions.
    """

    def test_a_suppressed_refusal_still_reaches_the_metadata(
        self, verified: Any,
    ) -> None:
        result, _, _, _ = verified
        assert result.metadata[SYMBOL_REFUSALS_KEY] == {
            _REFUSED_SYMBOL: _REFUSAL_TEXT,
        }

    def test_the_warning_channel_stays_quiet_about_it(
        self, verified: Any,
    ) -> None:
        """The two channels must not be one wearing the other's clothes."""
        result, _, _, _ = verified
        assert not any(_REFUSED_SYMBOL in w for w in result.warnings)


class TestPreMergeProvenance:
    """R24(c): whether kallsyms held a symbol, recorded before the merge.

    The merge copies a synthesized value into the emitted table wherever
    kallsyms had none, so an emitted address equal to the recovered one is
    consistent with a genuine reproduction *and* with a comparison against a
    copy of the recovery's own answer. Only a pre-merge record separates them.
    """

    def test_the_snapshot_holds_kallsyms_own_value(self, verified: Any) -> None:
        """Not the recovery's, even though the recovery ran and disagreed."""
        result, _, _, _ = verified
        assert result.metadata[KALLSYMS_PRE_MERGE_KEY]["modules"] == (
            _KALLSYMS_MODULES
        )

    def test_the_snapshot_covers_every_synthesizable_symbol(
        self, verified: Any,
    ) -> None:
        result, _, _, _ = verified
        assert set(result.metadata[KALLSYMS_PRE_MERGE_KEY]) == (
            SYNTHESIZABLE_SYMBOLS
        )

    def test_a_symbol_kallsyms_lacked_is_absent_from_the_snapshot(self) -> None:
        """The tautology this exists to break, in miniature.

        `modules` is emitted at the recovered address here because the merge
        filled it, and comparing the recovery against that emitted address
        would trivially agree. The snapshot says kallsyms never had it, so the
        agreement carries no evidence.
        """
        symbols = _complete_kallsyms_table()
        del symbols["modules"]
        del symbols["init_task"]
        result, _, _, generator = _run(verify=False, symbols=symbols)
        assert "modules" not in result.metadata[KALLSYMS_PRE_MERGE_KEY]
        assert generator.call_args.kwargs["symbols"]["modules"] == (
            _RECOVERED_MODULES
        )


class TestACrashIsNotSilence:
    """A synthesis that raises must not read as one that never ran.

    R26's backstop guarantees refusal totality only on a normal return. If
    `synthesize_data_symbols` raises, the backstop never executes and nothing
    explains any of the missing symbols — which is survivable. What is not
    survivable is the *reporting* of it: the metadata that marks the block as
    having been entered used to be written after the call, so a crash left it
    absent, the corpus gate read `recovery_ran` as false, and the dump was
    filed next to the donors that legitimately never enter the block. Six
    unexplained absences became a green light.
    """

    @staticmethod
    def _run_with_exploding_synthesis() -> PipelineResult:
        """Drive the pipeline with a synthesis that raises part-way through."""
        def _explode(*_args: Any, refusal_sink: dict[str, str] | None = None,
                     **_kwargs: Any) -> dict[str, int]:
            if refusal_sink is not None:
                refusal_sink["modules"] = "recorded before the crash"
            raise ValueError("injected fault")

        anchor = InitTaskResult(
            va=_INIT_TASK, phys=0x200_0000,
            va_to_pa_delta=0xFFFF_FFFF_8000_0000,
        )
        with (
            patch("pakunoda.pipeline.MemoryDump") as mock_dump,
            patch("pakunoda.pipeline.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline.DTBScanner") as mock_dtb,
            patch("pakunoda.pipeline.BTFScanner") as mock_btf,
            patch("pakunoda.pipeline.BTFParser") as mock_parser,
            patch("pakunoda.pipeline.KallsymsScanner") as mock_kallsyms,
            patch("pakunoda.pipeline.ISFGenerator") as mock_generator,
            patch("pakunoda.pipeline.validate_isf") as mock_validate,
            patch("pakunoda.pipeline.compute_banner_va", return_value=_STEXT),
            patch("pakunoda.pipeline.synthesize_init_task_va", return_value=anchor),
            patch("pakunoda.pipeline.synthesize_data_symbols", side_effect=_explode),
        ):
            mock_dump.return_value = mock_dump_context()
            mock_banner.return_value.scan.return_value = [banner_result()]
            mock_dtb.return_value.can_run.return_value = False
            mock_btf.return_value.scan.return_value = [btf_result()]
            mock_parser.return_value.parse.return_value = mock_type_table()
            mock_kallsyms.return_value.can_run.return_value = True
            mock_kallsyms.return_value.scan.return_value = [
                kallsyms_result(symbols=_complete_kallsyms_table())
            ]
            mock_generator.return_value.generate.return_value = mock_type_store()
            mock_validate.return_value = ValidationResult(is_valid=True)

            return Pipeline().run(
                Path("/fake/dump.raw"),
                PakunodaConfig(arch="x86_64", verify_data_symbol_recovery=True),
            )

    def test_the_attempt_is_still_recorded(self) -> None:
        """`recovery_ran` is derived from this key; a crash must not clear it."""
        result = self._run_with_exploding_synthesis()
        assert KALLSYMS_PRE_MERGE_KEY in result.metadata

    def test_what_was_recorded_before_the_crash_survives(self) -> None:
        """Published by reference, so a partial record is still a record."""
        result = self._run_with_exploding_synthesis()
        assert result.metadata[SYMBOL_REFUSALS_KEY] == {
            "modules": "recorded before the crash",
        }

    def test_the_failure_itself_is_reported(self) -> None:
        result = self._run_with_exploding_synthesis()
        assert any("injected fault" in e for e in result.errors)


class TestTheFingerprintsRefusalCanReachAnOperator:
    """No symbol table must arrive as None, not as an empty dict.

    `synthesize_data_symbols` reads its *symbols* argument as a tri-state: a
    table means "the fingerprints were attempted", None means "they could not
    be, and `FINGERPRINTS_NO_SYMBOLS_WARNING` says why". The call site passed
    the dict unconditionally, so the None branch was unreachable and a kernel
    with no symbol table at all -- `CONFIG_KALLSYMS=n` with BTF, the one regime
    where the fingerprints genuinely cannot run -- was told its fingerprints
    had *missed*. A wrong reason is worse than a silent one: it points the
    reader at the signature table instead of at the absent kallsyms.

    The trap is that by the time the synthesis is called the dict is no longer
    empty: the `init_task` anchor above has written its one key into it. So the
    predicate has to be read before that write, which is what
    `symbol_table_present` in `Pipeline._execute` exists for.
    """

    def test_an_empty_kallsyms_table_arrives_as_none(self) -> None:
        _, synthesis, _, _ = _run(verify=False, symbols={})
        assert synthesis.symbol_tables == [None]

    def test_the_synthesized_init_task_does_not_count_as_a_table(self) -> None:
        """The one key the anchor writes must not make an empty table look full.

        Pinned separately because it is the failure mode a naive
        ``symbols or None`` at the call site would reintroduce: `init_task` is
        written into the dict between the two points, so a predicate read at
        the call site sees a populated table on exactly the dumps this is
        meant to catch.
        """
        result, _, _, _ = _run(verify=False, symbols={})
        assert result.metadata[SYNTHESIZED_SYMBOLS_KEY] == {
            "modules": _RECOVERED_MODULES,
        }

    def test_a_real_table_is_still_passed_through(self) -> None:
        """The other half: a table the run does hold must reach the synthesis."""
        symbols = _complete_kallsyms_table()
        del symbols["modules"]
        _, synthesis, _, _ = _run(verify=False, symbols=symbols)
        assert len(synthesis.symbol_tables) == 1
        table = synthesis.symbol_tables[0]
        assert table is not None
        assert table["init_task"] == _INIT_TASK
