"""The R242 post-merge entry points, run for real rather than monkeypatched.

`test_r242_wiring` and `test_text_symbol_gap` stub these four at the names the
pipeline imports, so their bodies never execute there. Here they run against
the small x86_64 image of `test_data_symbols_static_recoveries` (KASLR shift
0x0100_0000, image base 0xFFFF_FFFF_8000_0000): `post_merge_context` builds a
real translator, reader and swept bodies, and `recover_static_objects` and
`recover_etext_symbol` read through it. Only the recoveries underneath are
stubbed where a test pins the frame arithmetic around them.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from pakunoda.recovery.etext import ETEXT_NO_HINT_WARNING
from pakunoda.symbol_synthesis import static_objects, text_bounds
from pakunoda.symbol_synthesis.mod_tree import published_module_window
from pakunoda.symbol_synthesis.post_merge import PostMergeContext, post_merge_context
from pakunoda.symbol_synthesis.static_objects import StaticObjectOutcome, recover_static_objects
from pakunoda.symbol_synthesis.text_bounds import ETEXT_NO_READER_WARNING, recover_etext_symbol
from tests.unit import test_data_symbols_static_recoveries as base

_SHIFT = base._SHIFT
_STEXT_RUNTIME = base._image(base._TEXT)
_ETEXT_RUNTIME = base._image(base._TEXT + 0x800)


def _symbols(**extra: int) -> dict[str, int]:
    """A link-frame table bounding text at ``[_TEXT, _TEXT + 0x800)``, with one function."""
    return {
        "_stext": base._link(_STEXT_RUNTIME),
        "_etext": base._link(_ETEXT_RUNTIME),
        "some_function": base._link(_STEXT_RUNTIME),
        **extra,
    }


def _context(symbols: dict[str, int] | None = None) -> PostMergeContext:
    return post_merge_context(
        base._dump(),
        base._ARCH,
        base._anchor(),
        _SHIFT,  # type: ignore[arg-type]
        _symbols() if symbols is None else symbols,
    )


# --- published_module_window ---------------------------------------------------------


class TestPublishedModuleWindow:
    def test_joins_modules_floor_to_vmalloc_ceiling_inclusive(self) -> None:
        note = MagicMock(modules_range=(0x100, 0x200), vmalloc_range=(0x200, 0x900))
        assert published_module_window(note) == (0x100, 0x8FF)

    @pytest.mark.parametrize(
        ("modules", "vmalloc"),
        [
            (None, (0x200, 0x900)),
            ((0x100, 0x200), None),
            (None, None),
        ],
    )
    def test_needs_both_ranges(self, modules: Any, vmalloc: Any) -> None:
        note = MagicMock(modules_range=modules, vmalloc_range=vmalloc)
        assert published_module_window(note) is None

    def test_no_note(self) -> None:
        assert published_module_window(None) is None


# --- post_merge_context --------------------------------------------------------------


class TestPostMergeContext:
    def test_the_frame_carries_the_run_shift(self) -> None:
        context = _context()
        assert context.frame.shift == _SHIFT
        assert context.frame.reshift(base._link(_STEXT_RUNTIME)) == _STEXT_RUNTIME

    def test_init_task_is_the_runtime_va_of_the_anchor(self) -> None:
        assert _context().init_task_va == base._image(base._TASK)

    def test_the_reader_reads_runtime_image_addresses(self) -> None:
        reader = _context().reader
        assert reader.ptr(base._image(base._TASK + base._TASK_FS)) == base._image(base._INIT_FS)

    def test_text_is_the_tables_stext_to_etext(self) -> None:
        is_text = _context().is_text
        assert is_text(_STEXT_RUNTIME)
        assert is_text(_ETEXT_RUNTIME - 1)
        assert not is_text(_ETEXT_RUNTIME)

    def test_bodies_sweep_a_table_function_by_name(self) -> None:
        bodies = _context().bodies
        assert bodies is not None
        assert bodies.by_name("some_function") is not None
        assert bodies.by_name("absent_function") is None

    def test_no_walker_without_a_page_table_root(self) -> None:
        assert _context().translator.walker is None


# --- recover_static_objects ----------------------------------------------------------


class TestRecoverStaticObjects:
    def test_runs_the_routes_and_keeps_only_wanted_refusals(self) -> None:
        """The base BTF describes neither idr nor tty: both refuse, nothing publishes."""
        symbols = _symbols()
        outcome = recover_static_objects(
            _context(symbols), base._btf(), symbols, wanted={"prog_idr", "tty_drivers"}
        )
        assert outcome.symbols == {}
        assert set(outcome.refusals) == {"prog_idr", "tty_drivers"}
        assert outcome.routes == {}

    def test_nothing_wanted_runs_nothing(self) -> None:
        symbols = _symbols()
        outcome = recover_static_objects(_context(symbols), base._btf(), symbols, wanted=())
        assert (outcome.symbols, outcome.refusals, outcome.routes) == ({}, {}, {})

    def test_inputs_come_from_the_context_and_answers_are_de_shifted(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        found_va = base._image(base._SUPER_BLOCKS)
        resolve = MagicMock(
            return_value=StaticObjectOutcome(
                {"prog_idr": found_va}, {"tty_drivers": "no"}, {"prog_idr": "recovery.prog_idr"}
            )
        )
        monkeypatch.setattr(static_objects, "resolve_static_objects", resolve)
        symbols, context, btf = _symbols(), _context(), base._btf()
        outcome = recover_static_objects(context, btf, symbols, wanted={"prog_idr"})
        inputs, wanted = resolve.call_args.args
        assert (inputs.btf_table, inputs.reader, inputs.bodies) == (
            btf,
            context.reader,
            context.bodies,
        )
        assert inputs.is_text is context.is_text
        assert inputs.init_task_va == context.init_task_va
        assert wanted == {"prog_idr"}
        assert outcome.symbols == {"prog_idr": base._link(found_va)}
        assert (outcome.refusals, outcome.routes) == (
            {"tty_drivers": "no"},
            {"prog_idr": "recovery.prog_idr"},
        )

    def test_the_data_window_is_measured_in_the_context_frame(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        resolve = MagicMock(return_value=StaticObjectOutcome({}, {}, {}))
        window = MagicMock(return_value=(0x1000, 0x2000))
        monkeypatch.setattr(static_objects, "resolve_static_objects", resolve)
        monkeypatch.setattr(static_objects, "_data_window", window)
        symbols, context = _symbols(), _context()
        recover_static_objects(context, base._btf(), symbols, wanted={"prog_idr"})
        assert window.call_args.args == (
            symbols,
            base._ARCH,
            _SHIFT,
            context.translator.translate,
            context.init_task_va,
        )
        assert resolve.call_args.args[0].data_window == (0x1000, 0x2000)


# --- recover_etext_symbol ------------------------------------------------------------


class TestRecoverEtextSymbol:
    def test_no_bodies_is_the_no_reader_refusal(self) -> None:
        context = _context()
        bare = PostMergeContext(
            context.frame,
            context.translator,
            context.reader,
            context.init_task_va,
            context.is_text,
            None,
        )
        assert recover_etext_symbol(bare, _symbols()) == (None, ETEXT_NO_READER_WARNING)

    def test_without_a_walker_there_is_no_hint_and_it_refuses(self) -> None:
        symbols = _symbols()
        del symbols["_etext"]
        assert recover_etext_symbol(_context(symbols), symbols) == (None, ETEXT_NO_HINT_WARNING)

    def test_stext_is_reshifted_and_the_answer_de_shifted(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        recover = MagicMock(return_value=(_ETEXT_RUNTIME, ""))
        monkeypatch.setattr(text_bounds, "recover_etext", recover)
        context, symbols = _context(), _symbols()
        assert recover_etext_symbol(context, symbols) == (base._link(_ETEXT_RUNTIME), "")
        kwargs = recover.call_args.kwargs
        assert kwargs["stext"] == _STEXT_RUNTIME
        assert kwargs["bodies"] is context.bodies
        assert kwargs["word_bytes"] == base._ARCH.pointer_size
        assert kwargs["text_end_hint"] is None

    def test_a_refusal_passes_through(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(text_bounds, "recover_etext", MagicMock(return_value=(None, "why")))
        assert recover_etext_symbol(_context(), _symbols()) == (None, "why")
