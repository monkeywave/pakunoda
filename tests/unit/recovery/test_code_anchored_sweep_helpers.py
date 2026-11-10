"""The R242-DEC sweep helpers: argument targets, function extents, `sweep_at`.

Every decode here is hand-built, so the tests hold whatever state the real
decoders' sweep is in.
"""

from __future__ import annotations

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.data_refs import (
    MAX_SWEEP_BYTES,
    DataReference,
    DataRefKind,
    DecodedFunction,
)
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.code_anchored import argument_targets, function_extent
from pakunoda.symbol_synthesis.code_reads import _KernelFunctions

_TEXT = 0xFFFF_FFFF_8100_0000
_ANCHOR = 0xFFFF_8000_8200_0000
_NOTIFIER = _ANCHOR + 0x120
_OTHER = _ANCHOR + 0x80


def _decoded(*refs: DataReference) -> DecodedFunction:
    return DecodedFunction(refs=refs, complete=True, stop_reason="sweep end")


def _ref(target: int, kind: DataRefKind, dest_reg: str | None) -> DataReference:
    return DataReference(_TEXT, target, kind, None, dest_reg)


class TestArgumentTargets:
    def test_arm64_picks_x0_over_section_anchor_in_x2(self) -> None:
        decoded = _decoded(
            _ref(_ANCHOR, DataRefKind.ADDRESS_OF, "x2"),
            _ref(_OTHER, DataRefKind.ADDRESS_OF, "x2"),
            _ref(_NOTIFIER, DataRefKind.ADDRESS_OF, "x0"),
        )
        assert argument_targets(decoded, AArch64Arch().arg_registers) == (_NOTIFIER,)

    def test_x86_64_rdi_and_second_argument(self) -> None:
        decoded = _decoded(
            _ref(_NOTIFIER, DataRefKind.ADDRESS_OF, "rdi"),
            _ref(_OTHER, DataRefKind.IMMEDIATE_ADDRESS, "rsi"),
        )
        registers = X86_64Arch().arg_registers
        assert argument_targets(decoded, registers) == (_NOTIFIER,)
        assert argument_targets(decoded, registers, 1) == (_OTHER,)

    def test_loads_into_the_register_are_not_arguments(self) -> None:
        decoded = _decoded(_ref(_NOTIFIER, DataRefKind.LOAD, "rdi"))
        assert argument_targets(decoded, ("rdi",)) == ()

    def test_out_of_range_index_is_empty(self) -> None:
        decoded = _decoded(_ref(_NOTIFIER, DataRefKind.ADDRESS_OF, "rdi"))
        assert argument_targets(decoded, ("rdi",), 1) == ()
        assert argument_targets(decoded, ("rdi",), -1) == ()
        assert argument_targets(decoded, ()) == ()

    def test_reference_without_dest_reg_is_ignored(self) -> None:
        decoded = _decoded(_ref(_NOTIFIER, DataRefKind.ADDRESS_OF, None))
        assert argument_targets(decoded, ("rdi",)) == ()

    def test_repeated_target_is_reported_once(self) -> None:
        ref = _ref(_NOTIFIER, DataRefKind.ADDRESS_OF, "x0")
        assert argument_targets(_decoded(ref, ref), ("x0",)) == (_NOTIFIER,)


class TestFunctionExtent:
    _VAS = (0x1000, 0x1040, 0x1040, 0x10A0)

    def test_middle_symbol_reaches_the_next(self) -> None:
        assert function_extent(0x1000, self._VAS) == 0x40

    def test_duplicates_skip_to_the_next_strictly_higher(self) -> None:
        assert function_extent(0x1040, self._VAS) == 0x60

    def test_last_symbol_has_no_extent(self) -> None:
        assert function_extent(0x10A0, self._VAS) is None

    def test_unknown_va_has_no_extent(self) -> None:
        assert function_extent(0x1010, self._VAS) is None
        assert function_extent(0x0FFF, self._VAS) is None
        assert function_extent(0x2000, self._VAS) is None
        assert function_extent(0x1000, ()) is None


class _Recorder:
    """A span reader and a sweep that remember every call."""

    def __init__(self, data: bytes | None) -> None:
        self.data = data
        self.reads: list[tuple[int, int]] = []
        self.sweeps: list[tuple[bytes, int]] = []
        self.result = _decoded(_ref(_NOTIFIER, DataRefKind.ADDRESS_OF, "x0"))

    def read_span(self, va: int, length: int) -> bytes | None:
        self.reads.append((va, length))
        return None if self.data is None else self.data[:length]

    def sweep(self, code: bytes, va: int) -> DecodedFunction:
        self.sweeps.append((code, va))
        return self.result


def _never_read(name: str) -> tuple[bytes, int] | None:
    raise AssertionError(f"name read {name}")


def _never_decode(code: bytes, va: int) -> DecodedFunction:
    raise AssertionError("default decode called")


def _functions(recorder: _Recorder) -> _KernelFunctions:
    return _KernelFunctions(
        _never_read,
        _never_decode,
        sweep_code=recorder.sweep,
        read_span_at=recorder.read_span,
    )


class TestSweepAt:
    def test_sweeps_once_per_va_and_limit(self) -> None:
        recorder = _Recorder(b"\x90" * 0x100)
        functions = _functions(recorder)
        for _ in range(3):
            assert functions.sweep_at(_TEXT, 0x40) is recorder.result
        assert recorder.reads == [(_TEXT, 0x40)]
        assert recorder.sweeps == [(b"\x90" * 0x40, _TEXT)]

    def test_limit_is_clamped_to_the_sweep_cap(self) -> None:
        recorder = _Recorder(b"\x90" * 0x10)
        functions = _functions(recorder)
        functions.sweep_at(_TEXT, 1 << 20)
        assert functions.sweep_at(_TEXT, MAX_SWEEP_BYTES) is recorder.result
        assert recorder.reads == [(_TEXT, MAX_SWEEP_BYTES)]

    def test_unreadable_body_is_none_and_not_swept(self) -> None:
        for data in (None, b""):
            recorder = _Recorder(data)
            assert _functions(recorder).sweep_at(_TEXT, 0x40) is None
            assert recorder.sweeps == []

    def test_non_positive_limit_is_none_without_reading(self) -> None:
        recorder = _Recorder(b"\x90")
        assert _functions(recorder).sweep_at(_TEXT, 0) is None
        assert recorder.reads == []

    def test_reader_built_without_a_sweep_declines(self) -> None:
        assert _KernelFunctions(_never_read, _never_decode).sweep_at(_TEXT, 0x40) is None

    def test_sweep_leaves_the_default_decode_cache_alone(self) -> None:
        decodes: list[int] = []
        plain = _decoded()

        def decode(code: bytes, va: int) -> DecodedFunction:
            decodes.append(va)
            return plain

        recorder = _Recorder(b"\xc3" * 0x40)
        functions = _KernelFunctions(
            _never_read,
            decode,
            sweep_code=recorder.sweep,
            read_span_at=recorder.read_span,
        )
        functions.sweep_at(_TEXT, 0x40)
        assert functions.decode(b"\xc3" * 0x40, _TEXT) is plain
        assert decodes == [_TEXT]
