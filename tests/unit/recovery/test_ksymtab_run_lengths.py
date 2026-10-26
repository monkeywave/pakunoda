"""Tests for `_run_lengths`, the one-pass replacement for per-start `_count_run`.

The sweep used to count a run from every aligned offset independently, which is
quadratic in the table's length and turned a 4.6 s carve into 68 s once a
14,338-entry table became visible. The property pinned is exact equivalence:
for every start the sweep visits, the precomputed length equals what
`_count_run` returns from that start, including at the buffer's tail where a
run steps into a partial entry, and on the fallback for an entry size that is
not a multiple of the step.
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.recovery.ksymtab import _count_run, _Decoded, _run_lengths

_BASE = 0x1000


def _harness(valid: frozenset[int], decodable_below: int) -> tuple[object, object, object]:
    """A decoder and gates under which exactly the offsets in *valid* validate.

    Decoding fails at or past *decodable_below*, standing in for the struct
    error a real decoder raises once an entry runs off the buffer's end. The
    name gate carries the verdict and the value gate always passes, so a run is
    exactly a maximal chain of valid offsets one entry apart.
    """

    def decode(p: int) -> _Decoded | None:
        return None if p >= decodable_below else (p, p, None)

    def name_ok(phys: int) -> bool:
        return phys - _BASE in valid

    def value_ok(phys: int, va: int | None) -> bool:
        return True

    return decode, value_ok, name_ok


def _assert_equivalent(
    buf_len: int, entry_size: int, step: int, valid: frozenset[int], tail: int
) -> None:
    decode, value_ok, name_ok = _harness(valid, _BASE + buf_len - tail)
    runs = _run_lengths(buf_len, _BASE, entry_size, step, decode, value_ok, name_ok)  # type: ignore[arg-type]
    for index, offset in enumerate(range(0, buf_len - entry_size + 1, step)):
        expected = _count_run(_BASE + offset, entry_size, decode, value_ok, name_ok)  # type: ignore[arg-type]
        assert runs[index] == expected, (offset, runs[index], expected)


class TestRunLengths:
    """`_run_lengths` gives every sweep start the count `_count_run` would."""

    def test_a_contiguous_table_counts_down_from_its_first_entry(self) -> None:
        valid = frozenset(range(0, 12 * 20, 12))
        decode, value_ok, name_ok = _harness(valid, _BASE + 4096)

        runs = _run_lengths(4096, _BASE, 12, 4, decode, value_ok, name_ok)  # type: ignore[arg-type]

        assert [runs[3 * k] for k in range(21)] == list(range(20, -1, -1))
        assert runs[1] == runs[2] == 0  # the other two 4-byte phases hold nothing

    def test_a_run_into_the_buffer_tail_counts_the_partial_entry(self) -> None:
        # The last entry starts 8 bytes before the end: no sweep starts there,
        # but a run reaching it decodes it, exactly as `_count_run` does.
        _assert_equivalent(48, 12, 4, frozenset({16, 28, 40}), tail=0)

    @settings(max_examples=200, deadline=None)
    @given(
        layout=st.sampled_from([(12, 4), (8, 4), (16, 8), (12, 8)]),
        n_steps=st.integers(min_value=1, max_value=120),
        density=st.floats(min_value=0.0, max_value=1.0),
        tail=st.integers(min_value=0, max_value=16),
        seed=st.randoms(use_true_random=False),
    )
    def test_matches_count_run_at_every_start(
        self,
        layout: tuple[int, int],
        n_steps: int,
        density: float,
        tail: int,
        seed: object,
    ) -> None:
        entry_size, step = layout  # (12, 8) exercises the non-multiple fallback
        buf_len = n_steps * step + entry_size
        rng = seed
        valid = frozenset(
            off
            for off in range(0, buf_len, step)
            if rng.random() < density  # type: ignore[attr-defined]
        )
        _assert_equivalent(buf_len, entry_size, step, valid, tail)
