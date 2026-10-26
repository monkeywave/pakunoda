"""Tests for the code-xref route to ``modules`` in `recovery.code_anchored`."""

from __future__ import annotations

from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.recovery.code_anchored import (
    MODULES_EMPTY_MIN_NOMINATIONS,
    MODULES_FUNCTIONS,
    ModulesHeadChecks,
    nominate_modules,
    recover_modules_by_xref,
)

HEAD = 0xFFFFFFFF83246280
OTHER = 0xFFFFFFFF83246300
PTR = 8


def _ref(target: int, kind: DataRefKind, width: int | None = None) -> DataReference:
    return DataReference(0, target, kind, width, "rax")


def _decoder(refs_by_va: dict[int, tuple[DataReference, ...]]):  # type: ignore[no-untyped-def]
    """A decode stand-in: the function's VA selects its references."""

    def decode(code: bytes, va: int) -> DecodedFunction:
        return DecodedFunction(refs_by_va[va], True, "ret")

    return decode


def _functions(*refs: tuple[DataReference, ...]):  # type: ignore[no-untyped-def]
    """``(read_function, decode)`` over the first ``len(refs)`` listed functions."""
    table = {name: (b"\xc3", index) for index, name in enumerate(MODULES_FUNCTIONS[: len(refs)])}
    return table.get, _decoder(dict(enumerate(refs)))


def _checks(
    memory: dict[int, int], *, ring_ok: frozenset[int] = frozenset(), image: bool = True
) -> ModulesHeadChecks:
    return ModulesHeadChecks(
        read_ptr_at_va=memory.get,
        in_image=lambda va: image,
        ring_accepts=ring_ok.__contains__,
        pointer_size=PTR,
        prev_offset=PTR,
    )


def _empty_head(va: int) -> dict[int, int]:
    return {va: va, va + PTR: va}


def test_nominations_count_distinct_functions() -> None:
    lea = (_ref(HEAD, DataRefKind.ADDRESS_OF), _ref(HEAD, DataRefKind.ADDRESS_OF))
    load = (_ref(HEAD, DataRefKind.LOAD, PTR), _ref(OTHER, DataRefKind.LOAD, 4))
    read_function, decode = _functions(lea, load)
    counts, _ = nominate_modules(read_function=read_function, decode=decode, pointer_size=PTR)
    assert counts == {HEAD: 2}


def test_absent_functions_are_noted() -> None:
    read_function, decode = _functions((_ref(HEAD, DataRefKind.ADDRESS_OF),))
    _, notes = nominate_modules(read_function=read_function, decode=decode, pointer_size=PTR)
    assert f"{MODULES_FUNCTIONS[1]}: not present" in notes


def test_empty_list_needs_two_nominating_functions() -> None:
    assert MODULES_EMPTY_MIN_NOMINATIONS == 2
    one = (_ref(HEAD, DataRefKind.ADDRESS_OF),)
    read_function, decode = _functions(one, one)
    found, _ = recover_modules_by_xref(
        read_function=read_function,
        decode=decode,
        checks=_checks(_empty_head(HEAD)),
    )
    assert found == HEAD


def test_single_nomination_of_an_empty_list_is_refused() -> None:
    read_function, decode = _functions((_ref(HEAD, DataRefKind.ADDRESS_OF),))
    found, note = recover_modules_by_xref(
        read_function=read_function,
        decode=decode,
        checks=_checks(_empty_head(HEAD)),
    )
    assert found is None
    assert "none of 1 nominated" in note


def test_a_non_empty_head_is_judged_by_its_ring() -> None:
    read_function, decode = _functions((_ref(HEAD, DataRefKind.ADDRESS_OF),))
    memory = {HEAD: 0xFFFFFFFFC0001000, HEAD + PTR: 0xFFFFFFFFC0002000}
    accepted = _checks(memory, ring_ok=frozenset({HEAD}))
    rejected = _checks(memory)
    assert (
        recover_modules_by_xref(read_function=read_function, decode=decode, checks=accepted)[0]
        == HEAD
    )
    assert (
        recover_modules_by_xref(read_function=read_function, decode=decode, checks=rejected)[0]
        is None
    )


def test_two_confirmed_heads_are_ambiguous() -> None:
    both = (_ref(HEAD, DataRefKind.ADDRESS_OF), _ref(OTHER, DataRefKind.ADDRESS_OF))
    read_function, decode = _functions(both, both)
    found, note = recover_modules_by_xref(
        read_function=read_function,
        decode=decode,
        checks=_checks({**_empty_head(HEAD), **_empty_head(OTHER)}),
    )
    assert found is None
    assert note.startswith("ambiguous")


def test_misaligned_or_non_image_candidates_are_not_confirmed() -> None:
    odd = HEAD + 4
    refs = (_ref(odd, DataRefKind.ADDRESS_OF),)
    read_function, decode = _functions(refs, refs)
    assert (
        recover_modules_by_xref(
            read_function=read_function,
            decode=decode,
            checks=_checks(_empty_head(odd)),
        )[0]
        is None
    )
    refs = (_ref(HEAD, DataRefKind.ADDRESS_OF),)
    read_function, decode = _functions(refs, refs)
    assert (
        recover_modules_by_xref(
            read_function=read_function,
            decode=decode,
            checks=_checks(_empty_head(HEAD), image=False),
        )[0]
        is None
    )


def test_unreadable_head_is_not_confirmed() -> None:
    refs = (_ref(HEAD, DataRefKind.ADDRESS_OF),)
    read_function, decode = _functions(refs, refs)
    assert (
        recover_modules_by_xref(
            read_function=read_function,
            decode=decode,
            checks=_checks({}),
        )[0]
        is None
    )


def test_no_function_present_refuses_with_notes() -> None:
    found, note = recover_modules_by_xref(
        read_function={}.get,
        decode=_decoder({}),
        checks=_checks({}),
    )
    assert found is None
    assert note.startswith("no candidate: print_modules: not present")
