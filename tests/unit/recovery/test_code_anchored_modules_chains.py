"""The extra-body path of `recover_modules_by_xref`: bodies reached by address.

Pins the owner's empty-head rule (one body from every chain in
`REQUIRED_EMPTY_HEAD_CHAINS`), the ring path for a non-empty head, and that
`_confirms_modules_head` still rejects what ``m_start`` nominates besides
``modules`` -- ``module_mutex`` -- and the arm64 decoy ``module_notify_list``.
"""

from __future__ import annotations

from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.recovery.code_anchored import (
    MODULES_FUNCTIONS,
    PROC_MODULES_CHAIN,
    REQUIRED_EMPTY_HEAD_CHAINS,
    SYMBOL_GET_CHAIN,
    LabelledBody,
    ModulesHeadChecks,
    address_targets_into,
    decode_whole_code,
    missing_chains,
    named_modules_functions_absent,
    nominate_modules_from_bodies,
    recover_modules_by_xref,
)
from tests.unit.recovery.test_code_anchored_modules import PTR, _checks, _empty_head

HEAD = 0xFFFFFFFF82D3DA80
MUTEX = HEAD + 0x20
NOTIFY = 0xFFFFFFFF82D3DB00
_NO_NAMES = {}.get


def _never_decoded(code: bytes, va: int) -> DecodedFunction:
    raise AssertionError("no named function is present, so nothing is decoded by name")


def _body(chain: str, va: int, *targets: int, complete: bool = True) -> LabelledBody:
    refs = tuple(DataReference(va, t, DataRefKind.IMMEDIATE_ADDRESS, 8, "rdi") for t in targets)
    return LabelledBody(chain, va, DecodedFunction(refs, complete, "jmp (tail)"))


def _mutex_memory() -> dict[int, int]:
    """An unlocked 6.1 ``struct mutex``: owner 0, then an empty wait_list at +16."""
    return {MUTEX: 0, MUTEX + PTR: 0, MUTEX + 16: MUTEX + 16, MUTEX + 24: MUTEX + 16}


def _recover(
    bodies: tuple[LabelledBody, ...], memory: dict[int, int], ring_ok: frozenset[int] = frozenset()
) -> tuple[int | None, str]:
    return recover_modules_by_xref(
        read_function=_NO_NAMES,
        decode=_never_decoded,
        checks=_checks(memory, ring_ok=ring_ok),
        extra_bodies=bodies,
    )


M_START = _body(PROC_MODULES_CHAIN, 0x1000, MUTEX, HEAD)
M_NEXT = _body(PROC_MODULES_CHAIN, 0x2000, HEAD)
FIND_SYMBOL = _body(SYMBOL_GET_CHAIN, 0x3000, HEAD)


def test_required_chains_are_proc_modules_and_symbol_get() -> None:
    assert REQUIRED_EMPTY_HEAD_CHAINS == ("proc_modules", "symbol_get")
    assert missing_chains({PROC_MODULES_CHAIN}) == (SYMBOL_GET_CHAIN,)
    assert missing_chains(REQUIRED_EMPTY_HEAD_CHAINS) == ()


def test_one_chain_never_publishes_an_empty_head_and_names_the_missing_one() -> None:
    found, note = _recover((M_START, M_NEXT), {**_empty_head(HEAD), **_mutex_memory()})
    assert found is None
    assert note.startswith("none of 2 nominated addresses is a confirmed modules head")
    assert f"empty list_head at {HEAD:#x} is nominated by chain(s) proc_modules only" in note
    assert "and symbol_get is missing" in note


def test_two_bodies_of_one_chain_are_still_one_chain() -> None:
    # m_start and m_next are two bodies but one witness; the named-function
    # count rule (MODULES_EMPTY_MIN_NOMINATIONS) does not apply to them.
    assert _recover((M_START, M_NEXT), _empty_head(HEAD))[0] is None


def test_every_chain_publishes_an_empty_head() -> None:
    found, note = _recover((M_START, M_NEXT, FIND_SYMBOL), {**_empty_head(HEAD), **_mutex_memory()})
    assert (found, note) == (HEAD, "")


def test_a_non_empty_head_from_one_chain_is_judged_by_its_ring() -> None:
    memory = {HEAD: 0xFFFFFFFFC0001000, HEAD + PTR: 0xFFFFFFFFC0002000, **_mutex_memory()}
    assert _recover((M_START,), memory, frozenset({HEAD}))[0] == HEAD
    assert _recover((M_START,), memory)[0] is None


def test_module_mutex_is_rejected_even_with_every_chain() -> None:
    bodies = (_body(PROC_MODULES_CHAIN, 1, MUTEX), _body(SYMBOL_GET_CHAIN, 2, MUTEX))
    found, note = _recover(bodies, _mutex_memory())
    assert found is None
    assert "empty list_head" not in note


def test_arm64_module_notify_list_anchor_is_rejected() -> None:
    # blocking_notifier_head: an rwsem (count 0, owner 0, ...) then `head`;
    # not a list_head, and no ring of modules hangs off it.
    memory = {NOTIFY: 0, NOTIFY + PTR: 0}
    bodies = (_body(PROC_MODULES_CHAIN, 1, NOTIFY), _body(SYMBOL_GET_CHAIN, 2, NOTIFY))
    assert _recover(bodies, memory)[0] is None


def test_bodies_dedupe_by_va_and_skip_incomplete_decodes() -> None:
    twin = _body(SYMBOL_GET_CHAIN, M_NEXT.va, HEAD)
    partial = _body(SYMBOL_GET_CHAIN, 0x4000, HEAD, complete=False)
    nominated = nominate_modules_from_bodies((M_NEXT, twin, partial), PTR)
    assert nominated == {HEAD: frozenset({PROC_MODULES_CHAIN})}


def test_pointer_loads_nominate_like_named_functions() -> None:
    load = LabelledBody(
        SYMBOL_GET_CHAIN,
        5,
        DecodedFunction(
            (
                DataReference(5, HEAD, DataRefKind.LOAD, PTR, "rax"),
                DataReference(6, NOTIFY, DataRefKind.LOAD, 4, "eax"),
            ),
            True,
            "ret",
        ),
    )
    assert nominate_modules_from_bodies((load,), PTR) == {HEAD: frozenset({SYMBOL_GET_CHAIN})}


def test_without_extra_bodies_the_refusal_is_unchanged() -> None:
    found, note = _recover((), {})
    assert found is None
    assert note.startswith("no candidate: print_modules: not present")


def test_named_functions_absent_gate() -> None:
    assert named_modules_functions_absent(_NO_NAMES)
    one = {MODULES_FUNCTIONS[-1]: (b"\xc3", 0)}
    assert not named_modules_functions_absent(one.get)


def test_each_candidate_head_is_read_once_for_confirmation_and_the_note() -> None:
    memory = {**_empty_head(HEAD), **_mutex_memory()}
    reads: list[int] = []

    def read_ptr(va: int) -> int | None:
        reads.append(va)
        return memory.get(va)

    checks = ModulesHeadChecks(
        read_ptr_at_va=read_ptr,
        in_image=lambda va: True,
        ring_accepts=lambda va: False,
        pointer_size=PTR,
        prev_offset=PTR,
    )
    found, note = recover_modules_by_xref(
        read_function=_NO_NAMES,
        decode=_never_decoded,
        checks=checks,
        extra_bodies=(M_START, M_NEXT),
    )
    assert found is None and "symbol_get is missing" in note
    assert sorted(reads) == sorted([HEAD, HEAD + PTR, MUTEX, MUTEX + PTR])


def test_decode_whole_code_names_an_incomplete_decode() -> None:
    done = DecodedFunction((), True, "ret")
    cut = DecodedFunction((), False, "limit")
    assert decode_whole_code((b"", 0), lambda code, va: done) is done
    assert decode_whole_code((b"", 0), lambda code, va: cut) == "incomplete decode (limit)"


def test_address_targets_into_selects_one_register_and_dedupes() -> None:
    refs = (
        DataReference(0, HEAD, DataRefKind.ADDRESS_OF, None, "rsi"),
        DataReference(1, HEAD, DataRefKind.IMMEDIATE_ADDRESS, 8, "rsi"),
        DataReference(2, MUTEX, DataRefKind.ADDRESS_OF, None, "rdi"),
        DataReference(3, NOTIFY, DataRefKind.LOAD, 8, "rsi"),
    )
    assert address_targets_into(DecodedFunction(refs, True, "ret"), "rsi") == (HEAD,)
