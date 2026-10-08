"""Tests for code-anchored data-symbol recovery, driven by the real decoders."""

from __future__ import annotations

import dataclasses

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.code_anchored import (
    SEQ_OPS_FUNCTIONS,
    XrefRecipe,
    address_targets,
    corroborate_afinfo,
    corroborate_walk_with_nominations,
    decode_whole,
    is_log_buf_len,
    loads_of_width,
    nominate,
    nominate_seq_afinfo,
    nominate_seq_ops,
    recover_log_buf,
)
from pakunoda.recovery.proc_net import SEQ_OPS_SYMBOLS

X86 = X86_64Arch()
ARM64 = AArch64Arch()

# Real bytes from a 6.1 x86_64 image and a 6.x arm64 image.
X86_LOG_BUF_ADDR_GET = (bytes.fromhex("488b059177c601c3"), 0xFFFFFFFFB74CFE50)
X86_LOG_BUF_LEN_GET = (bytes.fromhex("8b057a77c601c3"), 0xFFFFFFFFB74CFE60)
X86_LOG_BUF = 0xFFFFFFFFB91375E8
X86_LOG_BUF_LEN = 0xFFFFFFFFB91375E0
ARM64_LOG_BUF_ADDR_GET = (
    bytes.fromhex("e9031eaa1f2003d5c0b800d03f2303d5bf2303d5002442f9c0035fd6"),
    0xFFFF80000815E500,
)
ARM64_LOG_BUF = 0xFFFF800009878448
X86_TCP4_PROC_INIT_NET = (
    bytes.fromhex(
        "488b97a800000049c7c1882322b941b83000000048c7c1603173b8be24010000"
        "48c7c7311089b8e8546c80ff4883f80119c083e0f4c3",
    ),
    0xFFFFFFFFB7F040A0,
)
X86_TCP4_SEQ_AFINFO = 0xFFFFFFFFB9222388
X86_TCP4_SEQ_OPS = 0xFFFFFFFFB8733160  # rcx operand; tcp4_seq_ops on the measured dump

# Synthetic: lea rax,[rip+0x100]; mov rax,[rax]; ret  -> load of 0x...107.
LEA_THEN_LOAD = bytes.fromhex("488d0500010000488b00c3")
# Two RIP-relative 8-byte loads: mov rax,[rip+0x10]; mov rax,[rip+0x20]; ret.
TWO_LOADS = bytes.fromhex("488b0510000000488b0520000000c3")
SYNTH_VA = 0xFFFFFFFF81000000
KERNEL_PTR = 0xFFFF888000100000


def _functions(table: dict[str, tuple[bytes, int]]):  # type: ignore[no-untyped-def]
    return table.get


def _recover(table, *, arch=X86, memory=None):  # type: ignore[no-untyped-def]
    memory = memory or {}
    return recover_log_buf(
        read_function=_functions(table),
        decode=arch.decode_data_references,
        read_ptr_at_va=memory.get,
        read_u32_at_va=memory.get,
        is_kernel_va=lambda v: v >= 0xFFFF000000000000,
        pointer_size=arch.pointer_size,
    )


def test_recipe_is_frozen() -> None:
    recipe = XrefRecipe("x", ("f",), address_targets)
    with pytest.raises(dataclasses.FrozenInstanceError):
        recipe.symbol = "y"  # type: ignore[misc]


def test_x86_log_buf_and_len_from_real_getters() -> None:
    table = {"log_buf_addr_get": X86_LOG_BUF_ADDR_GET, "log_buf_len_get": X86_LOG_BUF_LEN_GET}
    found, refused = _recover(table, memory={X86_LOG_BUF: KERNEL_PTR, X86_LOG_BUF_LEN: 1 << 18})
    assert found == {"log_buf": X86_LOG_BUF, "log_buf_len": X86_LOG_BUF_LEN}
    assert refused == {}


def test_arm64_log_buf_from_real_getter() -> None:
    table = {"log_buf_addr_get": ARM64_LOG_BUF_ADDR_GET}
    found, refused = _recover(table, arch=ARM64, memory={ARM64_LOG_BUF: KERNEL_PTR})
    assert found == {"log_buf": ARM64_LOG_BUF}
    assert "log_buf_len_get: not present" in refused["log_buf_len"]


def test_lea_then_register_load_is_the_same_semantics() -> None:
    target = SYNTH_VA + 7 + 0x100
    found, _ = _recover({"log_buf_addr_get": (LEA_THEN_LOAD, SYNTH_VA)},
                        memory={target: KERNEL_PTR})
    assert found == {"log_buf": target}


def test_two_loads_are_ambiguous() -> None:
    _, refused = _recover({"log_buf_addr_get": (TWO_LOADS, SYNTH_VA)})
    assert refused["log_buf"].startswith("ambiguous: ")
    assert refused["log_buf"].count("0x") == 2


def test_missing_functions_refuse_with_notes() -> None:
    found, refused = _recover({})
    assert found == {}
    assert refused["log_buf"] == "no candidate: log_buf_addr_get: not present"


def test_log_buf_not_holding_a_kernel_pointer_is_refused() -> None:
    _, refused = _recover({"log_buf_addr_get": X86_LOG_BUF_ADDR_GET}, memory={X86_LOG_BUF: 0x1234})
    assert "does not hold a kernel pointer" in refused["log_buf"]


def test_log_buf_len_not_power_of_two_is_refused() -> None:
    _, refused = _recover({"log_buf_len_get": X86_LOG_BUF_LEN_GET},
                          memory={X86_LOG_BUF_LEN: 0x30000})
    assert "power-of-two" in refused["log_buf_len"]


@pytest.mark.parametrize(("value", "ok"), [
    (1 << 12, True), (1 << 31, True), (1 << 11, False),
    (1 << 32, False), (0, False), (0x3000, False),
])
def test_is_log_buf_len(value: int, ok: bool) -> None:
    assert is_log_buf_len(value) is ok


def test_incomplete_decode_nominates_nothing() -> None:
    recipe = XrefRecipe("log_buf", ("f",), loads_of_width(8))
    truncated = X86_LOG_BUF_ADDR_GET[0][:-1]
    candidates, notes = nominate(recipe, read_function={"f": (truncated, SYNTH_VA)}.get,
                                 decode=X86.decode_data_references)
    assert candidates == frozenset()
    assert notes[0].startswith("f: incomplete decode")


def test_decode_whole_returns_the_complete_body() -> None:
    decoded = decode_whole("f", {"f": X86_LOG_BUF_ADDR_GET}.get, X86.decode_data_references)
    assert isinstance(decoded, DecodedFunction)
    assert decoded.complete


def test_decode_whole_names_why_it_declines() -> None:
    truncated = (X86_LOG_BUF_ADDR_GET[0][:-1], SYNTH_VA)
    assert decode_whole("gone", {}.get, X86.decode_data_references) == "not present"
    reason = decode_whole("f", {"f": truncated}.get, X86.decode_data_references)
    assert isinstance(reason, str)
    assert reason.startswith("incomplete decode (")


def test_nominate_unions_alternatives_and_notes_absent_ones() -> None:
    recipe = XrefRecipe("log_buf", ("gone", "log_buf_addr_get"), loads_of_width(8))
    table = {"log_buf_addr_get": X86_LOG_BUF_ADDR_GET}
    candidates, notes = nominate(recipe, read_function=table.get,
                                 decode=X86.decode_data_references)
    assert candidates == frozenset({X86_LOG_BUF})
    assert notes == ["gone: not present"]


def test_nominate_notes_function_without_matching_reference() -> None:
    recipe = XrefRecipe("x", ("f",), loads_of_width(4))
    candidates, notes = nominate(recipe, read_function={"f": X86_LOG_BUF_ADDR_GET}.get,
                                 decode=X86.decode_data_references)
    assert candidates == frozenset()
    assert notes == ["f: no matching reference"]


def test_address_targets_keeps_address_kinds_only() -> None:
    refs = (
        DataReference(0, 1, DataRefKind.ADDRESS_OF, None, "rax"),
        DataReference(0, 2, DataRefKind.IMMEDIATE_ADDRESS, 8, "r9"),
        DataReference(0, 3, DataRefKind.LOAD, 8, "rax"),
        DataReference(0, 1, DataRefKind.ADDRESS_OF, None, "rcx"),
    )
    assert address_targets(DecodedFunction(refs, True, "ret")) == (1, 2)


def test_x86_tcp4_afinfo_nominated_from_real_init() -> None:
    nominations = nominate_seq_afinfo(
        read_function={"tcp4_proc_init_net": X86_TCP4_PROC_INIT_NET}.get,
        decode=X86.decode_data_references,
    )
    assert set(nominations) == {"tcp4_seq_afinfo"}
    assert X86_TCP4_SEQ_AFINFO in nominations["tcp4_seq_afinfo"]
    assert len(nominations["tcp4_seq_afinfo"]) == 3


def test_tcp6_alternative_function_is_used() -> None:
    nominations = nominate_seq_afinfo(
        read_function={"tcp6_proc_init": X86_TCP4_PROC_INIT_NET}.get,
        decode=X86.decode_data_references,
    )
    assert X86_TCP4_SEQ_AFINFO in nominations["tcp6_seq_afinfo"]


NOMS = {"tcp4_seq_afinfo": frozenset({0xA, 0xB, 0xC})}


def test_corroborate_agree() -> None:
    assert corroborate_afinfo({"tcp4_seq_afinfo": 0xB}, NOMS) == ({"tcp4_seq_afinfo": 0xB}, {})


def test_corroborate_disagree_lists_both() -> None:
    found, refused = corroborate_afinfo({"tcp4_seq_afinfo": 0xD}, NOMS)
    assert found == {}
    assert refused["tcp4_seq_afinfo"] == "walk 0xd disagrees with code nominations [0xa, 0xb, 0xc]"


def test_corroborate_single_route_walk() -> None:
    assert corroborate_afinfo({"udp4_seq_afinfo": 0xE}, {}) == ({"udp4_seq_afinfo": 0xE}, {})


def test_corroborate_passes_walk_refusal_without_validator() -> None:
    found, refused = corroborate_afinfo({}, NOMS, {"tcp4_seq_afinfo": "family mismatch"})
    assert found == {}
    assert refused == {"tcp4_seq_afinfo": "family mismatch"}


def test_corroborate_validate_promotes_exactly_one() -> None:
    found, refused = corroborate_afinfo({}, NOMS, validate=lambda _n, va: va == 0xC)
    assert found == {"tcp4_seq_afinfo": 0xC}
    assert refused == {}


def test_corroborate_validate_refuses_when_several_pass() -> None:
    found, refused = corroborate_afinfo({}, NOMS, {"tcp4_seq_afinfo": "no walk"},
                                        validate=lambda _n, va: va != 0xA)
    assert found == {}
    assert refused["tcp4_seq_afinfo"] == "no walk; 2 of 3 nominations validate"


def test_x86_tcp4_seq_ops_nominated_from_real_init() -> None:
    nominations = nominate_seq_ops(
        read_function={"tcp4_proc_init_net": X86_TCP4_PROC_INIT_NET}.get,
        decode=X86.decode_data_references,
    )
    assert set(nominations) == {"tcp4_seq_ops"}
    assert X86_TCP4_SEQ_OPS in nominations["tcp4_seq_ops"]
    assert X86_TCP4_SEQ_AFINFO in nominations["tcp4_seq_ops"]  # superset by design


def test_seq_ops_functions_cover_every_walked_symbol() -> None:
    assert set(SEQ_OPS_FUNCTIONS) == set(SEQ_OPS_SYMBOLS)


def test_walk_and_code_agree_on_tcp4_seq_ops() -> None:
    nominations = nominate_seq_ops(
        read_function={"tcp4_proc_init_net": X86_TCP4_PROC_INIT_NET}.get,
        decode=X86.decode_data_references,
    )
    found, refused = corroborate_walk_with_nominations(
        {"tcp4_seq_ops": X86_TCP4_SEQ_OPS}, nominations,
    )
    assert found == {"tcp4_seq_ops": X86_TCP4_SEQ_OPS}
    assert refused == {}


def test_corroborate_afinfo_is_the_generic_function() -> None:
    assert corroborate_afinfo is corroborate_walk_with_nominations


def test_nominate_seq_ops_limited_to_symbols_reads_only_their_functions() -> None:
    table = {"tcp4_proc_init_net": X86_TCP4_PROC_INIT_NET}
    asked: list[str] = []

    def read_function(name: str) -> tuple[bytes, int] | None:
        asked.append(name)
        return table.get(name)

    nominations = nominate_seq_ops(
        read_function=read_function, decode=X86.decode_data_references,
        symbols=frozenset({"tcp4_seq_ops"}),
    )
    assert asked == ["tcp4_proc_init_net"]
    assert nominations == nominate_seq_ops(
        read_function=table.get, decode=X86.decode_data_references,
    )
