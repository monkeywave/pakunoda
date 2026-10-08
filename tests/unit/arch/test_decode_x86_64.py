"""Tests for the x86-64 data-reference decoder.

The four golden vectors were read off real kernel images (the bytes and the
expected targets are measured, not derived from the decoder). The variant
tests hand-assemble the *same* data reference through different instruction
shapes, prologue noise and epilogues, and assert the decoder reports the same
target every time -- compilers and ABIs drift, the reference does not.
"""

from __future__ import annotations

import struct
from collections.abc import Callable

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from pakunoda.arch import decode_x86_64
from pakunoda.arch.data_refs import DataReference, DataRefKind, DecodedFunction
from pakunoda.arch.decode_x86_64 import MAX_FUNCTION_BYTES, decode_data_references

LOAD, STORE = DataRefKind.LOAD, DataRefKind.STORE
ADDR, IMM = DataRefKind.ADDRESS_OF, DataRefKind.IMMEDIATE_ADDRESS

VA = 0xFFFF_FFFF_8100_0000
TARGET = 0xFFFF_FFFF_8234_5678


def h(text: str) -> bytes:
    return bytes.fromhex(text.replace(" ", ""))


def ref(
    va: int, target: int, kind: DataRefKind, width: int | None, dest: str | None
) -> DataReference:
    return DataReference(va, target, kind, width, dest)


# ---------------------------------------------------------------------------
# Golden vectors (measured on real dumps)
# ---------------------------------------------------------------------------

LOOKUP_MNT = h(
    "48 89 fa 48 89 f0 8b 0d 5c cd c0 01 48 c1 ea 06 48 c1 e8 06 48 01 d0 48 89 c2"
    " 48 d3 ea 48 01 d0 48 8b 15 31 cd c0 01 23 05 3f cd c0 01 48 8d 04 c2 48 8b 00"
    " 48 85 c0 74 13 48 8b 48 10 48 8d 51 20 48 39 d7 75 eb 48 39 70 18 75 e5 c3"
)
TCP4_PROC_INIT_NET = h(
    "48 8b 97 a8 00 00 00 49 c7 c1 88 23 22 b9 41 b8 30 00 00 00 48 c7 c1 60 31 73 b8"
    " be 24 01 00 00 48 c7 c7 31 10 89 b8 e8 54 6c 80 ff 48 83 f8 01 19 c0 83 e0 f4 c3"
)
GOLDEN = [
    (0xFFFFFFFFB74CFE50, h("48 8b 05 91 77 c6 01 c3")),
    (0xFFFFFFFFB74CFE60, h("8b 05 7a 77 c6 01 c3")),
    (0xFFFFFFFFB76A5C40, LOOKUP_MNT),
    (0xFFFFFFFFB7F040A0, TCP4_PROC_INIT_NET),
]


class TestGoldenVectors:
    def test_log_buf_addr_get(self) -> None:
        va, code = GOLDEN[0]
        result = decode_data_references(code, va)
        assert result.refs == (ref(va, 0xFFFFFFFFB91375E8, LOAD, 8, "rax"),)
        assert result.complete
        assert result.stop_reason == f"ret at {va + 7:#x}"

    def test_log_buf_len_get(self) -> None:
        va, code = GOLDEN[1]
        result = decode_data_references(code, va)
        assert result.refs == (ref(va, 0xFFFFFFFFB91375E0, LOAD, 4, "eax"),)
        assert result.complete

    def test_lookup_mnt_reads_three_globals_and_ignores_pointer_chasing(self) -> None:
        va, code = GOLDEN[2]
        result = decode_data_references(code, va)
        assert [(r.target, r.kind, r.width) for r in result.refs] == [
            (0xFFFFFFFFB92B29A8, LOAD, 4),
            (0xFFFFFFFFB92B2998, LOAD, 8),
            (0xFFFFFFFFB92B29AC, LOAD, 4),
        ]
        assert [r.insn_va - va for r in result.refs] == [6, 32, 39]
        assert result.complete

    def test_tcp4_proc_init_net_sign_extended_immediates(self) -> None:
        va, code = GOLDEN[3]
        result = decode_data_references(code, va)
        assert result.refs == (
            ref(va + 7, 0xFFFFFFFFB9222388, IMM, 8, "r9"),
            ref(va + 20, 0xFFFFFFFFB8733160, IMM, 8, "rcx"),
            ref(va + 32, 0xFFFFFFFFB8891031, IMM, 8, "rdi"),
        )
        assert result.complete


# ---------------------------------------------------------------------------
# Hand-assembly helpers
# ---------------------------------------------------------------------------

Body = Callable[[int], bytes]


def rip(prefix: bytes, at: int, target: int = TARGET, suffix: bytes = b"") -> bytes:
    """``prefix`` + rel32 to ``target`` + ``suffix``, for an instruction at ``at``."""
    end = at + len(prefix) + 4 + len(suffix)
    return prefix + struct.pack("<i", target - end) + suffix


def imm64(value: int) -> bytes:
    return struct.pack("<Q", value)


def imm32(value: int) -> bytes:
    return struct.pack("<I", value & 0xFFFF_FFFF)


def assemble(at: int, *pieces: bytes | Body) -> bytes:
    """Concatenate pieces; a callable piece is told the va it lands at."""
    out = b""
    for piece in pieces:
        out += piece(at + len(out)) if callable(piece) else piece
    return out


# Each body references TARGET; value: (body, expected (kind, target, width, dest) list).
BODIES: dict[str, tuple[Body, list[tuple[DataRefKind, int, int | None, str | None]]]] = {
    "rip_mov": (
        lambda at: rip(h("48 8b 05"), at),
        [(LOAD, TARGET, 8, "rax")],
    ),
    "lea_then_deref": (
        lambda at: rip(h("48 8d 05"), at) + h("48 8b 00"),
        [(ADDR, TARGET, None, "rax"), (LOAD, TARGET, 8, "rax")],
    ),
    "lea_r9_then_deref_with_disp": (
        lambda at: rip(h("4c 8d 0d"), at) + h("49 8b 41 08"),
        [(ADDR, TARGET, None, "r9"), (LOAD, TARGET + 8, 8, "rax")],
    ),
    "movabs": (
        lambda at: h("48 b8") + imm64(TARGET) + h("48 8b 00"),
        [(IMM, TARGET, 8, "rax"), (LOAD, TARGET, 8, "rax")],
    ),
    "moffs64": (
        lambda at: h("48 a1") + imm64(TARGET),
        [(LOAD, TARGET, 8, "rax")],
    ),
    "c7_imm32": (
        lambda at: h("48 c7 c7") + imm32(TARGET) + h("48 8b 07"),
        [(IMM, TARGET, 8, "rdi"), (LOAD, TARGET, 8, "rax")],
    ),
    "absolute_sib_disp32": (
        lambda at: h("48 8b 04 25") + imm32(TARGET),
        [(LOAD, TARGET, 8, "rax")],
    ),
}

PROLOGUES: dict[str, bytes] = {
    "none": b"",
    "endbr64": h("f3 0f 1e fa"),
    "fentry_call": h("e8 00 00 00 00"),
    "endbr64_fentry": h("f3 0f 1e fa e8 11 22 33 44"),
    "nop1": h("90"),
    "nop3": h("0f 1f 00"),
    "nop4": h("0f 1f 40 00"),
    "nop5": h("0f 1f 44 00 00"),
    "nop6": h("66 0f 1f 44 00 00"),
    "nop7": h("0f 1f 80 00 00 00 00"),
    "nop8": h("0f 1f 84 00 00 00 00 00"),
    "nop9": h("66 0f 1f 84 00 00 00 00 00"),
    "nop10_cs": h("66 2e 0f 1f 84 00 00 00 00 00"),
    "fineibt": h("41 81 ea 78 56 34 12 74 00"),
    "kcfi_endbr_sub_je": h("f3 0f 1e fa 41 81 ea 78 56 34 12 74 00 90"),
}

EPILOGUES: dict[str, tuple[bytes, str]] = {
    "ret": (h("c3"), "ret"),
    "ret_int3": (h("c3 cc"), "ret"),
    "jmp_return_thunk": (h("e9 11 22 33 44"), "jmp (tail)"),
    "jmp_rel8": (h("eb fe"), "jmp (tail)"),
}


RefShape = tuple[DataRefKind, int, int | None, str | None]


def _decode_body(prologue: bytes, body: Body, epilogue: bytes) -> list[RefShape]:
    code = assemble(VA, prologue, body, epilogue)
    result = decode_data_references(code, VA)
    assert result.complete, result.stop_reason
    return [(r.kind, r.target, r.width, r.dest_reg) for r in result.refs]


class TestSemanticEquivalence:
    @pytest.mark.parametrize("body_name", sorted(BODIES))
    @pytest.mark.parametrize("prologue_name", sorted(PROLOGUES))
    def test_body_under_every_prologue(self, body_name: str, prologue_name: str) -> None:
        body, expected = BODIES[body_name]
        got = _decode_body(PROLOGUES[prologue_name], body, h("c3"))
        assert got == expected

    @pytest.mark.parametrize("epilogue_name", sorted(EPILOGUES))
    @pytest.mark.parametrize("body_name", sorted(BODIES))
    def test_body_under_every_epilogue(self, body_name: str, epilogue_name: str) -> None:
        body, expected = BODIES[body_name]
        epilogue, reason = EPILOGUES[epilogue_name]
        code = assemble(VA, PROLOGUES["endbr64_fentry"], body, epilogue)
        result = decode_data_references(code, VA)
        assert [(r.kind, r.target, r.width, r.dest_reg) for r in result.refs] == expected
        assert result.complete
        assert result.stop_reason.startswith(reason)

    def test_every_variant_names_the_same_target(self) -> None:
        targets = {
            r[1] for body, refs in BODIES.values() for r in refs if r[0] is not DataRefKind.LOAD
        }
        loads = {r[1] for _, refs in BODIES.values() for r in refs if r[0] is LOAD}
        assert targets == {TARGET}
        assert loads <= {TARGET, TARGET + 8}


class TestWidthsAndKinds:
    @pytest.mark.parametrize(
        ("prefix", "suffix", "kind", "width", "dest"),
        [
            (h("48 89 05"), b"", STORE, 8, None),
            (h("89 05"), b"", STORE, 4, None),
            (h("66 89 05"), b"", STORE, 2, None),
            (h("88 05"), b"", STORE, 1, None),
            (h("c7 05"), imm32(1), STORE, 4, None),
            (h("48 c7 05"), imm32(1), STORE, 8, None),
            (h("c6 05"), h("01"), STORE, 1, None),
            (h("0f b6 05"), b"", LOAD, 1, "eax"),
            (h("48 0f b7 05"), b"", LOAD, 2, "rax"),
            (h("48 0f be 05"), b"", LOAD, 1, "rax"),
            (h("48 63 05"), b"", LOAD, 4, "rax"),
            (h("66 8b 05"), b"", LOAD, 2, "ax"),
            (h("8a 05"), b"", LOAD, 1, "al"),
            (h("44 8b 05"), b"", LOAD, 4, "r8d"),
            (h("4c 8b 3d"), b"", LOAD, 8, "r15"),
            (h("48 85 05"), b"", LOAD, 8, None),
            (h("48 3b 05"), b"", LOAD, 8, None),
            (h("83 3d"), h("00"), LOAD, 4, None),
            (h("48 83 05"), h("01"), STORE, 8, None),
            (h("ff 05"), b"", STORE, 4, None),
            (h("f0 48 ff 05"), b"", STORE, 8, None),
            (h("ff 15"), b"", LOAD, 8, None),
            (h("48 8d 3d"), b"", ADDR, None, "rdi"),
            (h("65 48 8b 05"), b"", LOAD, 8, "rax"),
        ],
    )
    def test_rip_relative_forms(
        self, prefix: bytes, suffix: bytes, kind: DataRefKind, width: int | None, dest: str | None
    ) -> None:
        code = rip(prefix, VA, suffix=suffix) + h("c3")
        result = decode_data_references(code, VA)
        assert result.refs == (ref(VA, TARGET, kind, width, dest),)
        assert result.complete

    def test_moffs_store_and_byte_load(self) -> None:
        code = h("48 a3") + imm64(TARGET) + h("a0") + imm64(TARGET + 1) + h("c3")
        result = decode_data_references(code, VA)
        assert result.refs == (
            ref(VA, TARGET, STORE, 8, None),
            ref(VA + 10, TARGET + 1, LOAD, 1, "al"),
        )

    def test_absolute_array_base_with_index(self) -> None:
        # mov rax, [rax*8 + TARGET]  (sys_call_table-style dispatch)
        code = h("48 8b 04 c5") + imm32(TARGET) + h("c3")
        assert decode_data_references(code, VA).refs == (ref(VA, TARGET, LOAD, 8, "rax"),)


class TestNonReferences:
    @pytest.mark.parametrize(
        "code",
        [
            h("48 8b 97 a8 00 00 00 c3"),  # [rdi+0xa8]: a struct field, not a global
            h("48 8b 47 f0 c3"),  # negative disp8 off an untracked base
            h("48 8b 87 00 ff ff ff c3"),  # negative disp32 off an untracked base
            h("65 48 8b 04 25 00 0d 02 00 c3"),  # gs:[percpu offset]
            h("48 c7 c0 f4 ff ff ff c3"),  # mov rax, -ENOMEM
            h("48 c7 c0 ff ff ff ff c3"),  # mov rax, -1
            h("b8 78 56 34 82 c3"),  # mov eax, imm32: zero-extended, cannot be kernel-half
            h("41 b8 30 00 00 00 c3"),
            h("48 b8 00 f0 ff ff ff ff ff ff c3"),  # movabs PAGE_MASK
        ],
    )
    def test_yields_nothing(self, code: bytes) -> None:
        result = decode_data_references(code, VA)
        assert result.refs == ()
        assert result.complete


class TestRegisterTracking:
    def lea(self, at: int) -> bytes:
        return rip(h("48 8d 05"), at)

    def test_overwrite_forgets_the_address(self) -> None:
        code = assemble(VA, self.lea, h("48 89 d0 48 8b 00 c3"))  # mov rax, rdx
        assert [r.kind for r in decode_data_references(code, VA).refs] == [ADDR]

    def test_call_forgets_everything(self) -> None:
        code = assemble(VA, self.lea, h("e8 00 00 00 00 48 8b 00 c3"))
        assert [r.kind for r in decode_data_references(code, VA).refs] == [ADDR]

    def test_register_copy_carries_the_address(self) -> None:
        code = assemble(VA, self.lea, h("48 89 c1 48 8b 11 c3"))  # mov rcx, rax; mov rdx,[rcx]
        refs = decode_data_references(code, VA).refs
        assert refs[-1] == ref(VA + 10, TARGET, LOAD, 8, "rdx")

    def test_32_bit_lea_is_not_tracked(self) -> None:
        code = assemble(VA, lambda at: rip(h("8d 05"), at), h("48 8b 00 c3"))
        assert [r.kind for r in decode_data_references(code, VA).refs] == [ADDR]

    def test_compare_and_branch_keep_the_address(self) -> None:
        code = assemble(VA, self.lea, h("48 85 c0 74 00 48 8b 00 c3"))
        assert [r.kind for r in decode_data_references(code, VA).refs] == [ADDR, LOAD]

    def test_indexed_access_off_tracked_base_is_not_resolved(self) -> None:
        code = assemble(VA, self.lea, h("48 8b 04 c8 c3"))  # mov rax,[rax+rcx*8]
        assert [r.kind for r in decode_data_references(code, VA).refs] == [ADDR]


class TestStops:
    def test_conditional_jumps_do_not_stop(self) -> None:
        code = h("74 05 75 03 0f 84 00 00 00 00") + rip(h("48 8b 05"), VA + 10) + h("c3")
        result = decode_data_references(code, VA)
        assert len(result.refs) == 1 and result.complete

    @pytest.mark.parametrize(
        ("code", "reason"),
        [
            (h("0f 0b"), "ud2"),
            (h("cc"), "int3"),
            (h("ff e0"), "jmp (indirect)"),
            (h("c2 08 00"), "ret"),
        ],
    )
    def test_terminators(self, code: bytes, reason: str) -> None:
        result = decode_data_references(code, VA)
        assert result.complete
        assert result.stop_reason == f"{reason} at {VA:#x}"

    def test_decoding_stops_at_the_first_terminator(self) -> None:
        code = h("c3") + rip(h("48 8b 05"), VA + 1)
        assert decode_data_references(code, VA).refs == ()


class TestIncompleteInput:
    def test_empty(self) -> None:
        result = decode_data_references(b"", VA)
        assert result == DecodedFunction((), False, "empty input")

    @pytest.mark.parametrize("cut", range(1, 7))
    def test_truncated_mid_instruction(self, cut: int) -> None:
        result = decode_data_references(h("48 8b 05 91 77 c6 01")[:cut], VA)
        assert not result.complete
        assert "truncated" in result.stop_reason

    def test_unterminated_buffer(self) -> None:
        result = decode_data_references(h("90 90"), VA)
        assert not result.complete
        assert result.stop_reason == "end of buffer without a terminating instruction"

    def test_length_cap(self) -> None:
        result = decode_data_references(b"\x90" * (MAX_FUNCTION_BYTES + 10) + h("c3"), VA)
        assert not result.complete
        assert result.stop_reason == f"decode limit of {MAX_FUNCTION_BYTES} bytes"

    def test_length_cap_mid_instruction(self) -> None:
        code = b"\x90" * (MAX_FUNCTION_BYTES - 2) + h("48 8b 05 00 00 00 00 c3")
        result = decode_data_references(code, VA)
        assert result.stop_reason == f"decode limit of {MAX_FUNCTION_BYTES} bytes"

    @pytest.mark.parametrize(
        ("code", "name", "byte"),
        [
            (h("c5 f8 77"), "VEX2", "0xc5"),
            (h("c4 e2 79 18 05 00 00 00 00"), "VEX3", "0xc4"),
            (h("62 f1 7c 48 10 05 00 00 00 00"), "EVEX", "0x62"),
            (h("d5 18 8b 05 00 00 00 00"), "REX2/APX", "0xd5"),
            (h("0f 0f c1 b4"), "unsupported opcode", "0xf0f"),
        ],
    )
    def test_unsupported_encoding_stops_and_names_the_byte(
        self, code: bytes, name: str, byte: str
    ) -> None:
        result = decode_data_references(code, VA)
        assert not result.complete
        assert name in result.stop_reason and byte in result.stop_reason

    def test_refs_before_an_unsupported_byte_are_kept(self) -> None:
        code = rip(h("48 8b 05"), VA) + h("c5 f8 77 c3")
        result = decode_data_references(code, VA)
        assert result.refs == (ref(VA, TARGET, LOAD, 8, "rax"),)
        assert not result.complete

    def test_overlong_prefix_run(self) -> None:
        result = decode_data_references(b"\x66" * 16 + h("90 c3"), VA)
        assert not result.complete
        assert "prefix" in result.stop_reason


class TestLengthDecoding:
    @pytest.mark.parametrize(
        ("code", "length"),
        [
            (h("f3 0f 1e fa"), 4),
            (h("66 2e 0f 1f 84 00 00 00 00 00"), 10),
            (h("41 81 ea 78 56 34 12"), 7),
            (h("66 81 3d 00 00 00 00 34 12"), 9),  # 66 shrinks imm to 2
            (h("48 81 c4 00 01 00 00"), 7),  # REX.W keeps imm32
            (h("66 b8 34 12"), 4),
            (h("48 b8 00 00 00 00 00 00 00 00"), 10),
            (h("f6 05 00 00 00 00 01"), 7),  # test byte [rip], imm8
            (h("f7 d8"), 2),  # neg eax: group 3 /3 has no immediate
            (h("c8 10 00 00"), 4),
            (h("67 a1 00 00 00 00"), 6),  # 67 shrinks moffs to 4
            (h("0f 38 f0 05 00 00 00 00"), 8),
            (h("66 0f 3a 0f c1 08"), 6),
            (h("0f 20 c0"), 3),  # mov rax, cr0: forced register form
            (h("e8 00 00 00 00"), 5),
            (h("0f 84 00 00 00 00"), 6),
        ],
    )
    def test_instruction_length(self, code: bytes, length: int) -> None:
        assert decode_x86_64._decode_insn(code, 0, VA).length == length


class TestProperties:
    @settings(max_examples=400, deadline=None)
    @given(
        code=st.binary(max_size=600),
        va=st.integers(min_value=0, max_value=(1 << 64) - 1024),
    )
    def test_random_bytes_never_raise_and_refs_stay_in_range(self, code: bytes, va: int) -> None:
        result = decode_data_references(code, va)
        for r in result.refs:
            assert va <= r.insn_va < va + len(code)
            assert 0 <= r.target < 1 << 64
        assert result.stop_reason


# ---------------------------------------------------------------------------
# Cross-check against capstone (test-only oracle, skipped when absent)
# ---------------------------------------------------------------------------


def _our_boundaries(code: bytes, va: int) -> list[int]:
    offsets, off = [], 0
    while off < len(code):
        insn = decode_x86_64._decode_insn(code, off, va + off)
        offsets.append(va + off)
        if decode_x86_64._terminator(insn):
            break
        off += insn.length
    return offsets


def _capstone_boundaries(code: bytes, va: int) -> list[int]:
    capstone = pytest.importorskip("capstone")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    offsets = []
    for insn in md.disasm(code, va):
        offsets.append(insn.address)
        if insn.mnemonic in ("ret", "jmp", "ud2", "int3"):
            break
    return offsets


CROSS_CHECK_CORPUS = [code for _, code in GOLDEN] + [
    assemble(VA, prologue, body, h("c3"))
    for prologue in PROLOGUES.values()
    for body, _ in BODIES.values()
]


@pytest.mark.parametrize("index", range(len(CROSS_CHECK_CORPUS)))
def test_instruction_boundaries_match_capstone(index: int) -> None:
    code = CROSS_CHECK_CORPUS[index]
    assert _our_boundaries(code, VA) == _capstone_boundaries(code, VA)
