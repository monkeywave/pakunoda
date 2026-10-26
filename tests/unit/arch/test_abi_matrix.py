"""Every cascade rung against every synthetic ABI: answer correctly, or abstain.

The property this suite exists for is one sentence: given evidence built for
one ABI, a rung either says nothing or says something true about that ABI, and
it never says something false. The twenty-six-image validation corpus cannot
test it. Every one of those images is **little-endian** -- counted from
``experiments/ground_truth/harness_results.json``: nineteen x86_64, five
aarch64, two i386, one of which is the Windows negative control, and zero
mips, s390 or powerpc -- so a rung that reads a big-endian image *backwards*
and a rung that reads it *correctly* produce identical corpus runs. The
synthetic ABI table is the only witness available for byte order, and this
suite is the harness that puts every rung in front of all five of its entries.
Pointer width is a narrower gap: the corpus does hold two 32-bit images (the
Debian lenny ``2.6.26-2-686`` pair), so the width half of this matrix widens
coverage rather than creating it.

The two halves are equally load bearing. The positive half asserts each rung's
answer against an expectation **written out by hand** for that (rung, ABI) pair
rather than recomputed from the ABI -- a table derived from the code under test
goes vacuous exactly where it guards. The negative half reads each byte-order
probe's evidence under the order it was *not* built in, and asserts that the
probe **answers with that wrong order**: a probe that abstained instead would
satisfy a merely permissive assertion, and a positive result that would also
hold for a byte-order-agnostic buffer measures nothing either way.

`tests/unit/arch/` rather than `tests/property/`: this is a parametrised
acceptance suite over a five-point table, not a Hypothesis strategy over a
distribution, and every other suite about the cascade's rungs lives here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch import claims as claims_module
from pakunoda.arch.base import Endianness
from pakunoda.arch.claims import (
    BANNER_RUNG,
    BTF_NAMES_RUNG,
    BTF_ORIENTATION_RUNG,
    DUMP_HEADER_RUNG,
    KERNEL_CONFIG_RUNG,
    TOKEN_INDEX_RUNG,
    UTSNAME_RUNG,
    HintAccounting,
    claim_from_banner,
    claim_from_btf_orientation,
    claim_from_btf_orientation_windows,
    claim_from_btf_type_names,
    claim_from_dump_header,
    claim_from_kernel_config,
    claim_from_token_index_orientation,
    claim_from_token_index_orientation_windows,
    claim_from_utsname,
)
from pakunoda.arch.evidence import (
    ArchClaim,
    ArchSupport,
    ClaimStrength,
    resolve_architecture,
)
from pakunoda.arch.kernel_config import parse_config_options
from pakunoda.arch.registry import get_arch
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.recovery.utsname import carve_utsname
from tests.fixtures.generate_fixtures import (
    PROBE_FILLER,
    SYNTHETIC_ABIS,
    SyntheticAbi,
    build_synthetic_dump,
    byteswapped_btf_header,
    opposite_order,
    probe_btf,
    probe_token_index,
    synthetic_abi,
    synthetic_banner,
    synthetic_elf_core,
    synthetic_token_index,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from pathlib import Path


def _abi_id(abi: SyntheticAbi) -> str:
    return abi.name


@pytest.fixture(params=SYNTHETIC_ABIS, ids=_abi_id)
def abi(request: pytest.FixtureRequest) -> SyntheticAbi:
    """Each synthetic ABI in turn, so a property is asserted over the whole table."""
    assert isinstance(request.param, SyntheticAbi)
    return request.param


# ---------------------------------------------------------------------------
# The evidence two rungs need and the fixture layer does not build
# ---------------------------------------------------------------------------
#
# A `.config` is an option table and a BTF string section is a list of type
# names; neither is byte-order-sensitive, so neither belongs beside the packed
# structures in `generate_fixtures`. Both are written out here as literals for
# the same reason the expectation tables below are: a config synthesised by
# asking `kernel_config` which keys it reads, or a string section built from
# `btf_names._ARCH_NAME_RULES`, would agree with the rung by construction.

#: The kernel version the synthetic config headers claim, which is the numeric
#: head of `synthetic_release`. Matching it is what keeps the attribution check
#: in `claim_from_kernel_config` from refusing every ABI's config outright.
CONFIG_HEADER_VERSION = "6.6.0"

#: A minimal ``.config`` per ABI, in the ``CONFIG_x=y`` / ``# CONFIG_x is not
#: set`` spelling a real one uses. The MIPS pair is the point of the table:
#: only ``CONFIG_CPU_BIG_ENDIAN`` states their byte order, and it is the sole
#: oracle left on a big-endian MIPS image with no BTF and no ELF header.
KERNEL_CONFIGS: Mapping[str, str] = {
    "x86_64": "CONFIG_X86=y\nCONFIG_X86_64=y\nCONFIG_64BIT=y\n",
    "x86_32": "CONFIG_X86=y\nCONFIG_X86_32=y\n# CONFIG_64BIT is not set\n",
    "aarch64": "CONFIG_ARM64=y\nCONFIG_64BIT=y\nCONFIG_CPU_LITTLE_ENDIAN=y\n",
    "mips32be": "CONFIG_MIPS=y\nCONFIG_32BIT=y\nCONFIG_CPU_BIG_ENDIAN=y\n",
    "mips64be": "CONFIG_MIPS=y\nCONFIG_64BIT=y\nCONFIG_CPU_BIG_ENDIAN=y\n",
}

#: Type names a vmlinux BTF for each ABI would carry, nine per architecture so
#: the eight-identifier threshold is cleared with one to spare. Real names from
#: real trees: the ``__x64_sys_*`` syscall wrappers and ``x86_64_start_kernel``
#: from ``arch/x86``, the ``arm64_``/``aarch64_``/``__arm64_``/``kvm_nvhe_``
#: families from ``arch/arm64``.
#:
#: x86-32 and the two MIPS ABIs are absent deliberately and not by omission:
#: `arch.btf_names` measured no token for either that names the width as well
#: as the family, so those three reach this rung's abstention **by design** and
#: get the generic type names below.
ARCH_EXCLUSIVE_BTF_NAMES: Mapping[str, tuple[bytes, ...]] = {
    "x86_64": (
        b"__x64_sys_read",
        b"__x64_sys_write",
        b"__x64_sys_open",
        b"__x64_sys_close",
        b"__x64_sys_mmap",
        b"__x64_sys_stat",
        b"__x64_sys_fork",
        b"__x64_sys_exit",
        b"x86_64_start_kernel",
    ),
    "aarch64": (
        b"arm64_ftr_reg",
        b"arm64_cpu_capabilities",
        b"arm64_ftr_bits",
        b"arm64_ftr_override",
        b"aarch64_insn_patch",
        b"_aarch64_ctx",
        b"__arm64_sys_read",
        b"__arm64_sys_write",
        b"kvm_nvhe_init",
    ),
}

#: What every kernel's BTF names, whatever it was built for. The string section
#: an ABI with no exclusive tokens gets, so its abstention is "these names name
#: nothing" rather than "this buffer is empty".
PORTABLE_BTF_NAMES: tuple[bytes, ...] = (
    b"task_struct",
    b"mm_struct",
    b"list_head",
    b"page",
    b"inode",
)


def _btf_string_section(abi: SyntheticAbi) -> bytes:
    """A BTF string section for *abi*: NUL-separated names, leading NUL first."""
    names = ARCH_EXCLUSIVE_BTF_NAMES.get(abi.name, ()) + PORTABLE_BTF_NAMES
    return b"\x00" + b"\x00".join(names) + b"\x00"


def _btf_window(abi: SyntheticAbi) -> bytes:
    """One BTF header for *abi*, padded with bytes that contribute no candidate."""
    return PROBE_FILLER + probe_btf(abi) + PROBE_FILLER


def _token_index_window(abi: SyntheticAbi) -> bytes:
    """One valid ``kallsyms_token_index`` for *abi*, padded the same way."""
    return PROBE_FILLER + synthetic_token_index(abi) + PROBE_FILLER


# ---------------------------------------------------------------------------
# One claim per rung, per ABI
# ---------------------------------------------------------------------------


def _elf_header_claim(abi: SyntheticAbi, tmp_path: Path) -> ArchClaim:
    path = tmp_path / f"core-{abi.name}"
    path.write_bytes(synthetic_elf_core(abi))
    with MemoryDump(path) as dump:
        return claim_from_dump_header(dump)


def _kernel_config_claim(abi: SyntheticAbi, tmp_path: Path) -> ArchClaim:
    return claim_from_kernel_config(
        parse_config_options(KERNEL_CONFIGS[abi.name]),
        config_version=CONFIG_HEADER_VERSION,
        banner=synthetic_banner(abi).decode("ascii"),
    )


def _banner_claim(abi: SyntheticAbi, tmp_path: Path) -> ArchClaim:
    return claim_from_banner(synthetic_banner(abi).decode("ascii"))


def _utsname_claim(abi: SyntheticAbi, tmp_path: Path) -> ArchClaim:
    """The one rung driven end to end: build an image, carve it, read the token.

    ``locate_static=False`` because this rung wants the identity and not the
    address, and the anchor sweep is the expensive third of a carve.

    20 MiB rather than `DEFAULT_DUMP_SIZE`'s 64: this builder is called once per
    test that touches the rung, and the carve reads the whole image. Every
    default offset in `generate_fixtures` is below ``0x1200000`` (18 MiB), so a
    20 MiB image still holds all four structures at their default places -- and
    a structure placed past the end is refused by the builder, not silently
    dropped, so a future offset that outgrew this would fail loudly here.
    """
    path = tmp_path / f"image-{abi.name}.raw"
    build_synthetic_dump(path, abi, size=20 * 1024 * 1024)
    with MemoryDump(path) as dump:
        facts = carve_utsname(dump, locate_static=False)
    assert facts.machine == abi.machine, "the fixture, not the rung, is at fault"
    return claim_from_utsname(facts)


def _btf_type_names_claim(abi: SyntheticAbi, tmp_path: Path) -> ArchClaim:
    return claim_from_btf_type_names(_btf_string_section(abi))


def _btf_orientation_claim(abi: SyntheticAbi, tmp_path: Path) -> ArchClaim:
    return claim_from_btf_orientation(_btf_window(abi))


def _token_index_claim(abi: SyntheticAbi, tmp_path: Path) -> ArchClaim:
    return claim_from_token_index_orientation(_token_index_window(abi))


def _btf_orientation_windows_claim(abi: SyntheticAbi, tmp_path: Path) -> ArchClaim:
    return claim_from_btf_orientation_windows(
        [_btf_window(abi), PROBE_FILLER], hints=HintAccounting(used=1, offered=3)
    )


def _token_index_windows_claim(abi: SyntheticAbi, tmp_path: Path) -> ArchClaim:
    return claim_from_token_index_orientation_windows(
        [_token_index_window(abi), PROBE_FILLER],
        hints=HintAccounting(used=1, offered=3),
    )


# ---------------------------------------------------------------------------
# What each rung must publish, written out rather than derived
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExpectedAnswer:
    """One rung's required answer for one ABI, as literals.

    Every field is spelled out even where it repeats the ABI's own value.
    Reading `abi.endianness` into the expectation would make the assertion an
    identity: the fixture is packed from that field, so a rung that simply
    echoed its input would satisfy it. A literal cannot be echoed.

    ``arch_name`` is the registry spelling rather than a definition object, so
    the table stays readable and a wrong singleton cannot be smuggled in by
    importing the wrong name.
    """

    arch_name: str | None
    endianness: Endianness | None
    pointer_size: int | None
    speaks: bool = True


#: The two rungs that read a field whose only content is the answer. Both
#: resolve every ABI in the table, big-endian entries included -- which is why
#: this one table serves `elf_header` and `kernel_config` alike. Neither rung is
#: privileged: ``ei_data`` separates ``mips32be`` from ``mips32`` on a container
#: that carries an ELF header, and ``CONFIG_CPU_BIG_ENDIAN`` separates the same
#: pair with no container at all. What no ``uname -m`` token can do is either.
FULLY_RESOLVING_ANSWERS: Mapping[str, ExpectedAnswer] = {
    "x86_64": ExpectedAnswer("x86_64", Endianness.LITTLE, 8),
    "x86_32": ExpectedAnswer("x86_32", Endianness.LITTLE, 4),
    "aarch64": ExpectedAnswer("aarch64", Endianness.LITTLE, 8),
    "mips32be": ExpectedAnswer("mips32be", Endianness.BIG, 4),
    "mips64be": ExpectedAnswer("mips64be", Endianness.BIG, 8),
}

#: The banner and the ``uname -m`` token, which agree on everything except
#: MIPS. There both establish the family and the width and neither states the
#: byte order, so both must publish the width alone -- withholding the order
#: rather than handing over a little-endian definition's constant.
TEXTUAL_TOKEN_ANSWERS: Mapping[str, ExpectedAnswer] = {
    "x86_64": ExpectedAnswer("x86_64", Endianness.LITTLE, 8),
    "x86_32": ExpectedAnswer("x86_32", Endianness.LITTLE, 4),
    "aarch64": ExpectedAnswer("aarch64", Endianness.LITTLE, 8),
    "mips32be": ExpectedAnswer(None, None, 4),
    "mips64be": ExpectedAnswer(None, None, 8),
}

#: Both byte-order probes: an order and nothing else. `arch` and
#: `pointer_size` stay None because a BTF header says nothing about pointer
#: width, and inferring one from "BTF exists, so this is a modern 64-bit
#: kernel" is the fall-through the cascade exists to remove.
ORIENTATION_ANSWERS: Mapping[str, ExpectedAnswer] = {
    "x86_64": ExpectedAnswer(None, Endianness.LITTLE, None),
    "x86_32": ExpectedAnswer(None, Endianness.LITTLE, None),
    "aarch64": ExpectedAnswer(None, Endianness.LITTLE, None),
    "mips32be": ExpectedAnswer(None, Endianness.BIG, None),
    "mips64be": ExpectedAnswer(None, Endianness.BIG, None),
}

#: Arch-exclusive BTF type names, which reach two ABIs and abstain on three.
#: The three abstentions are the rung's documented coverage boundary, not a
#: gap in this suite: `arch.btf_names` measured no x86-32 or MIPS token that
#: names the width as well as the family.
SILENT = ExpectedAnswer(None, None, None, speaks=False)
BTF_NAME_ANSWERS: Mapping[str, ExpectedAnswer] = {
    "x86_64": ExpectedAnswer("x86_64", Endianness.LITTLE, 8),
    "x86_32": SILENT,
    "aarch64": ExpectedAnswer("aarch64", Endianness.LITTLE, 8),
    "mips32be": SILENT,
    "mips64be": SILENT,
}


@dataclass(frozen=True)
class Rung:
    """One rung of the cascade, its evidence builder and its required answers."""

    #: This table's label for the row. Not always the rung string the claim
    #: carries: the two ``*_windows`` wrappers publish their sibling's.
    name: str

    #: The `arch.claims` constructor this row stands for, held as the function
    #: object rather than its name so the drift guard can compare it against
    #: what the module actually exports.
    constructor: Callable[..., ArchClaim]

    #: The ``*_RUNG`` constant the produced claim must carry, so an assertion
    #: about a claim's identity is an equality and not a truthiness check.
    claim_rung: str

    claim_for: Callable[[SyntheticAbi, Path], ArchClaim]
    expected: Mapping[str, ExpectedAnswer]


#: Every constructor `arch.claims` exports, in the order the module declares
#: them. The *rows* are enumerated here rather than generated, so an added rung
#: needs an expectation written by hand; `constructor` is what lets a test check
#: that the enumeration is complete without deriving any expected value from it.
#:
#: Nine constructors, seven rung *names*: `claim_from_btf_orientation_windows`
#: and `claim_from_token_index_orientation_windows` are wrappers that publish
#: their single-window sibling's rung string, so no `ArchClaim` anywhere ever
#: carries ``"btf_orientation_windows"`` or ``"token_index_windows"``. Those two
#: strings are labels in this file and nothing more.
RUNGS: tuple[Rung, ...] = (
    Rung(
        "elf_header",
        claim_from_dump_header,
        DUMP_HEADER_RUNG,
        _elf_header_claim,
        FULLY_RESOLVING_ANSWERS,
    ),
    Rung(
        "kernel_config",
        claim_from_kernel_config,
        KERNEL_CONFIG_RUNG,
        _kernel_config_claim,
        FULLY_RESOLVING_ANSWERS,
    ),
    Rung("banner", claim_from_banner, BANNER_RUNG, _banner_claim, TEXTUAL_TOKEN_ANSWERS),
    Rung("utsname", claim_from_utsname, UTSNAME_RUNG, _utsname_claim, TEXTUAL_TOKEN_ANSWERS),
    Rung(
        "btf_type_names",
        claim_from_btf_type_names,
        BTF_NAMES_RUNG,
        _btf_type_names_claim,
        BTF_NAME_ANSWERS,
    ),
    Rung(
        "btf_orientation",
        claim_from_btf_orientation,
        BTF_ORIENTATION_RUNG,
        _btf_orientation_claim,
        ORIENTATION_ANSWERS,
    ),
    Rung(
        "token_index",
        claim_from_token_index_orientation,
        TOKEN_INDEX_RUNG,
        _token_index_claim,
        ORIENTATION_ANSWERS,
    ),
    Rung(
        "btf_orientation_windows",
        claim_from_btf_orientation_windows,
        BTF_ORIENTATION_RUNG,
        _btf_orientation_windows_claim,
        ORIENTATION_ANSWERS,
    ),
    Rung(
        "token_index_windows",
        claim_from_token_index_orientation_windows,
        TOKEN_INDEX_RUNG,
        _token_index_windows_claim,
        ORIENTATION_ANSWERS,
    ),
)


def _rung_id(rung: Rung) -> str:
    return rung.name


def assert_nothing_contradicts(claim: ArchClaim, abi: SyntheticAbi) -> None:
    """The roadmap property: abstain, or pin only what is true of *abi*.

    Abstention is always acceptable and never a failure, so this says nothing
    about coverage -- the literal tables above are what stop it going vacuous.
    What it forbids is the third outcome: a rung that speaks and pins an ABI
    the evidence was not built for.
    """
    if not claim.speaks:
        assert claim.abstention is not None
        return
    if claim.arch is not None:
        assert claim.arch.endianness is abi.endianness
        assert claim.arch.pointer_size == abi.pointer_size
        assert claim.support is not ArchSupport.UNKNOWN
    assert claim.endianness in (None, abi.endianness)
    assert claim.pointer_size in (None, abi.pointer_size)


@pytest.mark.parametrize("rung", RUNGS, ids=_rung_id)
class TestEveryRungAnswersForItsAbiOrStaysSilent:
    """Nine constructors crossed with five ABIs, which is what the corpus cannot do.

    Nine rows, seven distinct rung names -- see `RUNGS` for why the two
    ``*_windows`` wrappers do not add names of their own.
    """

    def test_the_claim_pins_nothing_the_abi_contradicts(
        self, rung: Rung, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        assert_nothing_contradicts(rung.claim_for(abi, tmp_path), abi)

    def test_the_claim_matches_the_answer_written_out_for_this_pair(
        self, rung: Rung, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        """The half that stops the one above from passing on universal silence."""
        expected = rung.expected[abi.name]
        claim = rung.claim_for(abi, tmp_path)
        assert claim.speaks is expected.speaks
        assert (claim.arch.name if claim.arch else None) == expected.arch_name
        assert claim.endianness is expected.endianness
        assert claim.pointer_size == expected.pointer_size

    def test_an_abstaining_claim_says_which_rung_stayed_silent_and_why(
        self, rung: Rung, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        """Silence with no reason is the one thing `ArchClaim` forbids."""
        claim = rung.claim_for(abi, tmp_path)
        # Equality against the `*_RUNG` constant, not truthiness: a claim built
        # with the wrong rung string is still truthy, and the two ``*_windows``
        # wrappers are exactly where such a mix-up would be invisible.
        assert claim.rung == rung.claim_rung
        if not claim.speaks:
            assert claim.abstention
            assert len(claim.abstention) > 20


class TestTheMatrixItselfIsWhatItClaimsToBe:
    """Guards on the table, because a shrunken matrix would still pass above."""

    def test_the_table_names_exactly_the_constructors_the_module_exports(
        self,
    ) -> None:
        """The drift guard that actually observes `arch.claims`.

        The hand-written label set below cannot notice a tenth constructor,
        because both of its sides live in this file. This one compares the
        functions the table holds against the ``claim_from*`` names the module
        publishes, so adding a constructor without a row fails here. `claims`
        declares no ``__all__``, so the module namespace is the export list.

        Reflective about *coverage* only. Every expected value in this file
        stays hand-written -- that is the vacuity line, and it is not crossed by
        asking which rungs exist.
        """
        exported = {n for n in dir(claims_module) if n.startswith("claim_from")}
        assert {rung.constructor.__name__ for rung in RUNGS} == exported

    def test_the_nine_constructors_publish_seven_rung_names(self) -> None:
        """The two ``*_windows`` wrappers borrow a sibling's rung string."""
        assert len(RUNGS) == 9
        assert len({rung.claim_rung for rung in RUNGS}) == 7
        assert "btf_orientation_windows" not in {r.claim_rung for r in RUNGS}
        assert "token_index_windows" not in {r.claim_rung for r in RUNGS}

    def test_every_claim_constructor_the_cascade_exports_has_a_row(self) -> None:
        # Hand-written rather than read off `arch.claims.__dict__`: the point is
        # that adding a rung forces an edit here, and reflection would defeat it.
        # The reflective half of this guard is the test above; this half is what
        # makes the *labels* stable, and neither replaces the other.
        assert {rung.name for rung in RUNGS} == {
            "elf_header",
            "kernel_config",
            "banner",
            "utsname",
            "btf_type_names",
            "btf_orientation",
            "token_index",
            "btf_orientation_windows",
            "token_index_windows",
        }

    def test_every_rung_has_an_answer_for_every_abi(self) -> None:
        for rung in RUNGS:
            for entry in SYNTHETIC_ABIS:
                assert entry.name in rung.expected, (rung.name, entry.name)

    def test_the_matrix_covers_a_big_endian_and_a_thirty_two_bit_abi(self) -> None:
        """Big-endian is unreachable from the corpus; 32-bit is merely thin.

        Counted from ``experiments/ground_truth/harness_results.json``: none of
        the twenty-six images is big-endian, so that half of this matrix is the
        only witness there is. Two of them **are** 32-bit (the i386 Debian lenny
        pair), so the width half broadens an existing sample rather than
        creating one -- and crossing width with order is still something the
        corpus cannot do, because both of its 32-bit images are little-endian.
        """
        assert any(e.endianness is Endianness.BIG for e in SYNTHETIC_ABIS)
        assert any(e.pointer_size == 4 for e in SYNTHETIC_ABIS)

    def test_at_least_one_rung_resolves_a_big_endian_architecture(self) -> None:
        """Otherwise the whole big-endian half could be silence and still pass."""
        resolving = [
            rung.name for rung in RUNGS if rung.expected["mips32be"].endianness is Endianness.BIG
        ]
        assert "elf_header" in resolving
        assert FULLY_RESOLVING_ANSWERS["mips32be"].arch_name == "mips32be"


class TestEvidenceReadUnderTheWrongOrderReportsThatOrder:
    """The negative half: a probe reports the order the bytes are in, never the
    order they were built in.

    Measured across all five ABIs rather than assumed: a byte-swapped BTF header
    and a byte-swapped ``token_index`` both **answer**, publishing the opposite
    order. They do not abstain. So each assertion below is an identity against
    `opposite_order`, preceded by ``claim.speaks`` -- an earlier form allowed
    ``None`` as well, which a regression where the probes stopped speaking
    entirely would have satisfied in silence.

    The one rung here that genuinely *refuses* is the flipped-``ei_data`` core:
    a swapped ``e_machine`` names no port at all, so there is nothing for it to
    answer with. Its test says so explicitly.
    """

    def test_a_byteswapped_btf_header_publishes_the_opposite_order(self, abi: SyntheticAbi) -> None:
        """The header's arithmetic is the discriminator, so swapping must flip it."""
        window = PROBE_FILLER + byteswapped_btf_header(probe_btf(abi)) + PROBE_FILLER
        claim = claim_from_btf_orientation(window)
        assert claim.speaks
        assert claim.endianness is opposite_order(abi.endianness)
        assert claim.endianness is not abi.endianness

    def test_a_token_index_publishes_the_order_it_was_actually_written_in(
        self, abi: SyntheticAbi
    ) -> None:
        """Read the wrong way, entry 1 becomes 2048 and only the other order fits."""
        wrong = opposite_order(abi.endianness)
        window = PROBE_FILLER + probe_token_index(wrong.value) + PROBE_FILLER
        claim = claim_from_token_index_orientation(window)
        assert claim.speaks
        assert claim.endianness is wrong
        assert claim.endianness is not abi.endianness

    def test_an_elf_core_whose_ei_data_was_flipped_abstains(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        """The refusal case: ``e_machine`` backwards is 15872 or 2048, no port.

        The sharpest available negative control for this rung, and the one place
        in this class where the right outcome is silence rather than the
        opposite answer: every field except the identity byte still says what it
        said, so the only thing that changed is how they are read, and what they
        then read as is not an architecture.
        """
        core = bytearray(synthetic_elf_core(abi))
        core[5] = 1 if core[5] == 2 else 2
        path = tmp_path / "flipped-core"
        path.write_bytes(bytes(core))
        with MemoryDump(path) as dump:
            claim = claim_from_dump_header(dump)
        assert claim.arch is None
        assert not claim.speaks

    def test_an_elf_core_never_names_a_different_abis_architecture(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        claim = _elf_header_claim(abi, tmp_path)
        for other in SYNTHETIC_ABIS:
            if other.name != abi.name:
                assert claim.arch is not get_arch(other.name)


class TestARungWithHalfAnAnswerWithholdsTheOtherHalf:
    """Where a wrong answer would be available for free, it must not be taken."""

    @pytest.mark.parametrize("name", ["mips32be", "mips64be"])
    def test_a_mips_banner_publishes_the_width_and_withholds_the_order(self, name: str) -> None:
        """``mips64`` states a family and a width; no MIPS token states an order.

        `read_banner_arch` still answers with a little-endian singleton, so the
        rung is what stops that constant reaching the verdict. On a big-endian
        image the alternative is every later read byte-swapped while the run
        reports "no BTF found".
        """
        abi = synthetic_abi(name)
        claim = claim_from_banner(synthetic_banner(abi).decode("ascii"))
        assert claim.speaks
        assert claim.arch is None
        assert claim.endianness is None
        assert claim.support is ArchSupport.UNKNOWN

    @pytest.mark.parametrize(("name", "expected_width"), [("mips32be", 4), ("mips64be", 8)])
    def test_a_mips_config_with_no_endianness_line_withholds_the_order(
        self, name: str, expected_width: int
    ) -> None:
        """Absence of ``CONFIG_CPU_BIG_ENDIAN`` is unstated, never little-endian."""
        text = KERNEL_CONFIGS[name].replace("CONFIG_CPU_BIG_ENDIAN=y\n", "")
        claim = claim_from_kernel_config(parse_config_options(text))
        assert claim.speaks
        assert claim.arch is None
        assert claim.endianness is None
        assert claim.pointer_size == expected_width

    def test_a_config_whose_header_names_another_kernel_is_refused_outright(
        self, abi: SyntheticAbi
    ) -> None:
        """A ``/boot/config-*`` in page cache says nothing about this image."""
        claim = claim_from_kernel_config(
            parse_config_options(KERNEL_CONFIGS[abi.name]),
            config_version="5.10.0",
            banner=synthetic_banner(abi).decode("ascii"),
        )
        assert not claim.speaks
        assert claim.arch is None
        assert claim.abstention is not None
        assert "5.10.0" in claim.abstention


# ---------------------------------------------------------------------------
# The verdict
# ---------------------------------------------------------------------------


def _every_constructors_claim(abi: SyntheticAbi, tmp_path: Path) -> list[ArchClaim]:
    """Every constructor's claim for *abi*, in the order `RUNGS` declares them.

    Deliberately **not** the production cascade. `pipeline` never assembles all
    nine: three of them (`claim_from_btf_type_names`,
    `claim_from_btf_orientation`, `claim_from_token_index_orientation`) have no
    call site in ``src/`` outside their own docstrings, being the single-window
    forms the ``*_windows`` wrappers are built on. What this composition tests
    is `resolve_architecture` against the widest set of *agreeing* evidence the
    module can produce, which is a real property and a different one. The
    compositions production does build are below.
    """
    return [rung.claim_for(abi, tmp_path) for rung in RUNGS]


#: The claims `Pipeline._resolve_architecture` builds before it decides whether
#: to escalate -- mirroring ``pipeline.py:2576-2581``. Rebuilt from
#: `arch.claims` rather than imported from `pipeline`, so this file stays free
#: of the pipeline's construction cost and a drift between the two reads as a
#: diff against the line reference above rather than as a passing test.
def _cheap_tier_claims(abi: SyntheticAbi, tmp_path: Path) -> list[ArchClaim]:
    """The four-claim cheap tier, in the order the pipeline lists them."""
    return [
        _elf_header_claim(abi, tmp_path),
        _banner_claim(abi, tmp_path),
        _btf_orientation_windows_claim(abi, tmp_path),
        _token_index_windows_claim(abi, tmp_path),
    ]


def _escalated_claims(abi: SyntheticAbi, tmp_path: Path) -> list[ArchClaim]:
    """The cheap tier plus what escalation appends -- ``pipeline.py:1166-1171``.

    One config reading here where production may have several; the pipeline
    dedupes its readings and emits one `claim_from_kernel_config` per distinct
    one, and a synthetic image carries exactly one config.
    """
    return [
        *_cheap_tier_claims(abi, tmp_path),
        _kernel_config_claim(abi, tmp_path),
        _utsname_claim(abi, tmp_path),
    ]


def _pinning(rung: str, strength: ClaimStrength, order: Endianness) -> ArchClaim:
    """A claim that pins a byte order and names no architecture."""
    return ArchClaim(rung=rung, strength=strength, endianness=order)


class TestTheVerdictNeverPublishesAnAbiTheEvidenceContradicts:
    def test_every_constructors_claim_for_one_abi_resolves_to_that_abi(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        """Not the production cascade -- see `_every_constructors_claim`."""
        verdict = resolve_architecture(_every_constructors_claim(abi, tmp_path))
        expected = FULLY_RESOLVING_ANSWERS[abi.name]
        assert verdict.resolved
        assert verdict.arch is not None
        assert verdict.arch.name == expected.arch_name
        # From the literal table, not from `abi`: reading the ABI back into the
        # expectation is the identity `ExpectedAnswer`'s docstring forbids.
        assert verdict.endianness is expected.endianness
        assert verdict.pointer_size == expected.pointer_size

    def test_the_resolved_verdict_carries_no_conflict_when_every_constructor_agrees(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        """A disagreement here would mean two rungs read the same image apart."""
        verdict = resolve_architecture(_every_constructors_claim(abi, tmp_path))
        assert verdict.conflicts == ()

    def test_the_strongest_pinning_rung_decides_the_order_not_the_last_one(
        self, abi: SyntheticAbi
    ) -> None:
        """T3's first item: `_strongest_pinned` ranks by strength, never position.

        The dissenting WEAK claim is placed **last**, which is where the cheap
        tier really puts the token_index probe, so a reader that took the final
        speaker would publish the opposite order on every image.
        """
        wrong = opposite_order(abi.endianness)
        verdict = resolve_architecture(
            [
                _pinning("btf_orientation", ClaimStrength.STRONG, abi.endianness),
                _pinning("token_index", ClaimStrength.WEAK, wrong),
            ]
        )
        assert not verdict.resolved
        assert verdict.endianness is abi.endianness

    def test_reversing_the_claim_list_does_not_reverse_the_answer(self, abi: SyntheticAbi) -> None:
        """The mirror, so the test above cannot pass because of list order."""
        wrong = opposite_order(abi.endianness)
        verdict = resolve_architecture(
            [
                _pinning("token_index", ClaimStrength.WEAK, wrong),
                _pinning("btf_orientation", ClaimStrength.STRONG, abi.endianness),
            ]
        )
        assert verdict.endianness is abi.endianness

    def test_two_equally_strong_rungs_pinning_opposite_orders_publish_none(
        self, abi: SyntheticAbi
    ) -> None:
        """A disagreeing tie abstains rather than picking one of the two."""
        verdict = resolve_architecture(
            [
                _pinning("btf_orientation", ClaimStrength.STRONG, abi.endianness),
                _pinning("kernel_config", ClaimStrength.STRONG, opposite_order(abi.endianness)),
            ]
        )
        assert not verdict.resolved
        assert verdict.endianness is None

    def test_two_decisive_rungs_naming_different_architectures_decline(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        """Undecidable is a refusal, not a pick by declaration order."""
        other = next(e for e in SYNTHETIC_ABIS if e.name != abi.name)
        verdict = resolve_architecture(
            [
                _elf_header_claim(abi, tmp_path),
                _elf_header_claim(other, tmp_path),
            ]
        )
        assert not verdict.resolved
        assert verdict.arch is None
        assert verdict.decline_reason is not None
        assert "undecidable" in verdict.decline_reason
        assert verdict.conflicts != ()

    def test_a_weaker_rung_contradicting_the_winner_is_recorded_not_published(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        """The winner's own ABI reaches `struct.unpack`; the dissent reaches the log."""
        wrong = opposite_order(abi.endianness)
        verdict = resolve_architecture(
            [
                _elf_header_claim(abi, tmp_path),
                _pinning("token_index", ClaimStrength.WEAK, wrong),
            ]
        )
        assert verdict.resolved
        assert verdict.endianness is abi.endianness
        assert any("token_index" in conflict.right for conflict in verdict.conflicts)


class TestTheCompositionsThePipelineActuallyBuilds:
    """The cheap tier and the escalated set, per ABI.

    `_every_constructors_claim` above is the widest agreeing set the module can
    produce; these two are the only compositions that reach `resolve_architecture`
    on a real run. They matter separately because the cheap tier is where an
    abstention decides whether the expensive rungs run at all: a rung that
    over-claimed there would suppress the escalation that would have corrected
    it, and a rung that under-claimed would pay for a carve on every image.
    """

    def test_the_cheap_tier_resolves_to_the_abi_or_declines(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        verdict = resolve_architecture(_cheap_tier_claims(abi, tmp_path))
        expected = FULLY_RESOLVING_ANSWERS[abi.name]
        if verdict.arch is not None:
            assert verdict.arch.name == expected.arch_name
        assert verdict.endianness in (None, expected.endianness)
        assert verdict.pointer_size in (None, expected.pointer_size)

    def test_the_cheap_tier_resolves_every_abi_once_a_container_is_present(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        """The non-vacuity half: declining is allowed above, so pin the real case.

        `_elf_header_claim` writes a real ELF core, which is the container the
        cheap tier's first rung reads, so the tier resolves outright here rather
        than escalating. An image with no container is the interesting other
        case and `TestABigEndianVerdictIsReachableAtAll` covers it.
        """
        verdict = resolve_architecture(_cheap_tier_claims(abi, tmp_path))
        expected = FULLY_RESOLVING_ANSWERS[abi.name]
        assert verdict.resolved
        assert verdict.arch is not None
        assert verdict.arch.name == expected.arch_name
        assert verdict.endianness is expected.endianness
        assert verdict.pointer_size == expected.pointer_size

    def test_the_escalated_set_resolves_to_the_abi_or_declines(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        verdict = resolve_architecture(_escalated_claims(abi, tmp_path))
        expected = FULLY_RESOLVING_ANSWERS[abi.name]
        assert verdict.resolved
        assert verdict.arch is not None
        assert verdict.arch.name == expected.arch_name
        assert verdict.endianness is expected.endianness
        assert verdict.pointer_size == expected.pointer_size

    def test_escalating_never_overturns_a_resolved_cheap_verdict(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        """Escalation adds evidence; it must not change a settled answer.

        The pipeline re-resolves ``cheap_claims + escalation`` rather than
        resolving the escalation alone, so a config or a ``uname -m`` token that
        outranked a container header would rewrite an already-correct verdict.
        """
        cheap = resolve_architecture(_cheap_tier_claims(abi, tmp_path))
        escalated = resolve_architecture(_escalated_claims(abi, tmp_path))
        assert cheap.resolved
        assert escalated.arch is cheap.arch
        assert escalated.endianness is cheap.endianness

    def test_neither_composition_ever_names_a_different_abi(
        self, abi: SyntheticAbi, tmp_path: Path
    ) -> None:
        """The property the whole file exists for, on the real compositions."""
        for verdict in (
            resolve_architecture(_cheap_tier_claims(abi, tmp_path)),
            resolve_architecture(_escalated_claims(abi, tmp_path)),
        ):
            for other in SYNTHETIC_ABIS:
                if other.name != abi.name:
                    assert verdict.arch is not get_arch(other.name)


class TestABigEndianVerdictIsReachableAtAll:
    """The claim the corpus can never support, asserted once and unambiguously."""

    @pytest.mark.parametrize(
        ("name", "arch_name", "pointer_size"),
        [("mips32be", "mips32be", 4), ("mips64be", "mips64be", 8)],
    )
    def test_a_big_endian_image_resolves_to_a_big_endian_definition(
        self, name: str, arch_name: str, pointer_size: int, tmp_path: Path
    ) -> None:
        abi = synthetic_abi(name)
        verdict = resolve_architecture(_every_constructors_claim(abi, tmp_path))
        assert verdict.arch is not None
        assert verdict.arch.name == arch_name
        assert verdict.endianness is Endianness.BIG
        assert verdict.pointer_size == pointer_size

    def test_a_big_endian_image_with_no_container_still_pins_its_order(
        self, tmp_path: Path
    ) -> None:
        """The realistic big-endian case: raw capture, no ELF header, no config.

        What remains is the banner's width, the two byte-order probes and the
        ``uname -m`` token, and none of them names an architecture. The verdict
        must decline while still reporting big-endian and 4-byte pointers,
        because "big-endian, 32-bit, but that does not identify a port" is a
        refusal an operator can act on.
        """
        abi = synthetic_abi("mips32be")
        claims: Sequence[ArchClaim] = [
            _banner_claim(abi, tmp_path),
            _btf_orientation_claim(abi, tmp_path),
            _token_index_claim(abi, tmp_path),
            _utsname_claim(abi, tmp_path),
        ]
        verdict = resolve_architecture(claims)
        assert not verdict.resolved
        assert verdict.endianness is Endianness.BIG
        assert verdict.pointer_size == 4
        assert verdict.decline_reason is not None
