"""Tests for reading a kernel's own ``.config`` as an architecture statement.

Two properties carry this file. The first is that **absence is not "n"**:
Kconfig writes an unset boolean as the comment ``# CONFIG_FOO is not set``, so a
parser that keeps only lines holding ``=`` cannot tell an option that is off
from one the architecture never defined. For ``CONFIG_CPU_BIG_ENDIAN`` those are
opposite readings, and reading the second as the first would be a guess wearing
a measurement's clothes.

The second is why this rung exists at all. `machine.read_machine` establishes
from ``arch/mips/Makefile`` that ``UTS_MACHINE`` is ``mips`` or ``mips64`` and
never carries a byte order, so it deliberately abstains there; the BTF
orientation probe is silent without BTF and the ELF rung without an ELF
container. ``CONFIG_CPU_BIG_ENDIAN`` is the only oracle left on a big-endian
MIPS image with neither, and `TestTheConfigAnswersWhatUnameCannot` pins exactly
that contrast.

Everything here is a pure mapping-to-reading test: the module never opens a
dump, so neither does this file.
"""

from __future__ import annotations

import ast
import inspect
import re
from pathlib import Path

import pytest

from pakunoda.arch import kernel_config
from pakunoda.arch.base import Capability, Endianness
from pakunoda.arch.detection import X86_32_PAE
from pakunoda.arch.evidence import ArchSupport
from pakunoda.arch.kernel_config import (
    ARCH_CONFIG_KEYS,
    NOT_SET,
    parse_config_options,
    read_config_header_version,
    read_kernel_config,
)
from pakunoda.arch.machine import KNOWN_UNMODELLED_MACHINES, read_machine
from pakunoda.arch.registry import (
    AARCH64,
    ARM32,
    ARM32BE,
    MIPS32,
    MIPS32BE,
    MIPS64,
    MIPS64BE,
    X86_32,
    X86_64,
)

# Realistic fragments, in the shape ``scripts/extract-ikconfig`` actually emits:
# a generated-file banner, blank lines, options that are on, and the *comment*
# form for options that exist and are off.
X86_64_CONFIG = """\
#
# Automatically generated file; DO NOT EDIT.
#
CONFIG_X86_64=y
CONFIG_X86=y
CONFIG_64BIT=y
CONFIG_PRINTK=y
"""

I386_CONFIG = """\
CONFIG_X86_32=y
CONFIG_X86=y
# CONFIG_64BIT is not set
"""

I386_VIA_FAMILY_CONFIG = """\
CONFIG_X86=y
# CONFIG_64BIT is not set
"""

X86_64_VIA_FAMILY_CONFIG = """\
CONFIG_X86=y
CONFIG_64BIT=y
"""

AARCH64_CONFIG = """\
CONFIG_ARM64=y
CONFIG_64BIT=y
# CONFIG_CPU_BIG_ENDIAN is not set
"""

AARCH64_BE_CONFIG = """\
CONFIG_ARM64=y
CONFIG_64BIT=y
CONFIG_CPU_BIG_ENDIAN=y
"""

ARM32_CONFIG = """\
CONFIG_ARM=y
# CONFIG_CPU_BIG_ENDIAN is not set
"""

ARM32BE_CONFIG = """\
CONFIG_ARM=y
CONFIG_CPU_BIG_ENDIAN=y
"""

# MIPS spells both arms of both choices positively, which is why the reader has
# a `CONFIG_32BIT` and a `CONFIG_CPU_LITTLE_ENDIAN` branch at all.
MIPS32_CONFIG = """\
CONFIG_MIPS=y
CONFIG_32BIT=y
CONFIG_CPU_LITTLE_ENDIAN=y
"""

MIPS32BE_CONFIG = """\
CONFIG_MIPS=y
CONFIG_32BIT=y
CONFIG_CPU_BIG_ENDIAN=y
"""

MIPS64_CONFIG = """\
CONFIG_MIPS=y
CONFIG_64BIT=y
CONFIG_CPU_LITTLE_ENDIAN=y
"""

MIPS64BE_CONFIG = """\
CONFIG_MIPS=y
CONFIG_64BIT=y
CONFIG_CPU_BIG_ENDIAN=y
"""

# RISC-V carries **neither** endianness line, and this fixture used to plant
# ``# CONFIG_CPU_BIG_ENDIAN is not set`` -- a line the architecture never emits.
# Verified against ``arch/riscv/Kconfig`` at v4.15, v5.4, v5.15, v6.1, v6.12 and
# v6.19: it defines neither ``CPU_BIG_ENDIAN`` nor ``CPU_LITTLE_ENDIAN`` at any
# of them, and a real Debian riscv64 config contains neither string. So riscv
# takes its byte order from `_FAMILIES`, exactly as x86 does, and the fixture
# must not hand the reader a symbol that would let it pass for the wrong reason.
RISCV64_CONFIG = """\
CONFIG_RISCV=y
CONFIG_64BIT=y
"""

#: User-Mode Linux, which is not the architecture it names. Verified by building
#: ``scripts/kconfig/conf`` at v6.19 and generating a UML config: ``CONFIG_UML``,
#: ``CONFIG_UML_X86``, ``CONFIG_64BIT`` and ``CONFIG_X86_64`` are all set and
#: ``CONFIG_X86`` is **absent**, because ``arch/x86/um/Kconfig`` sources only
#: ``Kconfig.cpu``, which defines no ``config X86``.
UML_X86_64_CONFIG = """\
CONFIG_UML=y
CONFIG_UML_X86=y
CONFIG_64BIT=y
CONFIG_X86_64=y
"""

#: The same options with the one line that makes it UML removed. Bare-metal
#: x86_64 states exactly this, and it resolves -- which is what makes the guard,
#: rather than the fixture, the thing under test above.
UML_X86_64_CONFIG_WITHOUT_UML = """\
CONFIG_UML_X86=y
CONFIG_64BIT=y
CONFIG_X86_64=y
"""

#: arm64 as **6.18 and later** write it. Commit ``1cf89b6bf660`` gave arm64's
#: ``CPU_BIG_ENDIAN`` a ``depends on BROKEN``, so the symbol became invisible and
#: is emitted in neither form -- leaving ``CONFIG_CPU_LITTLE_ENDIAN=y`` as the
#: only byte-order line the config carries.
AARCH64_6_18_CONFIG = """\
CONFIG_ARM64=y
CONFIG_64BIT=y
CONFIG_CPU_LITTLE_ENDIAN=y
"""

#: arm64 as **6.17 and earlier** write it: the choice was visible, so both arms
#: appear. Measured on Debian arm64 6.17.13.
AARCH64_6_17_CONFIG = """\
CONFIG_ARM64=y
CONFIG_64BIT=y
CONFIG_CPU_LITTLE_ENDIAN=y
# CONFIG_CPU_BIG_ENDIAN is not set
"""

#: A pre-5.19 32-bit arm platform that does not select ``ARCH_SUPPORTS_BIG_ENDIAN``,
#: so ``CPU_BIG_ENDIAN`` is invisible and omitted entirely. Measured on one
#: Debian 3.16 armel build: the ``kirkwood`` flavour has zero occurrences of the
#: string, where the ``ixp4xx`` flavour of the same build carries the line.
ARM32_KIRKWOOD_CONFIG = """\
CONFIG_ARM=y
CONFIG_MMU=y
"""

#: Two architecture directories in one mapping. No real build produces this --
#: ``arch/Kconfig`` does ``source "arch/$(SRCARCH)/Kconfig"`` and parses exactly
#: one subtree -- but the scanner reads a fixed 1 MB window that can splice
#: across a LiME segment boundary, which is how two configs become one mapping.
SPLICED_TWO_FAMILY_CONFIG = AARCH64_6_18_CONFIG + MIPS32BE_CONFIG

#: The MIPS family and its width, with the byte order left unstated. This is the
#: shape a config takes when only the ``=``-bearing lines survived a parse.
MIPS_NO_ORDER_CONFIG = """\
CONFIG_MIPS=y
CONFIG_32BIT=y
"""


def options(text: str) -> dict[str, str]:
    """Parse a fragment, so every reading test is driven through the parser."""
    return parse_config_options(text)


class TestParsingKeepsWhatKconfigWrote:
    """The value forms Kconfig emits, each pinned to what the parser returns.

    Values are kept verbatim rather than coerced, because the string options
    worth reading later (``CONFIG_PAGE_OFFSET``, ``CONFIG_ARM64_VA_BITS``) are
    numbers a caller must interpret in its own terms.
    """

    def test_a_built_in_option_reads_y(self) -> None:
        assert options("CONFIG_KALLSYMS=y")["CONFIG_KALLSYMS"] == "y"

    def test_a_module_reads_m_and_is_not_y(self) -> None:
        """``m`` is a loadable module, which is not the same as built in."""
        assert options("CONFIG_BTRFS_FS=m")["CONFIG_BTRFS_FS"] == "m"

    def test_a_string_value_keeps_its_quotes(self) -> None:
        parsed = options('CONFIG_LOCALVERSION="-generic"')
        assert parsed["CONFIG_LOCALVERSION"] == '"-generic"'

    def test_an_unset_option_reads_as_kconfigs_own_spelling(self) -> None:
        parsed = options("# CONFIG_CPU_BIG_ENDIAN is not set")
        assert parsed["CONFIG_CPU_BIG_ENDIAN"] == NOT_SET

    def test_an_ordinary_comment_is_ignored(self) -> None:
        assert options("# Automatically generated file; DO NOT EDIT.") == {}

    def test_a_blank_line_is_ignored(self) -> None:
        assert options("\n   \n\nCONFIG_X86_64=y\n") == {"CONFIG_X86_64": "y"}

    def test_an_unspaced_not_set_comment_is_ignored(self) -> None:
        """``#CONFIG_FOO is not set`` is not a form Kconfig writes.

        The parser requires the space that ``scripts/kconfig`` emits, so this
        line matches neither branch and the key stays absent. Pinned rather
        than left to chance: a reader that accepted the unspaced form would be
        guessing at what an arbitrary comment meant.
        """
        assert options("#CONFIG_CPU_BIG_ENDIAN is not set") == {}


class TestAbsenceIsNotOff:
    """The distinction the whole parser exists for.

    On arm, arm64 and mips the symbol ``CONFIG_CPU_BIG_ENDIAN`` exists, and its
    absence-as-comment means little-endian. On x86 the symbol is never defined,
    so its absence means nothing whatsoever. A mapping that spelled both as
    "missing" would make the two indistinguishable.
    """

    def test_an_option_the_build_never_had_is_absent(self) -> None:
        parsed = options(X86_64_CONFIG)
        assert "CONFIG_CPU_BIG_ENDIAN" not in parsed

    def test_an_option_that_exists_and_is_off_is_present(self) -> None:
        parsed = options(AARCH64_CONFIG)
        assert parsed["CONFIG_CPU_BIG_ENDIAN"] == NOT_SET

    def test_the_two_configs_disagree_on_that_key(self) -> None:
        """Stated as a contrast, so neither half can pass on its own."""
        absent = options(X86_64_CONFIG)
        off = options(AARCH64_CONFIG)
        assert ("CONFIG_CPU_BIG_ENDIAN" in absent) is False
        assert ("CONFIG_CPU_BIG_ENDIAN" in off) is True
        assert off["CONFIG_CPU_BIG_ENDIAN"] != absent.get("CONFIG_CPU_BIG_ENDIAN")


class TestEveryModelledFamilyResolves:
    @pytest.mark.parametrize(
        ("text", "expected", "size", "order", "family"),
        [
            (X86_64_CONFIG, X86_64, 8, Endianness.LITTLE, "x86"),
            (X86_64_VIA_FAMILY_CONFIG, X86_64, 8, Endianness.LITTLE, "x86"),
            (I386_CONFIG, X86_32, 4, Endianness.LITTLE, "x86"),
            (I386_VIA_FAMILY_CONFIG, X86_32, 4, Endianness.LITTLE, "x86"),
            (AARCH64_CONFIG, AARCH64, 8, Endianness.LITTLE, "arm64"),
            (ARM32_CONFIG, ARM32, 4, Endianness.LITTLE, "arm"),
            (ARM32BE_CONFIG, ARM32BE, 4, Endianness.BIG, "arm"),
            (MIPS32_CONFIG, MIPS32, 4, Endianness.LITTLE, "mips"),
            (MIPS32BE_CONFIG, MIPS32BE, 4, Endianness.BIG, "mips"),
            (MIPS64_CONFIG, MIPS64, 8, Endianness.LITTLE, "mips"),
            (MIPS64BE_CONFIG, MIPS64BE, 8, Endianness.BIG, "mips"),
        ],
    )
    def test_the_reading_names_the_architecture_and_its_abi(
        self, text: str, expected: object, size: int, order: Endianness, family: str
    ) -> None:
        reading = read_kernel_config(options(text))
        assert reading.arch is expected
        assert reading.resolved
        assert reading.pointer_size == size
        assert reading.endianness is order
        # `family` is asserted here and not only on the refusals below. It is
        # the architecture *directory* rather than the definition's name -- x86
        # for both widths, arm64 and arm for the two separate trees -- so
        # `expected.name` cannot stand in for it and the column is written out.
        # Left unchecked, the resolved return could stop carrying it and every
        # other test in this file would still pass.
        assert reading.family == family

    def test_the_direct_x86_key_and_the_family_pair_agree(self) -> None:
        """``CONFIG_X86_64=y`` and ``CONFIG_X86=y`` + ``CONFIG_64BIT=y``.

        Two ways of stating one thing, and a config may carry either. Reading
        only the family pair would abstain on a config that used the more
        specific spelling alone.
        """
        direct = read_kernel_config(options("CONFIG_X86_64=y"))
        pair = read_kernel_config(options(X86_64_VIA_FAMILY_CONFIG))
        assert direct.arch is pair.arch is X86_64

    def test_a_resolved_reading_carries_the_options_it_rested_on(self) -> None:
        reading = read_kernel_config(options(X86_64_CONFIG))
        assert "CONFIG_X86_64=y" in reading.evidence
        assert reading.note is None

    def test_unrelated_options_stay_out_of_the_evidence(self) -> None:
        """``CONFIG_PRINTK`` is in the fixture and settles nothing."""
        reading = read_kernel_config(options(X86_64_CONFIG))
        assert not any("PRINTK" in fragment for fragment in reading.evidence)


class TestTheConfigAnswersWhatUnameCannot:
    """The reason this module was written, stated as one contrast.

    ``arch/mips/Makefile`` sets ``UTS_MACHINE`` to ``mips`` or ``mips64`` and
    nothing else, so `read_machine` fixes the family and the width and abstains
    on the byte order -- correctly, because answering LITTLE there would
    byte-swap every subsequent read on a big-endian image while reporting "no
    BTF found". ``CONFIG_CPU_BIG_ENDIAN`` is what closes that gap.
    """

    def test_uname_abstains_where_the_config_answers(self) -> None:
        from_uname = read_machine("mips")
        from_config = read_kernel_config(options(MIPS32BE_CONFIG))

        # Both halves in one place: the abstention is what makes the answer
        # worth having, so a test that pinned only the answer could pass while
        # `read_machine` silently started guessing.
        assert from_uname.pointer_size == 4
        assert from_uname.endianness is None
        assert not from_uname.resolved

        assert from_config.endianness is Endianness.BIG
        assert from_config.arch is MIPS32BE

    def test_the_little_endian_mirror(self) -> None:
        """So the test above is not passing for want of a big-endian branch."""
        assert read_kernel_config(options(MIPS32_CONFIG)).arch is MIPS32


class TestNamedButUnmodelledPorts:
    """A real Linux port this build cannot serve is declined *by name*.

    "this is an aarch64_be kernel" tells an operator what to do next; "unknown
    architecture" does not. The spellings match `machine.KNOWN_UNMODELLED_MACHINES`
    so the two rungs cannot disagree about what to call the same port.
    """

    def test_big_endian_arm64_is_named_not_folded_into_aarch64(self) -> None:
        """The failure this guards is the tempting one: 64-bit ARM is *not*
        AArch64 when it is big-endian, and `AArch64Arch` does not cover it."""
        reading = read_kernel_config(options(AARCH64_BE_CONFIG))
        assert reading.arch is None
        assert reading.arch is not AARCH64
        assert reading.support is ArchSupport.UNIMPLEMENTED
        assert reading.machine == "aarch64_be"
        assert reading.endianness is Endianness.BIG
        assert reading.pointer_size == 8

    def test_riscv64_is_named(self) -> None:
        reading = read_kernel_config(options(RISCV64_CONFIG))
        assert reading.support is ArchSupport.UNIMPLEMENTED
        assert reading.machine == "riscv64"
        assert reading.note is not None
        assert "riscv64" in reading.note


class TestPartialAndSilentConfigs:
    """What a config establishes is kept even when it establishes only half."""

    def test_a_family_without_a_byte_order_keeps_its_width(self) -> None:
        reading = read_kernel_config(options(MIPS_NO_ORDER_CONFIG))
        assert reading.arch is None
        assert reading.pointer_size == 4
        assert reading.endianness is None
        assert reading.family == "mips"

    def test_the_note_names_what_went_unstated(self) -> None:
        """The operator needs to know *which* half is open, not merely that
        one is: a missing byte order and a missing width send them to
        different evidence."""
        note = read_kernel_config(options(MIPS_NO_ORDER_CONFIG)).note
        assert note is not None
        assert "byte order" in note
        assert "pointer width" not in note
        assert "mips" in note

    def test_a_family_with_neither_half_says_so(self) -> None:
        note = read_kernel_config(options("CONFIG_MIPS=y")).note
        assert note is not None
        assert "pointer width" in note
        assert "byte order" in note

    def test_a_config_naming_no_family_is_unknown(self) -> None:
        reading = read_kernel_config(options("CONFIG_PRINTK=y\nCONFIG_KALLSYMS=y\n"))
        assert reading.arch is None
        assert reading.family is None
        assert reading.support is ArchSupport.UNKNOWN
        assert reading.note is not None
        assert "CONFIG_X86" in reading.note

    def test_an_empty_mapping_is_unknown_rather_than_an_error(self) -> None:
        """The reader never raises *on its input*: a caller escalating through
        rungs must be able to hand it whatever it got.

        Not the same as never raising at all. `read_kernel_config` raises
        `KeyError` on one condition, and it is a statement about its own two
        lookup tables rather than about any mapping -- see
        `TestTheTwoTablesPartitionTheReachableTriples`, which both pins that
        contract and keeps the condition unreachable.
        """
        reading = read_kernel_config({})
        assert reading.arch is None
        assert reading.support is ArchSupport.UNKNOWN
        assert reading.note is not None

    def test_a_family_set_to_module_is_not_set(self) -> None:
        """``=m`` is a loadable module and never a way to select an
        architecture directory, so it must not name a family."""
        assert read_kernel_config({"CONFIG_X86_64": "m"}).family is None


class TestX86NeverConsultsByteOrder:
    def test_a_nonsensical_big_endian_key_cannot_flip_an_x86_config(self) -> None:
        """x86 has never had a big-endian port, so naming x86 *is* naming
        little-endian and ``CONFIG_CPU_BIG_ENDIAN`` is a symbol the
        architecture does not define.

        Reading it here would be wrong, not merely redundant: on an image where
        the key appeared for any reason -- a page-cached config from another
        machine, a corrupt decompression -- the family is the stronger
        statement and must settle the question. So this test asserting LITTLE
        against an explicit ``=y`` is pinning correct behaviour, not tolerating
        a bug.
        """
        reading = read_kernel_config(
            options("CONFIG_X86_64=y\nCONFIG_X86=y\nCONFIG_CPU_BIG_ENDIAN=y\n")
        )
        assert reading.endianness is Endianness.LITTLE
        assert reading.arch is X86_64


class TestUserModeLinuxIsRefused:
    """A UML kernel names x86_64 and is not x86_64.

    User-Mode Linux runs as an ordinary userspace process and has none of the
    address layout of the architecture it was built for, so answering ``x86_64``
    here would send every later rung looking for a kernel direct map that does
    not exist. It reaches the reader looking exactly like bare metal:
    ``CONFIG_X86_64=y`` with no ``CONFIG_X86``, because ``arch/x86/um/Kconfig``
    sources only ``Kconfig.cpu`` and no ``config X86`` is ever defined. The
    direct-key shortcut answered ``x86_64`` before the guard existed.
    """

    def test_a_uml_config_resolves_to_nothing(self) -> None:
        reading = read_kernel_config(options(UML_X86_64_CONFIG))
        assert reading.arch is None
        assert reading.arch is not X86_64
        assert not reading.resolved
        assert reading.support is ArchSupport.UNKNOWN

    def test_the_note_names_user_mode_linux(self) -> None:
        """An operator handed "unknown architecture" would re-run the scan; one
        told it is a UML kernel knows there is nothing here to find."""
        note = read_kernel_config(options(UML_X86_64_CONFIG)).note
        assert note is not None
        assert "User-Mode Linux" in note

    def test_the_same_options_without_uml_still_resolve(self) -> None:
        """The half that proves the guard is doing the work.

        Without this, the test above would pass just as well against a fixture
        that was unresolvable for some unrelated reason -- a missing family key,
        an unstated width. The only difference between the two mappings is
        ``CONFIG_UML``, so the refusal above is attributable to it and to
        nothing else.
        """
        reading = read_kernel_config(options(UML_X86_64_CONFIG_WITHOUT_UML))
        assert reading.arch is X86_64
        assert reading.resolved

        uml = options(UML_X86_64_CONFIG)
        bare = options(UML_X86_64_CONFIG_WITHOUT_UML)
        assert set(uml) - set(bare) == {"CONFIG_UML"}


class TestATwoFamilyConfigIsRefusedNotRanked:
    """Two architecture directories in one mapping means corrupt bytes.

    ``arch/Kconfig`` does ``source "arch/$(SRCARCH)/Kconfig"``, so a real build
    parses exactly one subtree and can never state two families. The scanner,
    though, reads a fixed 1 MB window with no regard for segment boundaries, so
    on a LiME capture it can splice the tail of one config onto the head of
    another. Resolving that by declaration order would hand the cascade a
    confident wrong architecture derived from whichever family `_FAMILIES`
    happens to list first.
    """

    def test_a_spliced_config_resolves_to_nothing(self) -> None:
        reading = read_kernel_config(options(SPLICED_TWO_FAMILY_CONFIG))
        assert reading.arch is None
        assert reading.arch is not AARCH64
        assert reading.arch is not MIPS32BE
        assert reading.support is ArchSupport.UNKNOWN

    def test_the_note_names_both_families(self) -> None:
        note = read_kernel_config(options(SPLICED_TWO_FAMILY_CONFIG)).note
        assert note is not None
        assert "arm64" in note
        assert "mips" in note

    @pytest.mark.parametrize(
        ("text", "expected"),
        [(AARCH64_6_18_CONFIG, AARCH64), (MIPS32BE_CONFIG, MIPS32BE)],
    )
    def test_either_half_alone_still_resolves(
        self, text: str, expected: object
    ) -> None:
        """The companion, so the refusal above is the splice and not the halves.

        Each fragment is one of the two the spliced fixture is built from, and
        each names a real kernel on its own.
        """
        assert read_kernel_config(options(text)).arch is expected


class TestArm64ByteOrderAcrossTheSixEighteenBreak:
    """arm64 states its byte order two different ways, and both must read.

    Commit ``1cf89b6bf660`` gave arm64's ``CPU_BIG_ENDIAN`` a
    ``depends on BROKEN``, which made the symbol invisible: from 6.18 it is
    written in neither the ``=y`` nor the ``# ... is not set`` form, and
    ``CONFIG_CPU_LITTLE_ENDIAN=y`` is the only byte-order line left. Measured:
    Debian arm64 6.17.13 carries both forms, 6.18.5 and 7.2.2 carry only the
    positive one.

    So the `_LITTLE_ENDIAN` branch in `_endianness` is **not** a MIPS
    convenience, and simplifying it away as one would abstain on every arm64
    config from 6.18 onward -- the newest kernels, which are the likeliest
    targets -- while leaving every other test in this file green.
    """

    @pytest.mark.parametrize(
        "text", [AARCH64_6_17_CONFIG, AARCH64_6_18_CONFIG, AARCH64_CONFIG]
    )
    def test_both_regimes_read_as_little_endian_aarch64(self, text: str) -> None:
        reading = read_kernel_config(options(text))
        assert reading.arch is AARCH64
        assert reading.endianness is Endianness.LITTLE
        assert reading.pointer_size == 8

    def test_the_two_regimes_really_are_different_mappings(self) -> None:
        """A guard on the guard: if both fixtures carried the same keys, the
        parametrisation above would be testing one regime twice."""
        modern = options(AARCH64_6_18_CONFIG)
        legacy = options(AARCH64_6_17_CONFIG)
        assert "CONFIG_CPU_BIG_ENDIAN" not in modern
        assert legacy["CONFIG_CPU_BIG_ENDIAN"] == NOT_SET


class TestPreFiveNineteenArmAbstainsOnByteOrder:
    """32-bit arm can leave its byte order genuinely unstated, and that is right.

    Before 5.19 ``CPU_BIG_ENDIAN`` was gated on ``ARCH_SUPPORTS_BIG_ENDIAN``, so
    on a platform that does not select it the symbol is invisible and omitted
    altogether -- not written as the ``is not set`` comment. Measured on one
    Debian 3.16 armel build: ``ixp4xx`` carries the line, ``kirkwood`` has zero
    occurrences of the string.

    Guessing LITTLE here would be unsafe on the one family where it matters:
    ``armv7b`` is a genuine big-endian ARM port with its own definition in this
    build (`ARM32BE`), so a default would not merely be unprincipled, it would
    byte-swap every subsequent read on a real kernel while reporting success.
    Abstaining keeps the width -- worth something to the cascade -- and lets the
    next rung answer the half this one cannot.
    """

    def test_a_kirkwood_shaped_config_names_arm_and_stops(self) -> None:
        reading = read_kernel_config(options(ARM32_KIRKWOOD_CONFIG))
        assert reading.arch is None
        assert reading.arch is not ARM32
        assert reading.pointer_size == 4
        assert reading.endianness is None
        assert reading.family == "arm"

    def test_the_note_says_byte_order_and_not_width(self) -> None:
        note = read_kernel_config(options(ARM32_KIRKWOOD_CONFIG)).note
        assert note is not None
        assert "byte order" in note
        assert "pointer width" not in note

    def test_the_ixp4xx_flavour_of_the_same_build_does_answer(self) -> None:
        """The other flavour, which selects ``ARCH_SUPPORTS_BIG_ENDIAN`` and so
        writes the line -- so the abstention above is the platform, not the
        family."""
        assert read_kernel_config(options(ARM32BE_CONFIG)).arch is ARM32BE


class TestACorruptValueIsUnstatedNotNegated:
    """Only Kconfig's own ``n`` concludes the negative; anything else abstains.

    The scanner decodes a decompressed config with ``errors="replace"``, so a
    blob that decompressed but holds a damaged byte reaches the reader with
    values like ``"y\\ufffd"``. A test on mere key *presence* would read that as
    the negative and return the opposite of what the config says -- LITTLE on a
    big-endian image, 4 bytes on a 64-bit one -- with full confidence and no
    note. Abstaining costs the rung an answer; inverting costs the cascade its
    correctness.
    """

    CORRUPT = "y�"

    def test_a_corrupt_byte_order_value_abstains(self) -> None:
        reading = read_kernel_config(
            {"CONFIG_MIPS": "y", "CONFIG_32BIT": "y", "CONFIG_CPU_BIG_ENDIAN": self.CORRUPT}
        )
        assert reading.endianness is None
        assert reading.endianness is not Endianness.LITTLE
        assert reading.arch is None
        assert reading.pointer_size == 4
        assert reading.family == "mips"

    def test_a_corrupt_width_value_abstains(self) -> None:
        reading = read_kernel_config(
            {"CONFIG_MIPS": "y", "CONFIG_64BIT": self.CORRUPT, "CONFIG_CPU_BIG_ENDIAN": "y"}
        )
        assert reading.pointer_size is None
        assert reading.pointer_size != 4
        assert reading.arch is None
        assert reading.endianness is Endianness.BIG

    def test_the_uncorrupted_pair_resolves(self) -> None:
        """So the two tests above are not abstaining for want of a family."""
        reading = read_kernel_config(
            {"CONFIG_MIPS": "y", "CONFIG_64BIT": "y", "CONFIG_CPU_BIG_ENDIAN": "y"}
        )
        assert reading.arch is MIPS64BE

    def test_the_negative_forms_are_the_only_ones_that_conclude(self) -> None:
        """The contrast, stated in one place: ``n`` answers, the corruption does
        not, and the difference is the value rather than the key."""
        negated = read_kernel_config(
            {"CONFIG_MIPS": "y", "CONFIG_64BIT": NOT_SET, "CONFIG_CPU_BIG_ENDIAN": NOT_SET}
        )
        assert negated.arch is MIPS32
        assert negated.pointer_size == 4
        assert negated.endianness is Endianness.LITTLE


class TestTheTwoRungsSpellPortsTheSameWay:
    """`_UNMODELLED`'s spellings are a subset of the uname rung's set.

    The module docstring claims this in prose -- "every spelling here is drawn
    from that set" -- and prose does not fail a build. If the two drift, one
    rung declines a ``riscv64`` image and the other declines a ``riscv-64``
    one, and an operator matching on the name sees two different kernels where
    there is one.
    """

    def test_every_unmodelled_spelling_is_one_the_uname_rung_knows(self) -> None:
        spellings = set(kernel_config._UNMODELLED.values())
        unknown = spellings - KNOWN_UNMODELLED_MACHINES
        assert not unknown, (
            f"{sorted(unknown)} are declined by name from a .config but are not "
            "in machine.KNOWN_UNMODELLED_MACHINES, so the two rungs would call "
            "the same port different things"
        )

    def test_the_subset_is_not_trivially_empty(self) -> None:
        """A guard on the guard: the test above passes against an empty table."""
        assert len(set(kernel_config._UNMODELLED.values())) >= 3


class TestTheTwoTablesPartitionTheReachableTriples:
    """No ``(family, size, order)`` is both served and declined.

    `read_kernel_config` consults `_FAMILY_ARCHS` first and falls back to
    `_UNMODELLED`, so a row left behind in `_UNMODELLED` after its port gains a
    definition is dead rather than decisive. Dead *silently*, though, and the
    day it stops being dead it would be the entry deciding the answer. These
    tests are what say it out loud: the key sets are disjoint, and together they
    cover exactly the triples `_FAMILIES` can produce -- the claim the comment
    above the `_UNMODELLED` lookup makes in prose.
    """

    @staticmethod
    def _reachable_triples() -> set[tuple[str, int, Endianness]]:
        """Every triple `_family_and_size` plus `_endianness` can hand over.

        Derived from `_FAMILIES` rather than written out, so a port added there
        widens this set and the partition test below fails until both lookup
        tables are updated -- which is the failure the module wants.
        """
        triples: set[tuple[str, int, Endianness]] = set()
        for family in kernel_config._FAMILIES:
            # `is not None`, not truthiness, and for the same reason `_Family`
            # documents: None is "this family settles nothing here", which a
            # falsy-but-present value would be read as too.
            sizes = (family.pointer_size,) if family.pointer_size is not None else (4, 8)
            orders = (family.endianness,) if family.endianness is not None else tuple(Endianness)
            triples.update((family.name, size, order) for size in sizes for order in orders)
        return triples

    def test_no_triple_appears_in_both_tables(self) -> None:
        served = set(kernel_config._FAMILY_ARCHS)
        declined = set(kernel_config._UNMODELLED)
        assert served & declined == set(), (
            f"{sorted(map(str, served & declined))} are both served by "
            "_FAMILY_ARCHS and declined by _UNMODELLED; the declining row is "
            "dead code that would have decided the answer under the previous "
            "lookup order, so delete it"
        )

    def test_the_two_tables_cover_the_reachable_triples_exactly(self) -> None:
        """The comment's arithmetic, checked: 9 + 3 = 12 and nothing spare.

        An uncovered triple reaches ``_UNMODELLED[...]`` and raises `KeyError`;
        a covered-but-unreachable one is a row no configuration can select.
        """
        served = set(kernel_config._FAMILY_ARCHS)
        declined = set(kernel_config._UNMODELLED)
        assert served | declined == self._reachable_triples()
        # The two counts are the census in `kernel_config.py`'s comment above
        # the `_UNMODELLED` lookup, machine-checked so the prose cannot go
        # stale. They are *expected* to go red on a correctly executed port,
        # which is why each says what to do rather than only what it saw.
        assert len(served) == 9, (
            f"_FAMILY_ARCHS has {len(served)} rows, not 9. Landing a port "
            "changes this number, and correctly so: it adds a row here and "
            "deletes the matching _UNMODELLED row. Update this count, the "
            "declined count below, and the '9 rows plus _UNMODELLED's 3' "
            "census in the comment above the _UNMODELLED lookup in "
            "kernel_config.py, in the same edit."
        )
        assert len(declined) == 3, (
            f"_UNMODELLED has {len(declined)} rows, not 3. Landing a port "
            "changes this number, and correctly so: the row for the triple "
            "that gained a definition must go. Update this count, the served "
            "count above, and the '9 rows plus _UNMODELLED's 3' census in the "
            "comment above the _UNMODELLED lookup in kernel_config.py, in the "
            "same edit."
        )
        # This one does *not* move on a port: the reachable total is fixed by
        # `_FAMILIES`, and a port shifts a triple between the tables rather
        # than adding one.
        assert len(served | declined) == 12

    def test_a_definition_outranks_a_stale_unmodelled_row(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The lookup order itself, pinned the only way it can be.

        With the real tables disjoint no configuration can distinguish the two
        orders, so the port is simulated: riscv64 gains a definition and its
        `_UNMODELLED` row is deliberately *not* removed. Consulting
        `_UNMODELLED` first -- what this module did before -- answers
        UNIMPLEMENTED here, which is the finished port being declined by its own
        leftovers. `AARCH64` stands in for a hypothetical ``RiscV64Arch``: which
        table the dispatch reaches is the measurement, not which definition
        comes back.
        """
        key = ("riscv", 8, Endianness.LITTLE)
        assert key in kernel_config._UNMODELLED
        assert key not in kernel_config._FAMILY_ARCHS
        monkeypatched = dict(kernel_config._FAMILY_ARCHS) | {key: AARCH64}

        monkeypatch.setattr(kernel_config, "_FAMILY_ARCHS", monkeypatched)
        reading = read_kernel_config(options(RISCV64_CONFIG))

        assert reading.arch is AARCH64
        assert reading.support is ArchSupport.for_arch(AARCH64)
        assert reading.machine is None
        assert reading.note is None

    def test_a_triple_in_neither_table_stops_rather_than_answering(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The `KeyError` contract, which no real configuration can reach.

        `_UNMODELLED` is subscripted rather than `.get`, so the triple the
        partition above guarantees cannot exist stops the rung if it ever does.
        Nothing else can pin this. Both tests above read the tables and never
        execute the lookup, and `.get` *type-checks* -- `machine` is
        ``str | None`` -- so mypy accepts the weakened form and the rung
        silently starts returning a decline reading whose own note reads
        ``None is a Linux architecture this build does not model``.

        A row is removed rather than a family added, because a new family would
        need a `_FAMILIES` entry, which would widen `_reachable_triples` and
        take the partition test down with it. riscv64 is the row: it is
        `_UNMODELLED`'s and `RISCV64_CONFIG` selects exactly its triple.
        """
        key = ("riscv", 8, Endianness.LITTLE)
        assert key in kernel_config._UNMODELLED
        assert key not in kernel_config._FAMILY_ARCHS
        thinned = {
            triple: machine
            for triple, machine in kernel_config._UNMODELLED.items()
            if triple != key
        }
        assert len(thinned) == len(kernel_config._UNMODELLED) - 1

        monkeypatch.setattr(kernel_config, "_UNMODELLED", thinned)
        with pytest.raises(KeyError) as raised:
            read_kernel_config(options(RISCV64_CONFIG))

        # The key itself, not merely "a KeyError": a `KeyError` from anywhere
        # else in the call would satisfy a bare `pytest.raises`.
        assert raised.value.args == (key,)


def _config_keys_in_source() -> set[str]:
    """Every ``CONFIG_*`` literal the module's *code* names.

    Read from the AST rather than by grepping, so the many keys mentioned in
    the module's prose (``CONFIG_IKCONFIG``, ``CONFIG_PAGE_OFFSET``,
    ``CONFIG_FOO``) cannot be mistaken for keys the reader consults: comments
    are absent from an AST entirely, and no docstring is a bare key.
    """
    tree = ast.parse(Path(inspect.getfile(kernel_config)).read_text())
    pattern = re.compile(r"CONFIG_[A-Z0-9_]+")
    return {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and pattern.fullmatch(node.value)
    }


class TestTheExportedKeySetCannotDrift:
    """`ARCH_CONFIG_KEYS` is what the scanner keeps out of ~8,000 options.

    If it and the reader drift apart, the scanner discards a key the reader
    then finds missing, and the rung abstains on a config that stated the
    answer. Nothing in either module would report that, so it is checked
    mechanically here.
    """

    def test_every_key_the_reader_consults_is_exported(self) -> None:
        missing = _config_keys_in_source() - set(ARCH_CONFIG_KEYS)
        assert not missing, (
            f"{sorted(missing)} are read by kernel_config but absent from "
            "ARCH_CONFIG_KEYS, so the scanner will not carry them"
        )

    def test_no_exported_key_is_one_the_reader_never_reads(self) -> None:
        """The other direction, so the set cannot quietly accumulate keys that
        nothing acts on and misrepresent what the rung depends upon."""
        unused = set(ARCH_CONFIG_KEYS) - _config_keys_in_source()
        assert not unused, f"{sorted(unused)} are exported but never consulted"

    def test_the_set_is_not_trivially_empty(self) -> None:
        """A guard on the guard: both tests above pass against an empty set."""
        assert len(ARCH_CONFIG_KEYS) >= 8


# --- the preamble comment, which is the only line naming a kernel -----------

#: The modern preamble, as `conf_write_heading` writes it. Corrected against
#: real files: the token is ``$(ARCH)``, which a native build leaves as
#: ``x86_64`` rather than normalising to the ``x86`` of ``$(SRCARCH)``.
_MODERN_PREAMBLE = """\
#
# Automatically generated file; DO NOT EDIT.
# Linux/x86_64 7.3.0-rc1 Kernel Configuration
#
CONFIG_X86_64=y
"""

#: The 2.6-era preamble, as the Debian lenny image in the validation set would
#: carry it. The token is ``2.6.26`` and not the image's full
#: ``2.6.26-2-686`` release: ``v2.6.26``'s ``confdata.c`` looks up
#: ``KERNELVERSION``, which the top-level ``Makefile`` defines without a
#: ``$(LOCALVERSION)`` term, so this build cannot write its suffix here.
_LEGACY_PREAMBLE = """\
#
# Automatically generated make config: don't edit
# Linux kernel version: 2.6.26
# Sat Jun 11 14:39:51 2011
#
CONFIG_X86=y
"""

#: The same wording one vintage older, where the token really can be a full
#: release. ``v2.6.12``--``v2.6.15``'s ``confdata.c`` looks up
#: ``KERNELRELEASE``, seeded by ``symbol.c``'s ``sym_init`` from the
#: environment, and ``v2.6.12``'s ``Makefile`` defines it ending in
#: ``$(LOCALVERSION)``. ``v2.6.16`` switched to ``KERNELVERSION`` and closed
#: the window, so this is the only vintage the tolerated shape is real on.
_PRE_2_6_16_PREAMBLE = """\
#
# Automatically generated make config: don't edit
# Linux kernel version: 2.6.14-2-686
# Mon Nov 21 09:12:03 2005
#
CONFIG_X86=y
"""


class TestThePreambleIsTheOnlyLineNamingAKernel:
    """Every ``CONFIG_`` line describes *a* build; only the header names which.

    A memory image holds every config its page cache holds, so without this
    line a ``/boot/config-*`` for the previously installed kernel is
    indistinguishable from the running kernel's own blob.
    """

    def test_the_modern_form_yields_its_kernelversion(self) -> None:
        assert read_config_header_version(_MODERN_PREAMBLE) == "7.3.0-rc1"

    def test_the_legacy_form_yields_its_version(self) -> None:
        assert read_config_header_version(_LEGACY_PREAMBLE) == "2.6.26"

    def test_the_oldest_legacy_form_may_carry_a_full_release(self) -> None:
        """``v2.6.12``--``v2.6.15`` fed this line ``KERNELRELEASE`` rather than
        ``KERNELVERSION``, and only ``KERNELRELEASE`` ends in
        ``$(LOCALVERSION)``, so a header of that vintage -- and only that
        vintage -- may carry the suffix. Returned verbatim; reconciling the two
        shapes is the comparison's job, which is why
        `claims._config_names_another_kernel` compares on the dotted-decimal
        head rather than on the string."""
        assert read_config_header_version(_PRE_2_6_16_PREAMBLE) == "2.6.14-2-686"

    @pytest.mark.parametrize("arch_token", ["x86", "x86_64", "mips", "powerpc"])
    def test_any_arch_token_is_accepted_and_none_is_returned(
        self, arch_token: str
    ) -> None:
        """``$(ARCH)`` is not a stable architecture spelling -- the same x86-64
        kernel writes ``x86`` or ``x86_64`` depending on the build environment
        -- so it is matched and discarded rather than reported."""
        text = _MODERN_PREAMBLE.replace("x86_64 7.3.0", f"{arch_token} 7.3.0")
        assert read_config_header_version(text) == "7.3.0-rc1"

    def test_a_config_with_no_preamble_states_nothing(self) -> None:
        """The third state again: absent is not a disagreement. A caller must be
        able to tell "this config names another kernel" from "this config names
        none", and only the second may leave the blob readable."""
        assert read_config_header_version("CONFIG_X86_64=y\nCONFIG_64BIT=y\n") is None

    def test_the_generated_file_comment_alone_is_not_a_version(self) -> None:
        """The two-line preamble the existing fixtures in this file carry. It
        keeps "Automatically generated file" and drops the version line, and it
        must not be mistaken for a header."""
        text = "#\n# Automatically generated file; DO NOT EDIT.\n#\nCONFIG_X86=y\n"
        assert read_config_header_version(text) is None

    def test_a_matching_comment_below_the_preamble_window_is_not_read(self) -> None:
        """Bounded to the first lines, because a real config holds ten thousand
        below them and any one could be a page-cached fragment of something
        else. Same line, once inside the window and once outside it."""
        line = "# Linux/x86_64 9.9.9 Kernel Configuration\n"
        assert read_config_header_version("CONFIG_X86=y\n" + line) == "9.9.9"
        assert read_config_header_version("CONFIG_X86=y\n" * 40 + line) is None

    def test_the_first_of_two_headers_wins(self) -> None:
        """A blob served short can splice a second preamble in below the first.
        The kernel writes its own at the top, so the top one is the config's."""
        text = _MODERN_PREAMBLE + "# Linux/x86_64 1.2.3 Kernel Configuration\n"
        assert read_config_header_version(text) == "7.3.0-rc1"


# The two IA-32 configurations, spelled the way a real build writes them:
# ``CONFIG_X86_PAE`` is guarded by ``depends on X86_32``, so a 32-bit build
# always writes one of the two forms and every other build omits it entirely.
I386_PAE_CONFIG = """\
CONFIG_X86_32=y
CONFIG_X86=y
# CONFIG_64BIT is not set
CONFIG_X86_PAE=y
"""

I386_NON_PAE_CONFIG = """\
CONFIG_X86_32=y
CONFIG_X86=y
# CONFIG_64BIT is not set
# CONFIG_X86_PAE is not set
"""


class TestTheConfigIsTheStrongestWitnessToPae:
    """``CONFIG_X86_PAE`` read from the build, not inferred from a name.

    This is the rung that sees the option itself. Every other route to the fact
    is an inference from a string -- the Debian flavour token ``-686-pae``,
    which only Debian spells and which the banner rung publishes at MODERATE --
    or is no route at all, since ``uname -m`` cannot carry it. PAE is the one
    configuration on x86-32 that decides whether
    `arch.x86_32.X86_32Arch.paging_format` can describe the page tables at all,
    so a build that sets it must bind the instance that declines.
    """

    def test_a_pae_build_yields_the_pae_instance(self) -> None:
        reading = read_kernel_config(parse_config_options(I386_PAE_CONFIG))
        assert reading.pae is True
        assert reading.configured_arch is X86_32_PAE

    def test_the_family_tables_still_name_the_registry_singleton(self) -> None:
        """`arch` is compared between rungs by identity, so the fact travels
        beside it rather than in it."""
        reading = read_kernel_config(parse_config_options(I386_PAE_CONFIG))
        assert reading.arch is X86_32

    def test_the_configured_instance_declines_the_page_table_walk(self) -> None:
        arch = read_kernel_config(parse_config_options(I386_PAE_CONFIG)).configured_arch
        assert arch is not None
        assert arch.paging_format() is None
        assert Capability.PAGE_TABLE_WALK in arch.capability_gaps()

    def test_the_unset_comment_is_read_as_a_positive_non_pae_answer(self) -> None:
        """The property this whole file rests on, applied to a second option:
        ``# CONFIG_X86_PAE is not set`` is a statement, and a parser that kept
        only ``=``-bearing lines would lose it."""
        reading = read_kernel_config(parse_config_options(I386_NON_PAE_CONFIG))
        assert reading.pae is False
        assert reading.configured_arch is X86_32

    def test_absence_is_not_read_as_either_answer(self) -> None:
        """The third Kconfig state. Both corpus i386 images are non-PAE, so
        None binds the same instance False does -- but it is a different
        finding, and `arch.evidence.ArchVerdict.pae` ranks the rungs that
        *stated* something above the ones that did not."""
        reading = read_kernel_config(parse_config_options(I386_CONFIG))
        assert reading.pae is None
        assert reading.configured_arch is X86_32

    @pytest.mark.parametrize(
        "text", [X86_64_CONFIG, AARCH64_CONFIG, ARM32BE_CONFIG, MIPS32_CONFIG]
    )
    def test_every_other_family_is_untouched(self, text: str) -> None:
        """``depends on X86_32`` means the symbol is invisible everywhere else,
        so these read None and pass their architecture through by identity."""
        reading = read_kernel_config(parse_config_options(text))
        assert reading.pae is None
        assert reading.configured_arch is reading.arch

    def test_a_refusal_configures_nothing(self) -> None:
        """A config naming two families at once is corruption, and a reading
        that binds no architecture has none to configure."""
        options = parse_config_options(I386_PAE_CONFIG + "CONFIG_ARM64=y\n")
        reading = read_kernel_config(options)
        assert reading.arch is None
        assert reading.configured_arch is None

    def test_the_option_reaches_the_evidence(self) -> None:
        """It is in `ARCH_CONFIG_KEYS`, which is both what the scanner keeps out
        of ten thousand options and what the evidence fragments are built from,
        so the reading is auditable rather than asserted."""
        reading = read_kernel_config(parse_config_options(I386_PAE_CONFIG))
        assert "CONFIG_X86_PAE=y" in reading.evidence

    def test_the_scanner_carries_the_option(self) -> None:
        """The drift guard above proves the key set matches the reader; this
        names the specific key, because the whole chain fails silently if the
        scanner drops it -- the rung would then abstain on a build that stated
        the answer."""
        assert "CONFIG_X86_PAE" in ARCH_CONFIG_KEYS
