"""Pins of how an ELF ``e_machine`` and a ``uname -m`` token name an architecture.

Both tables were generated from the hand-written matchers (``_arch_from_elf_header``
and ``read_machine``) *before* those matchers were rewritten to read each
`ArchDefinition`'s declared identity data, so they are the behaviour the data must
reproduce row for row -- including the ``e_machine`` rows that ignore the container's
class or byte order, and which tokens carry a supplied PAE reading.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.base import ArchDefinition, Endianness
from pakunoda.arch.detection import detect_arch_from_dump_header
from pakunoda.arch.evidence import ArchSupport
from pakunoda.arch.machine import KNOWN_UNMODELLED_MACHINES, read_machine
from pakunoda.arch.mips import MIPS64Arch
from pakunoda.arch.registry import (
    _REGISTRY,
    AARCH64,
    ARM32,
    ARM32BE,
    MIPS32,
    MIPS32BE,
    MIPS64,
    MIPS64BE,
    X86_32,
    X86_64,
    get_arch,
    list_archs,
    registered_archs,
)

if TYPE_CHECKING:
    from pathlib import Path


#: Symbolic notes, expanded by `_expected_note` with the normalised token.
_EMPTY = "empty"
_UNKNOWN = "unknown"
_UNMODELLED = "unmodelled"
_MIPS_ABSTAINS = "mips"

#: ``(e_machine, EI_CLASS, EI_DATA, expected)``.
ELF_CASES: list[tuple[int, int, int, ArchDefinition | None]] = [
    (0, 0, 0, None),
    (0, 0, 1, None),
    (0, 0, 2, None),
    (0, 1, 0, None),
    (0, 1, 1, None),
    (0, 1, 2, None),
    (0, 2, 0, None),
    (0, 2, 1, None),
    (0, 2, 2, None),
    (3, 0, 0, X86_32),
    (3, 0, 1, X86_32),
    (3, 0, 2, X86_32),
    (3, 1, 0, X86_32),
    (3, 1, 1, X86_32),
    (3, 1, 2, X86_32),
    (3, 2, 0, X86_32),
    (3, 2, 1, X86_32),
    (3, 2, 2, X86_32),
    (8, 0, 0, MIPS32),
    (8, 0, 1, MIPS32),
    (8, 0, 2, MIPS32BE),
    (8, 1, 0, MIPS32),
    (8, 1, 1, MIPS32),
    (8, 1, 2, MIPS32BE),
    (8, 2, 0, MIPS64),
    (8, 2, 1, MIPS64),
    (8, 2, 2, MIPS64BE),
    (20, 0, 0, None),
    (20, 0, 1, None),
    (20, 0, 2, None),
    (20, 1, 0, None),
    (20, 1, 1, None),
    (20, 1, 2, None),
    (20, 2, 0, None),
    (20, 2, 1, None),
    (20, 2, 2, None),
    (40, 0, 0, ARM32),
    (40, 0, 1, ARM32),
    (40, 0, 2, ARM32BE),
    (40, 1, 0, ARM32),
    (40, 1, 1, ARM32),
    (40, 1, 2, ARM32BE),
    (40, 2, 0, ARM32),
    (40, 2, 1, ARM32),
    (40, 2, 2, ARM32BE),
    (50, 0, 0, None),
    (50, 0, 1, None),
    (50, 0, 2, None),
    (50, 1, 0, None),
    (50, 1, 1, None),
    (50, 1, 2, None),
    (50, 2, 0, None),
    (50, 2, 1, None),
    (50, 2, 2, None),
    (62, 0, 0, X86_64),
    (62, 0, 1, X86_64),
    (62, 0, 2, X86_64),
    (62, 1, 0, X86_64),
    (62, 1, 1, X86_64),
    (62, 1, 2, X86_64),
    (62, 2, 0, X86_64),
    (62, 2, 1, X86_64),
    (62, 2, 2, X86_64),
    (183, 0, 0, AARCH64),
    (183, 0, 1, AARCH64),
    (183, 0, 2, AARCH64),
    (183, 1, 0, AARCH64),
    (183, 1, 1, AARCH64),
    (183, 1, 2, AARCH64),
    (183, 2, 0, AARCH64),
    (183, 2, 1, AARCH64),
    (183, 2, 2, AARCH64),
    (243, 0, 0, None),
    (243, 0, 1, None),
    (243, 0, 2, None),
    (243, 1, 0, None),
    (243, 1, 1, None),
    (243, 1, 2, None),
    (243, 2, 0, None),
    (243, 2, 1, None),
    (243, 2, 2, None),
    (999, 0, 0, None),
    (999, 0, 1, None),
    (999, 0, 2, None),
    (999, 1, 0, None),
    (999, 1, 1, None),
    (999, 1, 2, None),
    (999, 2, 0, None),
    (999, 2, 1, None),
    (999, 2, 2, None),
]

#: ``(token, arch, support, endianness, pointer_size, note, carries_pae)``.
MACHINE_CASES: list[
    tuple[str, ArchDefinition | None, ArchSupport, Endianness | None, int | None, str | None, bool]
] = [
    ("", None, ArchSupport.UNKNOWN, None, None, _EMPTY, False),
    ("  X86_64 \n", X86_64, ArchSupport.COMPLETE, Endianness.LITTLE, 8, None, True),
    ("ARMV7B", ARM32BE, ArchSupport.PARTIAL, Endianness.BIG, 4, None, False),
    ("I686\x00\x00", X86_32, ArchSupport.COMPLETE, Endianness.LITTLE, 4, None, True),
    ("MIPS64\x00", None, ArchSupport.UNKNOWN, None, 8, _MIPS_ABSTAINS, False),
    ("Mips", None, ArchSupport.UNKNOWN, None, 4, _MIPS_ABSTAINS, False),
    ("aarch64", AARCH64, ArchSupport.COMPLETE, Endianness.LITTLE, 8, None, True),
    ("aarch64_be", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("alpha", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("amd64", X86_64, ArchSupport.COMPLETE, Endianness.LITTLE, 8, None, True),
    ("arc", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("arm", ARM32, ArchSupport.PARTIAL, Endianness.LITTLE, 4, None, True),
    ("arm32", ARM32, ArchSupport.PARTIAL, Endianness.LITTLE, 4, None, True),
    ("arm32be", ARM32BE, ArchSupport.PARTIAL, Endianness.BIG, 4, None, True),
    ("arm64", AARCH64, ArchSupport.COMPLETE, Endianness.LITTLE, 8, None, True),
    ("armb", ARM32BE, ArchSupport.PARTIAL, Endianness.BIG, 4, None, False),
    ("armbe", ARM32BE, ArchSupport.PARTIAL, Endianness.BIG, 4, None, True),
    ("armeb", ARM32BE, ArchSupport.PARTIAL, Endianness.BIG, 4, None, True),
    ("armhf", ARM32, ArchSupport.PARTIAL, Endianness.LITTLE, 4, None, True),
    ("arml", ARM32, ArchSupport.PARTIAL, Endianness.LITTLE, 4, None, False),
    ("armv5tejb", ARM32BE, ArchSupport.PARTIAL, Endianness.BIG, 4, None, False),
    ("armv5tejl", ARM32, ArchSupport.PARTIAL, Endianness.LITTLE, 4, None, False),
    ("armv6l", ARM32, ArchSupport.PARTIAL, Endianness.LITTLE, 4, None, False),
    ("armv7", ARM32, ArchSupport.PARTIAL, Endianness.LITTLE, 4, None, True),
    ("armv7b", ARM32BE, ArchSupport.PARTIAL, Endianness.BIG, 4, None, False),
    ("armv7l", ARM32, ArchSupport.PARTIAL, Endianness.LITTLE, 4, None, False),
    ("armv7lx", None, ArchSupport.UNKNOWN, None, None, _UNKNOWN, False),
    ("armv8l", ARM32, ArchSupport.PARTIAL, Endianness.LITTLE, 4, None, False),
    ("armvl", None, ArchSupport.UNKNOWN, None, None, _UNKNOWN, False),
    ("hppa", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("i386", X86_32, ArchSupport.COMPLETE, Endianness.LITTLE, 4, None, True),
    ("i486", X86_32, ArchSupport.COMPLETE, Endianness.LITTLE, 4, None, True),
    ("i586", X86_32, ArchSupport.COMPLETE, Endianness.LITTLE, 4, None, True),
    ("i686", X86_32, ArchSupport.COMPLETE, Endianness.LITTLE, 4, None, True),
    ("ia64", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("loongarch64", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("m68k", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("microblaze", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("mips", None, ArchSupport.UNKNOWN, None, 4, _MIPS_ABSTAINS, False),
    ("mips32", MIPS32, ArchSupport.PARTIAL, Endianness.LITTLE, 4, None, True),
    ("mips32be", MIPS32BE, ArchSupport.PARTIAL, Endianness.BIG, 4, None, True),
    ("mips64", None, ArchSupport.UNKNOWN, None, 8, _MIPS_ABSTAINS, False),
    ("mips64be", MIPS64BE, ArchSupport.PARTIAL, Endianness.BIG, 8, None, True),
    ("mips64el", MIPS64, ArchSupport.PARTIAL, Endianness.LITTLE, 8, None, True),
    ("mipsbe", MIPS32BE, ArchSupport.PARTIAL, Endianness.BIG, 4, None, True),
    ("mipsel", MIPS32, ArchSupport.PARTIAL, Endianness.LITTLE, 4, None, True),
    ("nios2", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("openrisc", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("parisc", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("parisc64", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("powerpc", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("powerpc64", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("powerpc64le", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("ppc", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("ppc64", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("ppc64le", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("riscv", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("riscv32", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("riscv64", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("s390", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("s390x", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("sh", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("sh4", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("sh4a", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("sparc", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("sparc64", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
    ("wat", None, ArchSupport.UNKNOWN, None, None, _UNKNOWN, False),
    ("x86", X86_32, ArchSupport.COMPLETE, Endianness.LITTLE, 4, None, True),
    ("x86-64", None, ArchSupport.UNKNOWN, None, None, _UNKNOWN, False),
    ("x86_32", X86_32, ArchSupport.COMPLETE, Endianness.LITTLE, 4, None, True),
    ("x86_64", X86_64, ArchSupport.COMPLETE, Endianness.LITTLE, 8, None, True),
    ("xtensa", None, ArchSupport.UNIMPLEMENTED, None, None, _UNMODELLED, False),
]


def _expected_note(kind: str | None, token: str) -> str | None:
    """The verbatim note `read_machine` gave for *token* when these rows were pinned."""
    machine = token.replace("\x00", "").strip().lower()
    return {
        None: None,
        _EMPTY: "empty machine field",
        _UNKNOWN: f"{machine!r} does not name a known architecture",
        _UNMODELLED: f"{machine!r} is a Linux architecture this build does not model",
        _MIPS_ABSTAINS: (
            f"{machine!r} names the MIPS family and pointer width but not the byte order, "
            "which UTS_MACHINE never carries; endianness must come from another rung"
        ),
    }[kind]


def _elf_header(ei_class: int, ei_data: int, e_machine: int) -> bytes:
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4] = ei_class
    header[5] = ei_data
    header[18:20] = e_machine.to_bytes(2, "big" if ei_data == 2 else "little")
    return bytes(header)


@pytest.mark.parametrize(("e_machine", "ei_class", "ei_data", "expected"), ELF_CASES)
def test_elf_header_names_the_pinned_arch(
    tmp_path: Path,
    e_machine: int,
    ei_class: int,
    ei_data: int,
    expected: ArchDefinition | None,
) -> None:
    path = tmp_path / "header.bin"
    path.write_bytes(_elf_header(ei_class, ei_data, e_machine))
    assert detect_arch_from_dump_header(path) is expected


@pytest.mark.parametrize(
    ("token", "arch", "support", "endianness", "pointer_size", "note", "carries_pae"),
    MACHINE_CASES,
)
def test_machine_token_reads_as_pinned(
    token: str,
    arch: ArchDefinition | None,
    support: ArchSupport,
    endianness: Endianness | None,
    pointer_size: int | None,
    note: str | None,
    carries_pae: bool,
) -> None:
    reading = read_machine(token)
    assert reading.arch is arch
    assert reading.support is support
    assert reading.endianness is endianness
    assert reading.pointer_size == pointer_size
    assert reading.note == _expected_note(note, token)
    assert reading.pae is None
    assert (read_machine(token, pae=True).pae is True) is carries_pae
    assert read_machine(token, pae=False).pae is (False if carries_pae else None)


class TestDeclaredIdentityData:
    """The invariants the data must keep for the generic matchers to stay exact."""

    def test_registered_archs_lists_each_definition_once(self) -> None:
        archs = registered_archs()
        assert len({id(arch) for arch in archs}) == len(archs)
        assert {id(arch) for arch in archs} == {id(get_arch(name)) for name in list_archs()}

    def test_no_two_ports_share_an_elf_machine_width_and_byte_order(self) -> None:
        keys = [
            (e_machine, arch.pointer_size, arch.endianness)
            for arch in registered_archs()
            for e_machine in arch.elf_machines
        ]
        assert len(keys) == len(set(keys))

    def test_image_header_magics_fit_the_header_read(self) -> None:
        for arch in registered_archs():
            for offset, magic in arch.image_header_magics:
                assert magic and offset + len(magic) <= 64, arch.name

    def test_a_shared_uname_token_differs_only_in_byte_order(self) -> None:
        """What `_read_byte_order_silent`'s width and note rely on."""
        for token in {t for arch in registered_archs() for t in arch.uname_machines}:
            sharing = [arch for arch in registered_archs() if token in arch.uname_machines]
            if len(sharing) == 1:
                continue
            assert len({arch.pointer_size for arch in sharing}) == 1, token
            assert len({arch.endianness for arch in sharing}) == len(sharing), token
            assert len({arch.uname_family for arch in sharing}) == 1, token
            assert sharing[0].uname_family, token

    def test_patterns_are_disjoint_from_declared_tokens(self) -> None:
        """Exact tokens are tried first; disjointness makes that order immaterial."""
        tokens = {t for arch in registered_archs() for t in arch.uname_machines}
        for arch in registered_archs():
            pattern = arch.uname_machine_pattern
            if pattern is not None:
                assert not [t for t in tokens if pattern.fullmatch(t)], arch.name

    def test_a_pattern_never_contradicts_the_registry(self) -> None:
        for arch in registered_archs():
            pattern = arch.uname_machine_pattern
            if pattern is None:
                continue
            for name in _REGISTRY:
                if pattern.fullmatch(name):
                    assert get_arch(name) is arch, name

    def test_no_declared_token_is_an_unmodelled_port(self) -> None:
        for arch in registered_archs():
            assert not arch.uname_machines & KNOWN_UNMODELLED_MACHINES, arch.name
            pattern = arch.uname_machine_pattern
            if pattern is not None:
                assert not [m for m in KNOWN_UNMODELLED_MACHINES if pattern.fullmatch(m)]


class TestImageMagicFallback:
    def test_an_unknown_elf_machine_falls_through_to_the_image_magic(self, tmp_path: Path) -> None:
        header = bytearray(_elf_header(2, 1, 999))
        header[56:60] = b"ARM\x64"
        path = tmp_path / "header.bin"
        path.write_bytes(bytes(header))
        assert detect_arch_from_dump_header(path) is AARCH64

    def test_a_known_elf_machine_wins_over_the_image_magic(self, tmp_path: Path) -> None:
        header = bytearray(_elf_header(2, 1, 62))
        header[56:60] = b"ARM\x64"
        path = tmp_path / "header.bin"
        path.write_bytes(bytes(header))
        assert detect_arch_from_dump_header(path) is X86_64


class _DeclaredOnlyArch(MIPS64Arch):
    """A port known only through its declared data, never named in the matchers."""

    elf_machines = (0x7FFE,)
    image_header_magics = ((8, b"NEWPORT!"),)
    uname_machines = frozenset({"newport64"})

    @property
    def name(self) -> str:
        return "newport64"


class TestANewPortNeedsNoMatcherEdit:
    """Registering a definition is all detection needs: the CLAUDE.md invariant."""

    @pytest.fixture
    def newport(self, monkeypatch: pytest.MonkeyPatch) -> ArchDefinition:
        arch = _DeclaredOnlyArch()
        monkeypatch.setitem(_REGISTRY, "newport64", arch)
        return arch

    def test_elf_machine(self, tmp_path: Path, newport: ArchDefinition) -> None:
        path = tmp_path / "header.bin"
        path.write_bytes(_elf_header(2, 1, 0x7FFE))
        assert detect_arch_from_dump_header(path) is newport

    def test_image_magic(self, tmp_path: Path, newport: ArchDefinition) -> None:
        header = bytearray(64)
        header[8:16] = b"NEWPORT!"
        path = tmp_path / "header.bin"
        path.write_bytes(bytes(header))
        assert detect_arch_from_dump_header(path) is newport

    def test_uname_token(self, newport: ArchDefinition) -> None:
        assert read_machine("newport64").arch is newport
