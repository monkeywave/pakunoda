"""Pins of the per-port lookup tables before they became derived from port data.

Generated from the hand-written tables in `arch.kernel_config` (``_FAMILY_ARCHS``,
``_UNMODELLED``), `arch.detection` (``RELEASE_FLAVOUR_ARCHITECTURES``) and
`arch.registry` (``_REGISTRY``) *before* those tables were rebuilt from each
`ArchDefinition`'s declared class data, so they are the behaviour the data must
reproduce entry for entry -- including the registry's insertion order, which is
the order `registered_archs` reports. The classes after the pins test the derivation.
"""

from __future__ import annotations

import itertools

import pytest

from pakunoda.arch.base import ArchDefinition, Endianness
from pakunoda.arch.detection import (
    _X86_32_FLAVOUR_FAMILIES,
    RELEASE_FLAVOUR_ARCHITECTURES,
    _release_flavour_arch,
    _release_flavour_table,
)
from pakunoda.arch.evidence import ArchSupport
from pakunoda.arch.kernel_config import (
    _FAMILIES,
    _FAMILY_ARCHS,
    _UNMODELLED,
    _complete_reading,
    _family_arch_table,
    read_kernel_config,
)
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
    _spellings,
    canonical_arch_name,
    get_arch,
    list_archs,
    registered_archs,
)
from pakunoda.arch.x86_32 import X86_32Arch

_LE, _BE = Endianness.LITTLE, Endianness.BIG

#: ``(family, pointer_size, endianness)`` -> definition, unmodelled ``uname -m``, or KeyError.
KCONFIG_CASES: list[tuple[str, int, Endianness, ArchDefinition | str | None]] = [
    ("arm64", 4, _LE, None),
    ("arm64", 4, _BE, None),
    ("arm64", 8, _LE, AARCH64),
    ("arm64", 8, _BE, "aarch64_be"),
    ("arm", 4, _LE, ARM32),
    ("arm", 4, _BE, ARM32BE),
    ("arm", 8, _LE, None),
    ("arm", 8, _BE, None),
    ("x86", 4, _LE, X86_32),
    ("x86", 4, _BE, None),
    ("x86", 8, _LE, X86_64),
    ("x86", 8, _BE, None),
    ("mips", 4, _LE, MIPS32),
    ("mips", 4, _BE, MIPS32BE),
    ("mips", 8, _LE, MIPS64),
    ("mips", 8, _BE, MIPS64BE),
    ("riscv", 4, _LE, "riscv32"),
    ("riscv", 4, _BE, None),
    ("riscv", 8, _LE, "riscv64"),
    ("riscv", 8, _BE, None),
]

#: Every (family, width, order) a real ``.config`` can state, as options.
KCONFIG_OPTION_CASES: list[tuple[dict[str, str], ArchDefinition | str]] = [
    ({"CONFIG_ARM64": "y", "CONFIG_CPU_BIG_ENDIAN": "n"}, AARCH64),
    ({"CONFIG_ARM64": "y", "CONFIG_CPU_BIG_ENDIAN": "y"}, "aarch64_be"),
    ({"CONFIG_ARM": "y", "CONFIG_CPU_BIG_ENDIAN": "n"}, ARM32),
    ({"CONFIG_ARM": "y", "CONFIG_CPU_BIG_ENDIAN": "y"}, ARM32BE),
    ({"CONFIG_X86": "y", "CONFIG_64BIT": "y"}, X86_64),
    ({"CONFIG_X86": "y", "CONFIG_64BIT": "n"}, X86_32),
    ({"CONFIG_X86_64": "y"}, X86_64),
    ({"CONFIG_X86_32": "y"}, X86_32),
    ({"CONFIG_MIPS": "y", "CONFIG_32BIT": "y", "CONFIG_CPU_BIG_ENDIAN": "n"}, MIPS32),
    ({"CONFIG_MIPS": "y", "CONFIG_32BIT": "y", "CONFIG_CPU_BIG_ENDIAN": "y"}, MIPS32BE),
    ({"CONFIG_MIPS": "y", "CONFIG_64BIT": "y", "CONFIG_CPU_BIG_ENDIAN": "n"}, MIPS64),
    ({"CONFIG_MIPS": "y", "CONFIG_64BIT": "y", "CONFIG_CPU_BIG_ENDIAN": "y"}, MIPS64BE),
    ({"CONFIG_RISCV": "y", "CONFIG_64BIT": "y"}, "riscv64"),
    ({"CONFIG_RISCV": "y", "CONFIG_64BIT": "n"}, "riscv32"),
]

#: The release-flavour table, as it was written by hand.
RELEASE_FLAVOURS: dict[str, ArchDefinition] = {
    "386": X86_32,
    "486": X86_32,
    "586": X86_32,
    "686": X86_32,
    "amd64": X86_64,
    "arm64": AARCH64,
}

#: The registry, in its original insertion order.
REGISTRY_SPELLINGS: list[tuple[str, ArchDefinition]] = [
    ("x86_64", X86_64),
    ("amd64", X86_64),
    ("x86_32", X86_32),
    ("i386", X86_32),
    ("i686", X86_32),
    ("x86", X86_32),
    ("aarch64", AARCH64),
    ("arm64", AARCH64),
    ("arm32", ARM32),
    ("arm", ARM32),
    ("armhf", ARM32),
    ("armv7", ARM32),
    ("armv7l", ARM32),
    ("arm32be", ARM32BE),
    ("armbe", ARM32BE),
    ("armeb", ARM32BE),
    ("mips32", MIPS32),
    ("mipsel", MIPS32),
    ("mips", MIPS32),
    ("mips32be", MIPS32BE),
    ("mipsbe", MIPS32BE),
    ("mips64", MIPS64),
    ("mips64el", MIPS64),
    ("mips64be", MIPS64BE),
]

_FAMILY_BY_NAME = {family.name: family for family in _FAMILIES}


class TestKernelConfigResolution:
    def test_every_triple_is_pinned(self) -> None:
        pinned = {(f, s, o) for f, s, o, _ in KCONFIG_CASES}
        assert pinned == set(itertools.product(_FAMILY_BY_NAME, (4, 8), (_LE, _BE)))

    @pytest.mark.parametrize(("family", "size", "order", "expected"), KCONFIG_CASES)
    def test_triple(
        self, family: str, size: int, order: Endianness, expected: ArchDefinition | str | None
    ) -> None:
        if expected is None:
            with pytest.raises(KeyError):
                _complete_reading({}, _FAMILY_BY_NAME[family], size, order, ())
            return
        reading = _complete_reading({}, _FAMILY_BY_NAME[family], size, order, ())
        if isinstance(expected, str):
            assert (reading.arch, reading.machine) == (None, expected)
            assert reading.support is ArchSupport.UNIMPLEMENTED
        else:
            assert reading.arch is expected
            assert reading.machine is None
            assert reading.support is ArchSupport.for_arch(expected)
        assert (reading.family, reading.pointer_size, reading.endianness) == (family, size, order)

    @pytest.mark.parametrize(("options", "expected"), KCONFIG_OPTION_CASES)
    def test_config(self, options: dict[str, str], expected: ArchDefinition | str) -> None:
        reading = read_kernel_config(options)
        if isinstance(expected, str):
            assert (reading.arch, reading.machine) == (None, expected)
        else:
            assert reading.arch is expected


class TestReleaseFlavours:
    def test_table(self) -> None:
        assert dict(RELEASE_FLAVOUR_ARCHITECTURES) == RELEASE_FLAVOURS
        for key, arch in RELEASE_FLAVOURS.items():
            assert RELEASE_FLAVOUR_ARCHITECTURES[key] is arch

    @pytest.mark.parametrize(
        ("release", "expected"),
        [
            ("2.6.26-2-686", X86_32),
            ("6.1.0-50-686-pae", X86_32),
            ("4.19.0-12-486", X86_32),
            ("6.1.0-28-amd64", X86_64),
            ("6.1.0-44-cloud-arm64", AARCH64),
            ("4.4.0-686-generic", None),
            ("5.10.0-armmp-lpae", None),
            ("6.14.0-37-generic", None),
        ],
    )
    def test_release(self, release: str, expected: ArchDefinition | None) -> None:
        assert _release_flavour_arch(release) is expected


class TestRegistrySpellings:
    def test_registry_in_order(self) -> None:
        assert [(k, id(v)) for k, v in _REGISTRY.items()] == [
            (k, id(v)) for k, v in REGISTRY_SPELLINGS
        ]

    @pytest.mark.parametrize(("spelling", "expected"), REGISTRY_SPELLINGS)
    def test_get_arch(self, spelling: str, expected: ArchDefinition) -> None:
        assert get_arch(spelling) is expected
        assert get_arch(spelling.upper()) is expected
        assert canonical_arch_name(spelling) == expected.name

    @pytest.mark.parametrize("spelling", ["", "i486", "riscv64", "ppc64le", "x86-64", "aarch64_be"])
    def test_unknown(self, spelling: str) -> None:
        assert get_arch(spelling) is None

    def test_registered_archs_order(self) -> None:
        assert registered_archs() == (
            X86_64,
            X86_32,
            AARCH64,
            ARM32,
            ARM32BE,
            MIPS32,
            MIPS32BE,
            MIPS64,
            MIPS64BE,
        )

    def test_list_archs(self) -> None:
        assert list_archs() == sorted(
            [
                "x86_64",
                "x86_32",
                "aarch64",
                "arm32",
                "arm32be",
                "mips32",
                "mips32be",
                "mips64",
                "mips64be",
            ]
        )


class _RiscV64Arch(MIPS64Arch):
    """A stand-in port that declares only data, to show the derived tables pick it up."""

    name_aliases = ("rv64",)
    kconfig_family = "riscv"
    release_flavours = ("riscv64",)

    @property
    def name(self) -> str:
        return "riscv64"


class TestTablesAreDerivedFromPortData:
    """The tables are rebuilt from `ArchDefinition` class data; collisions are refused."""

    def test_x86_32_flavours_match_the_debian_families(self) -> None:
        assert frozenset(X86_32Arch.release_flavours) == _X86_32_FLAVOUR_FAMILIES

    def test_unmodelled_rows_are_disjoint_from_ports(self) -> None:
        assert not set(_UNMODELLED) & set(_FAMILY_ARCHS)

    def test_a_new_port_needs_only_data(self, monkeypatch: pytest.MonkeyPatch) -> None:
        arch = _RiscV64Arch()
        monkeypatch.setitem(_REGISTRY, arch.name, arch)
        assert _family_arch_table()[("riscv", 8, _LE)] is arch
        assert _release_flavour_table()["riscv64"] is arch
        assert _spellings((*registered_archs(),))["rv64"] is arch

    def test_a_shared_spelling_is_refused(self) -> None:
        with pytest.raises(ValueError, match="'x86_64' is taken"):
            _spellings((X86_64, X86_64))

    def test_an_upper_case_spelling_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_RiscV64Arch, "name_aliases", ("RV64",))
        with pytest.raises(ValueError, match="RV64"):
            _spellings((_RiscV64Arch(),))

    def test_a_shared_release_flavour_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_RiscV64Arch, "release_flavours", ("amd64",))
        monkeypatch.setitem(_REGISTRY, "riscv64", _RiscV64Arch())
        with pytest.raises(ValueError, match="amd64"):
            _release_flavour_table()

    def test_a_shared_kconfig_triple_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_RiscV64Arch, "kconfig_family", "mips")
        monkeypatch.setitem(_REGISTRY, "riscv64", _RiscV64Arch())
        with pytest.raises(ValueError, match="mips"):
            _family_arch_table()


class TestRegisteredArchs:
    def test_each_port_once_in_first_registration_order(self) -> None:
        ports = registered_archs()
        assert len({id(arch) for arch in ports}) == len(ports)
        assert [arch.name for arch in ports] == list(
            dict.fromkeys(arch.name for arch in _REGISTRY.values())
        )

    def test_a_registry_write_is_reflected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        before = registered_archs()
        arch = _RiscV64Arch()
        monkeypatch.setitem(_REGISTRY, arch.name, arch)
        assert registered_archs() == (*before, arch)
        monkeypatch.undo()
        assert registered_archs() == before
