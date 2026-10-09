"""Tests for symbol-namespace strings inside ``__ksymtab_strings``.

From 5.4 (``EXPORT_SYMBOL_NS``) the three-field ``struct kernel_symbol`` points
its third PREL32 field at a namespace string emitted into the same section as
the names. Most namespaces are identifiers, but a module-scoped one is spelled
``module:kvm``, and before the colon was a token byte the blob regex stopped at
the first such string: on ubuntu-24.04 6.8.0-106 (x86_64 and arm64) the carve
then named 54 exports instead of ~15,000.

The fixture puts the namespace strings right after the anchors, so that the
anchor-bearing piece of a blob cut at the colon is too small to be selected (and
its entries short of ``_MIN_RUN`` besides) and the carve declines outright. The properties
pinned are that the blob now spans the colon, that every export after it is
named on both architectures, that the namespace field is never read as a name,
and that a name field aimed at a namespace string names nothing.
"""

from __future__ import annotations

import re
import struct
from typing import TYPE_CHECKING

import pytest

import pakunoda.recovery.ksymtab as ksymtab
from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.recovery.ksymtab import (
    _MIN_ANCHORS,
    _MIN_RUN,
    _MIN_TOKENS,
    KSYMTAB_NO_STRINGS_WARNING,
    LAYOUT_PREL32_V3,
    KsymtabFacts,
    _is_token,
    carve_ksymtab,
)
from tests.conftest import image_va_floor

if TYPE_CHECKING:
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

_TABLE_PHYS = 0x4_0000
_STRINGS_PHYS = 0x8_0000
_DUMP_SIZE = 0x10_0000
_ENTRY_SIZE = 12  # LAYOUT_PREL32_V3

_ARCHES = [X86_64Arch(), AArch64Arch()]
_ARCH_IDS = ["x86_64", "aarch64"]

_ANCHORS = ["jiffies", "printk", "system_wq", "module_layout"]
#: The two shapes a namespace takes: the module-scoped one carrying the colon,
#: and an ordinary identifier namespace for contrast.
_NAMESPACES = ["module:kvm", "CXL"]
#: Exports laid down before the namespaces, kept short of ``_MIN_RUN`` together
#: with the anchors so that a blob cut at the colon cannot carry a table.
_NAMES_BEFORE = 2
_N_NAMES = 64

#: The pre-fix blob regex, colon-less, to show the fixture reproduces the bug.
_COLONLESS_BLOB_RE = re.compile(rb"(?:[A-Za-z0-9_.]+\x00)+")


def _strings() -> tuple[bytes, dict[str, int], list[str]]:
    """The blob, each token's physical start, and the export names in order."""
    names = _ANCHORS + [f"exported_sym_{i}" for i in range(_N_NAMES)]
    split = len(_ANCHORS) + _NAMES_BEFORE
    assert split < _MIN_RUN, "the fixture must fall short of the floor when cut"
    tokens = names[:split] + _NAMESPACES + names[split:]
    data = bytearray(b"\x00")
    starts: dict[str, int] = {}
    for token in tokens:
        starts[token] = _STRINGS_PHYS + len(data)
        data += token.encode("ascii") + b"\x00"
    return bytes(data), starts, names


def _namespace_for(index: int) -> str | None:
    """Which namespace entry *index* is exported into, None for the global one."""
    return (_NAMESPACES + [None])[index % 3]


def _build(
    arch: ArchDefinition, *, name_at_namespace: int | None = None
) -> tuple[dict[int, bytes], int, dict[str, int]]:
    """A PREL32 v3 table over the namespace-bearing blob, plus the expected names.

    *name_at_namespace* aims that entry's *name* field at ``module:kvm``, the
    one way a namespace string could be mistaken for an export name.
    """
    floor = image_va_floor(arch)
    delta = floor - _TABLE_PHYS
    blob, starts, names = _strings()
    table = bytearray()
    expected: dict[str, int] = {}
    for i, name in enumerate(names):
        entry_phys = _TABLE_PHYS + i * _ENTRY_SIZE
        value_va = floor + (i + 1) * 0x1000
        name_phys = starts[_NAMESPACES[0] if i == name_at_namespace else name]
        namespace = _namespace_for(i)
        ns_off = 0 if namespace is None else starts[namespace] - (entry_phys + 8)
        table += struct.pack(
            "<iii",
            (value_va - delta) - entry_phys,
            name_phys - (entry_phys + 4),
            ns_off,
        )
        if i != name_at_namespace:
            expected[name] = value_va
    return {_STRINGS_PHYS: blob, _TABLE_PHYS: bytes(table)}, delta, expected


def _carve(
    tmp_path: Path, patches: dict[int, bytes], arch: ArchDefinition, delta: int
) -> tuple[KsymtabFacts | None, str | None]:
    buf = bytearray(_DUMP_SIZE)
    for offset, data in patches.items():
        buf[offset : offset + len(data)] = data
    path = tmp_path / "dump.raw"
    path.write_bytes(bytes(buf))
    with MemoryDump(path) as dump:
        return carve_ksymtab(dump, arch, PakunodaConfig(), va_pa_delta=delta)


class TestNamespaceStringsInTheBlob:
    """A ``module:<name>`` namespace no longer ends the strings blob."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_every_export_after_a_module_namespace_is_named(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        patches, delta, expected = _build(arch)

        facts, refusal = _carve(tmp_path, patches, arch, delta)

        assert refusal is None
        assert facts is not None
        assert facts.layout == LAYOUT_PREL32_V3
        assert facts.entry_count == len(expected)
        assert dict(facts.symbols) == expected

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_the_blob_extent_spans_the_namespace_strings(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        patches, delta, _ = _build(arch)
        blob = patches[_STRINGS_PHYS]

        facts, _ = _carve(tmp_path, patches, arch, delta)

        assert facts is not None
        assert facts.strings_start == _STRINGS_PHYS + 1
        assert facts.strings_end == _STRINGS_PHYS + len(blob)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_without_the_colon_the_same_fixture_loses_the_table(
        self, tmp_path: Path, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The fixture reproduces the bug: the colon is what the carve rests on."""
        monkeypatch.setattr(ksymtab, "_BLOB_RE", _COLONLESS_BLOB_RE)
        patches, delta, _ = _build(arch)

        facts, refusal = _carve(tmp_path, patches, arch, delta)

        assert facts is None
        assert refusal == KSYMTAB_NO_STRINGS_WARNING.format(_MIN_TOKENS, _MIN_ANCHORS)

    def test_the_token_byte_class_admits_the_colon(self) -> None:
        assert ksymtab._BLOB_RE.fullmatch(b"module:kvm\x00CXL\x00") is not None


class TestNamespaceIsNeverAName:
    """The namespace field and namespace strings never surface as export names."""

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_no_namespace_string_is_published_as_a_symbol(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        patches, delta, _ = _build(arch)

        facts, _ = _carve(tmp_path, patches, arch, delta)

        assert facts is not None
        assert not set(_NAMESPACES) & set(facts.symbols)
        assert all(":" not in name for name in facts.symbols)

    @pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
    def test_a_name_field_aimed_at_a_namespace_names_nothing(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        patches, delta, expected = _build(arch, name_at_namespace=10)

        facts, refusal = _carve(tmp_path, patches, arch, delta)

        assert refusal is None
        assert facts is not None
        assert dict(facts.symbols) == expected
        assert "module:kvm" not in facts.symbols

    def test_a_namespace_string_is_not_a_name_token(self) -> None:
        assert not _is_token("module:kvm")
        assert _is_token("kvm_lapic_expired_hv_timer")
