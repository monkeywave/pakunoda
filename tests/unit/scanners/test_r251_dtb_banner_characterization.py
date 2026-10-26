"""R251 characterization: pin DTBScanner / LinuxBannerScanner outputs.

Written before the function-length refactor of `dtb_scanner.py` and
`linux_banner_scanner.py`; every expected value below is what the
pre-refactor code produced. Evidence order and metadata key order are part of
the contract, so both are compared as lists.
"""

from __future__ import annotations

import struct

import pytest

from pakunoda.errors import OutOfBoundsError
from pakunoda.scanners.dtb_scanner import DTBScanner
from pakunoda.scanners.linux_banner_scanner import _BANNER_RE, LinuxBannerScanner

_STRINGS = b"compatible\x00reg\x00"
_COMPATIBLE_OFF = 0
_REG_OFF = 11


def _prop(name_off: int, value: bytes) -> bytes:
    body = struct.pack(">III", 0x03, len(value), name_off) + value
    return body + b"\x00" * ((-len(value)) % 4)


def _node(name: bytes, *parts: bytes) -> bytes:
    head = struct.pack(">I", 0x01) + name + b"\x00"
    head += b"\x00" * ((-len(head)) % 4)
    return head + b"".join(parts) + struct.pack(">I", 0x02)


def _blob(struct_block: bytes, *, version: int = 17) -> bytes:
    off_struct = 40 + 16
    off_strings = off_struct + len(struct_block)
    total = off_strings + len(_STRINGS)
    header = struct.pack(
        ">IIIIIIIIII",
        0xD00DFEED,
        total,
        off_struct,
        off_strings,
        40,
        version,
        16,
        0,
        len(_STRINGS),
        len(struct_block),
    )
    return header + b"\x00" * 16 + struct_block + _STRINGS


class _FakeDump:
    def __init__(self, data: bytes, error: Exception | None = None) -> None:
        self._data = data
        self._error = error

    def read(self, offset: int, length: int) -> bytes:
        if self._error is not None and length != 40:
            raise self._error
        return self._data[offset : offset + length]


def _reg(*pairs: tuple[int, int]) -> bytes:
    return b"".join(struct.pack(">QQ", a, s) for a, s in pairs)


_FULL_TREE = (
    struct.pack(">I", 0x04)
    + _node(
        b"",
        _prop(_COMPATIBLE_OFF, b"qcom,sm8550\x00qcom,other\x00"),
        struct.pack(">I", 0x04),
        _node(b"soc", _prop(_COMPATIBLE_OFF, b"mediatek,nested\x00")),
        _node(
            b"memory@80000000",
            _prop(_REG_OFF, _reg((0x8000_0000, 0x1000), (0x9000_0000, 0), (0xA000_0000, 0x20))),
        ),
    )
    + struct.pack(">I", 0x09)
)


def _validate(data: bytes, error: Exception | None = None) -> object:
    return DTBScanner()._validate_dtb(_FakeDump(data, error), 0)  # type: ignore[arg-type]


class TestDTBCharacterization:
    def test_full_tree_metadata_and_evidence_order(self) -> None:
        result = _validate(_blob(_FULL_TREE))
        assert result is not None
        assert list(result.evidence) == [  # type: ignore[attr-defined]
            "magic_ok",
            "version_valid",
            "size_valid",
            "compatible_found",
            "soc_identified",
        ]
        assert result.confidence == pytest.approx(0.95)  # type: ignore[attr-defined]
        assert list(result.metadata.items()) == [  # type: ignore[attr-defined]
            ("totalsize", 56 + len(_FULL_TREE) + len(_STRINGS)),
            ("version", 17),
            ("compatible", "qcom,sm8550"),
            ("soc_vendor", "qcom"),
            ("dram_base", 0x8000_0000),
        ]

    def test_memory_node_only_recognised_at_depth_one(self) -> None:
        """A `memory` node is matched only as the outermost node (pre-R251 behaviour)."""
        tree = _node(
            b"memory@0",
            _prop(_REG_OFF, _reg((0x8000_0000, 0x1000), (0x9000_0000, 0), (0xA000_0000, 0x20))),
            _prop(_COMPATIBLE_OFF, b"rockchip,rk\x00"),
        ) + struct.pack(">I", 9)
        result = _validate(_blob(tree))
        assert list(result.evidence) == [  # type: ignore[attr-defined]
            "magic_ok",
            "version_valid",
            "size_valid",
            "compatible_found",
            "soc_identified",
            "memory_ranges_found",
        ]
        assert list(result.metadata.items())[2:] == [  # type: ignore[attr-defined]
            ("compatible", "rockchip,rk"),
            ("soc_vendor", "rockchip"),
            ("dram_base", 0x0020_0000),
            ("dram_ranges", [(0x8000_0000, 0x8000_1000), (0xA000_0000, 0xA000_0020)]),
        ]

    def test_nested_compatible_is_ignored(self) -> None:
        soc = _node(b"soc", _prop(_COMPATIBLE_OFF, b"qcom,x\x00"))
        tree = _node(b"", soc) + struct.pack(">I", 9)
        result = _validate(_blob(tree))
        assert list(result.evidence) == ["magic_ok", "version_valid", "size_valid"]  # type: ignore[attr-defined]
        assert result.confidence == pytest.approx(0.75)  # type: ignore[attr-defined]

    def test_unknown_vendor_and_short_reg(self) -> None:
        tree = _node(
            b"",
            _prop(_COMPATIBLE_OFF, b"acme,board\x00"),
            _node(b"memory", _prop(_REG_OFF, b"\x00" * 15)),
        ) + struct.pack(">I", 9)
        result = _validate(_blob(tree))
        assert list(result.metadata.items())[2:] == [("compatible", "acme,board")]  # type: ignore[attr-defined]
        assert result.evidence[-1] == "compatible_found"  # type: ignore[attr-defined]

    def test_unknown_token_stops_walk(self) -> None:
        tree = struct.pack(">I", 0x07) + _FULL_TREE
        result = _validate(_blob(tree))
        assert len(result.evidence) == 3  # type: ignore[attr-defined]

    def test_wrong_version_rejected(self) -> None:
        assert _validate(_blob(_FULL_TREE, version=16)) is None

    def test_short_header_rejected(self) -> None:
        assert _validate(_blob(_FULL_TREE)[:39]) is None

    @pytest.mark.parametrize("error", [OutOfBoundsError("x"), OSError("y"), struct.error("z")])
    def test_body_read_failure_keeps_header_evidence(self, error: Exception) -> None:
        result = _validate(_blob(_FULL_TREE), error)
        assert list(result.evidence) == ["magic_ok", "version_valid", "size_valid"]  # type: ignore[attr-defined]
        assert list(result.metadata) == ["totalsize", "version"]  # type: ignore[attr-defined]


_BANNER_CASES = [
    (
        b"Linux version 6.1.0-21-amd64 (debian-kernel@lists.debian.org) "
        b"(gcc-12 (Debian 12.2.0-14) 12.2.0, "
        b"GNU ld (GNU Binutils for Debian) 2.40) "
        b"#1 SMP PREEMPT_DYNAMIC Debian 6.1.94-1 (2024-06-21)\n\x00",
        [
            "pattern_match",
            "version_parsed",
            "arch_detected",
            "long_banner",
            "clean_termination",
            "has_build_number",
        ],
        ["banner_text", "banner_bytes", "kernel_version", "detected_arch"],
    ),
    (
        b"Linux version 6.6.30-android15-8-g1234abcdef (build-user@host) "
        b"# SMP Tue Jan 2 10:11:12 UTC 2024\x00",
        ["pattern_match", "version_parsed", "android_gki", "has_timestamp"],
        [
            "banner_text",
            "banner_bytes",
            "kernel_version",
            "android_version",
            "kmi_generation",
            "is_gki",
            "gki_kernel_version",
        ],
    ),
]


class TestBannerCharacterization:
    @pytest.mark.parametrize(("chunk", "evidence", "keys"), _BANNER_CASES)
    def test_evidence_order(self, chunk: bytes, evidence: list[str], keys: list[str]) -> None:
        match = _BANNER_RE.match(chunk)
        assert match is not None
        got_evidence, metadata = LinuxBannerScanner()._build_evidence(
            match, chunk, match.group(0).decode("ascii", errors="replace")
        )
        assert got_evidence == evidence
        assert list(metadata) == keys
