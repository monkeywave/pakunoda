"""Unit tests for pakunoda.research.hmm.training.extractor."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

import pytest

from pakunoda.research.hmm.alphabet import FieldRecord, FieldTypeSymbol
from pakunoda.research.hmm.training.extractor import (
    TARGET_STRUCT_TYPES,
    ISFExtractor,
    StructLayout,
)
from tests.conftest import isf

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_isf() -> dict[str, Any]:
    """A realistic ISF payload: the structs and base types the extractor walks."""
    profile = isf(
        base_types={
            "int": {"size": 4, "signed": True, "kind": "int", "endian": "little"},
            "unsigned int": {
                "size": 4,
                "signed": False,
                "kind": "int",
                "endian": "little",
            },
            "long unsigned int": {
                "size": 8,
                "signed": False,
                "kind": "int",
                "endian": "little",
            },
            "char": {
                "size": 1,
                "signed": True,
                "kind": "char",
                "endian": "little",
            },
            "_Bool": {
                "size": 1,
                "signed": False,
                "kind": "bool",
                "endian": "little",
            },
            "void": {
                "size": 0,
                "signed": False,
                "kind": "void",
                "endian": "little",
            },
        },
        user_types={
            "task_struct": {
                "size": 128,
                "kind": "struct",
                "fields": {
                    "pid": {
                        "type": {"kind": "base", "name": "int"},
                        "offset": 0,
                    },
                    "tgid": {
                        "type": {"kind": "base", "name": "int"},
                        "offset": 4,
                    },
                    "mm": {
                        "type": {
                            "kind": "pointer",
                            "subtype": {"kind": "struct", "name": "mm_struct"},
                        },
                        "offset": 8,
                    },
                    "tasks": {
                        "type": {"kind": "struct", "name": "list_head"},
                        "offset": 16,
                    },
                    "comm": {
                        "type": {
                            "kind": "array",
                            "subtype": {"kind": "base", "name": "char"},
                            "count": 16,
                        },
                        "offset": 32,
                    },
                    "cred": {
                        "type": {
                            "kind": "pointer",
                            "subtype": {"kind": "struct", "name": "cred"},
                        },
                        "offset": 48,
                    },
                    "flags": {
                        "type": {"kind": "base", "name": "unsigned int"},
                        "offset": 56,
                    },
                    "state": {
                        "type": {"kind": "base", "name": "long unsigned int"},
                        "offset": 64,
                    },
                },
            },
            "list_head": {
                "size": 16,
                "kind": "struct",
                "fields": {
                    "next": {
                        "type": {
                            "kind": "pointer",
                            "subtype": {"kind": "struct", "name": "list_head"},
                        },
                        "offset": 0,
                    },
                    "prev": {
                        "type": {
                            "kind": "pointer",
                            "subtype": {"kind": "struct", "name": "list_head"},
                        },
                        "offset": 8,
                    },
                },
            },
            "mm_struct": {
                "size": 64,
                "kind": "struct",
                "fields": {
                    "pgd": {
                        "type": {
                            "kind": "pointer",
                            "subtype": {"kind": "base", "name": "void"},
                        },
                        "offset": 0,
                    },
                },
            },
            "cred": {
                "size": 32,
                "kind": "struct",
                "fields": {
                    "uid": {
                        "type": {"kind": "base", "name": "unsigned int"},
                        "offset": 0,
                    },
                    "gid": {
                        "type": {"kind": "base", "name": "unsigned int"},
                        "offset": 4,
                    },
                },
            },
        },
    )
    profile["metadata"]["linux"] = {
        "banner": "Linux version 5.15.0-generic (Ubuntu builder@host) #1 SMP ...",
        "symbols": [],
    }
    return profile


@pytest.fixture
def extractor() -> ISFExtractor:
    return ISFExtractor()


# ===================================================================
# TARGET_STRUCT_TYPES tests
# ===================================================================


class TestTargetStructTypes:
    def test_contains_exactly_15_entries(self) -> None:
        assert len(TARGET_STRUCT_TYPES) == 15

    def test_all_entries_are_strings(self) -> None:
        for entry in TARGET_STRUCT_TYPES:
            assert isinstance(entry, str)

    @pytest.mark.parametrize(
        "expected",
        ["task_struct", "mm_struct", "cred", "list_head"],
    )
    def test_contains_expected_types(self, expected: str) -> None:
        assert expected in TARGET_STRUCT_TYPES

    def test_is_tuple(self) -> None:
        assert isinstance(TARGET_STRUCT_TYPES, tuple)

    def test_no_duplicates(self) -> None:
        assert len(TARGET_STRUCT_TYPES) == len(set(TARGET_STRUCT_TYPES))


# ===================================================================
# StructLayout tests
# ===================================================================


class TestStructLayout:
    def test_construction(self) -> None:
        fields = (
            FieldRecord("a", 0, 4, FieldTypeSymbol.INT32, "int"),
            FieldRecord("b", 4, 8, FieldTypeSymbol.PTR, "*void"),
        )
        layout = StructLayout(
            struct_name="task_struct",
            kernel_version="5.15.0",
            distro="ubuntu",
            total_size=64,
            fields=fields,
        )
        assert layout.struct_name == "task_struct"
        assert layout.kernel_version == "5.15.0"
        assert layout.distro == "ubuntu"
        assert layout.total_size == 64
        assert len(layout.fields) == 2

    def test_frozen_immutability(self) -> None:
        layout = StructLayout(
            struct_name="list_head",
            kernel_version="5.15.0",
            distro="ubuntu",
            total_size=16,
            fields=(),
        )
        with pytest.raises(AttributeError):
            layout.struct_name = "other"  # type: ignore[misc]

    def test_fields_are_tuple(self) -> None:
        layout = StructLayout(
            struct_name="test",
            kernel_version="",
            distro="unknown",
            total_size=0,
            fields=(),
        )
        assert isinstance(layout.fields, tuple)


# ===================================================================
# ISFExtractor.extract_from_dict tests
# ===================================================================


class TestExtractFromDict:
    def test_extracts_task_struct_field_count(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        layout = results["task_struct"]
        # 8 real fields + padding records for gaps after last field (offset 64+8=72 to 128)
        real_fields = [f for f in layout.fields if f.symbol != FieldTypeSymbol.PADDING]
        assert len(real_fields) == 8

    def test_extracts_list_head_with_2_fields(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        layout = results["list_head"]
        real_fields = [f for f in layout.fields if f.symbol != FieldTypeSymbol.PADDING]
        assert len(real_fields) == 2

    def test_extracts_mm_struct(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        assert "mm_struct" in results
        layout = results["mm_struct"]
        assert layout.total_size == 64

    def test_extracts_cred(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        assert "cred" in results
        layout = results["cred"]
        assert layout.total_size == 32

    def test_missing_target_type_silently_skipped(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        # "socket" is in TARGET_STRUCT_TYPES but not in sample_isf
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        assert "socket" not in results

    def test_field_classification_pid_int32(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        task = results["task_struct"]
        pid_field = next(f for f in task.fields if f.name == "pid")
        assert pid_field.symbol == FieldTypeSymbol.INT32

    def test_field_classification_mm_ptr(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        task = results["task_struct"]
        mm_field = next(f for f in task.fields if f.name == "mm")
        assert mm_field.symbol == FieldTypeSymbol.PTR

    def test_field_classification_tasks_list_head_coarsened(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        """list_head is coarsened to PTR for training/runtime parity.

        At runtime, FieldTypeClassifier sees each 8-byte slot of a
        list_head as a kernel VA pointer → PTR. Training must match.
        """
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        task = results["task_struct"]
        tasks_field = next(f for f in task.fields if f.name == "tasks")
        assert tasks_field.symbol == FieldTypeSymbol.PTR

    def test_field_classification_comm_char_array(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        task = results["task_struct"]
        comm_field = next(f for f in task.fields if f.name == "comm")
        assert comm_field.symbol == FieldTypeSymbol.CHAR_ARRAY

    def test_field_classification_cred_ptr(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        task = results["task_struct"]
        cred_field = next(f for f in task.fields if f.name == "cred")
        assert cred_field.symbol == FieldTypeSymbol.PTR

    def test_field_offsets_preserved(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        task = results["task_struct"]
        field_map = {f.name: f for f in task.fields if f.name != "__padding"}
        assert field_map["pid"].offset == 0
        assert field_map["tgid"].offset == 4
        assert field_map["mm"].offset == 8
        assert field_map["tasks"].offset == 16
        assert field_map["comm"].offset == 32
        assert field_map["cred"].offset == 48
        assert field_map["flags"].offset == 56
        assert field_map["state"].offset == 64

    def test_fields_sorted_by_offset(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        task = results["task_struct"]
        offsets = [f.offset for f in task.fields]
        assert offsets == sorted(offsets)

    def test_kernel_version_stored(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "6.1.0-custom", "debian")
        for layout in results.values():
            assert layout.kernel_version == "6.1.0-custom"

    def test_distro_stored(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        for layout in results.values():
            assert layout.distro == "ubuntu"

    def test_padding_detection_trailing_gap(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "5.15.0", "ubuntu")
        task = results["task_struct"]
        # After state (offset=64, size=8) there is a gap to total_size=128
        padding_fields = [f for f in task.fields if f.symbol == FieldTypeSymbol.PADDING]
        assert len(padding_fields) >= 1
        # The trailing padding should cover offset 72..128
        trailing = [p for p in padding_fields if p.offset == 72]
        assert len(trailing) == 1
        assert trailing[0].size == 56

    def test_padding_detection_gap_between_fields(
        self,
        extractor: ISFExtractor,
    ) -> None:
        """Struct with an explicit gap between two fields."""
        isf: dict[str, Any] = {
            "base_types": {
                "int": {"size": 4, "signed": True, "kind": "int", "endian": "little"},
            },
            "user_types": {
                "task_struct": {
                    "size": 32,
                    "kind": "struct",
                    "fields": {
                        "a": {
                            "type": {"kind": "base", "name": "int"},
                            "offset": 0,
                        },
                        "b": {
                            "type": {"kind": "base", "name": "int"},
                            "offset": 16,
                        },
                    },
                },
            },
            "symbols": {},
            "enums": {},
        }
        results = extractor.extract_from_dict(isf, "", "unknown")
        layout = results["task_struct"]
        padding_fields = [f for f in layout.fields if f.symbol == FieldTypeSymbol.PADDING]
        # Gap from 4..16 and from 20..32
        assert len(padding_fields) == 2
        assert padding_fields[0].offset == 4
        assert padding_fields[0].size == 12
        assert padding_fields[1].offset == 20
        assert padding_fields[1].size == 12


# ===================================================================
# ISFExtractor.extract_from_dict edge cases
# ===================================================================


class TestExtractFromDictEdgeCases:
    def test_empty_user_types_returns_empty(
        self,
        extractor: ISFExtractor,
    ) -> None:
        isf: dict[str, Any] = {
            "base_types": {},
            "user_types": {},
            "symbols": {},
            "enums": {},
        }
        results = extractor.extract_from_dict(isf)
        assert results == {}

    def test_struct_with_no_fields(self, extractor: ISFExtractor) -> None:
        isf: dict[str, Any] = {
            "base_types": {},
            "user_types": {
                "list_head": {"size": 16, "kind": "struct", "fields": {}},
            },
            "symbols": {},
            "enums": {},
        }
        results = extractor.extract_from_dict(isf)
        layout = results["list_head"]
        # Only padding for the entire struct size
        real_fields = [f for f in layout.fields if f.symbol != FieldTypeSymbol.PADDING]
        assert len(real_fields) == 0
        assert layout.total_size == 16

    def test_type_not_in_base_types_still_classified(
        self,
        extractor: ISFExtractor,
    ) -> None:
        isf: dict[str, Any] = {
            "base_types": {},  # missing "int" definition
            "user_types": {
                "list_head": {
                    "size": 8,
                    "kind": "struct",
                    "fields": {
                        "x": {
                            "type": {"kind": "base", "name": "int"},
                            "offset": 0,
                        },
                    },
                },
            },
            "symbols": {},
            "enums": {},
        }
        results = extractor.extract_from_dict(isf)
        layout = results["list_head"]
        x_field = next(f for f in layout.fields if f.name == "x")
        # Size resolves to 0 when base type missing -> UNKNOWN symbol
        assert x_field.size == 0
        assert x_field.symbol == FieldTypeSymbol.UNKNOWN

    def test_no_metadata_keys(self, extractor: ISFExtractor) -> None:
        isf: dict[str, Any] = {
            "base_types": {},
            "user_types": {},
            "symbols": {},
            "enums": {},
        }
        results = extractor.extract_from_dict(isf, "", "")
        assert results == {}


# ===================================================================
# Kernel version extraction (via extract_from_file-style path)
# ===================================================================


class TestKernelVersionExtraction:
    def test_banner_with_version(self, extractor: ISFExtractor) -> None:
        metadata: dict[str, Any] = {
            "linux": {
                "banner": "Linux version 5.15.0-generic (Ubuntu builder@host) #1 SMP ...",
                "symbols": [],
            },
        }
        version = extractor._extract_kernel_version(metadata)
        assert version == "5.15.0-generic"

    def test_no_banner_but_symbols(self, extractor: ISFExtractor) -> None:
        metadata: dict[str, Any] = {
            "linux": {
                "banner": "",
                "symbols": [
                    {"name": "vmlinux-6.14.0-37-generic"},
                ],
            },
        }
        version = extractor._extract_kernel_version(metadata)
        assert version == "6.14.0-37-generic"

    def test_no_metadata_at_all(self, extractor: ISFExtractor) -> None:
        version = extractor._extract_kernel_version({})
        assert version == ""

    def test_banner_no_match_no_symbols(self, extractor: ISFExtractor) -> None:
        metadata: dict[str, Any] = {
            "linux": {
                "banner": "some random string",
                "symbols": [],
            },
        }
        version = extractor._extract_kernel_version(metadata)
        assert version == ""


# ===================================================================
# Distro extraction
# ===================================================================


class TestDistroExtraction:
    @pytest.mark.parametrize(
        ("banner_fragment", "expected"),
        [
            ("Ubuntu 22.04 SMP", "ubuntu"),
            ("Debian 12 (bookworm)", "debian"),
            ("Fedora release 39", "fedora"),
            ("CentOS Stream 9", "centos"),
            ("SUSE Linux Enterprise", "suse"),
            ("Arch Linux", "arch"),
            ("Alpine Linux", "alpine"),
        ],
    )
    def test_distro_detection(
        self,
        extractor: ISFExtractor,
        banner_fragment: str,
        expected: str,
    ) -> None:
        metadata: dict[str, Any] = {
            "linux": {
                "banner": f"Linux version 5.15.0 ({banner_fragment})",
                "symbols": [],
            },
        }
        distro = extractor._extract_distro(metadata)
        assert distro == expected

    def test_unknown_distro(self, extractor: ISFExtractor) -> None:
        metadata: dict[str, Any] = {
            "linux": {
                "banner": "Linux version 5.15.0 (custom@builder)",
                "symbols": [],
            },
        }
        distro = extractor._extract_distro(metadata)
        assert distro == "unknown"

    def test_empty_metadata(self, extractor: ISFExtractor) -> None:
        distro = extractor._extract_distro({})
        assert distro == "unknown"


# ===================================================================
# ISFExtractor.extract_from_file tests
# ===================================================================


class TestExtractFromFile:
    def test_extract_from_json_file(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        with tempfile.NamedTemporaryFile(
            suffix=".json",
            mode="w",
            delete=False,
        ) as f:
            json.dump(sample_isf, f)
            f.flush()
            path = Path(f.name)

        results = extractor.extract_from_file(path)
        assert "task_struct" in results
        assert results["task_struct"].kernel_version == "5.15.0-generic"
        assert results["task_struct"].distro == "ubuntu"
        path.unlink()

    def test_extract_from_xz_file(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        import lzma

        raw = json.dumps(sample_isf).encode()
        compressed = lzma.compress(raw)

        with tempfile.NamedTemporaryFile(
            suffix=".xz",
            delete=False,
        ) as f:
            f.write(compressed)
            f.flush()
            path = Path(f.name)

        results = extractor.extract_from_file(path)
        assert "task_struct" in results
        assert results["task_struct"].kernel_version == "5.15.0-generic"
        path.unlink()

    def test_extract_from_file_missing_struct(
        self,
        extractor: ISFExtractor,
    ) -> None:
        isf: dict[str, Any] = {
            "metadata": {
                "linux": {"banner": "Linux version 6.0.0", "symbols": []},
            },
            "base_types": {},
            "user_types": {},
            "symbols": {},
            "enums": {},
        }
        with tempfile.NamedTemporaryFile(
            suffix=".json",
            mode="w",
            delete=False,
        ) as f:
            json.dump(isf, f)
            f.flush()
            path = Path(f.name)

        results = extractor.extract_from_file(path)
        assert results == {}
        path.unlink()


# ===================================================================
# Type detail formatting (indirect through extract)
# ===================================================================


class TestTypeDetailFormatting:
    def test_base_type_detail(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "", "")
        task = results["task_struct"]
        pid_field = next(f for f in task.fields if f.name == "pid")
        assert pid_field.type_detail == "int"

    def test_pointer_type_detail(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "", "")
        task = results["task_struct"]
        mm_field = next(f for f in task.fields if f.name == "mm")
        assert mm_field.type_detail == "*struct mm_struct"

    def test_struct_type_detail(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "", "")
        task = results["task_struct"]
        tasks_field = next(f for f in task.fields if f.name == "tasks")
        assert tasks_field.type_detail == "struct list_head"

    def test_array_type_detail(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "", "")
        task = results["task_struct"]
        comm_field = next(f for f in task.fields if f.name == "comm")
        assert comm_field.type_detail == "char[16]"

    def test_padding_type_detail(
        self,
        extractor: ISFExtractor,
        sample_isf: dict[str, Any],
    ) -> None:
        results = extractor.extract_from_dict(sample_isf, "", "")
        task = results["task_struct"]
        pad = next(f for f in task.fields if f.symbol == FieldTypeSymbol.PADDING)
        assert pad.type_detail.startswith("padding[")
