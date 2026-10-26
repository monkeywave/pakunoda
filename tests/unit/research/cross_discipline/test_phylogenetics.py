"""Tests for version phylogenetics research algorithm."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from pakunoda.research.base import ResearchContext
from pakunoda.research.cross_discipline.phylogenetics import (
    Phylogenetics,
    ProfileEntry,
    StructValidation,
    extract_btf_struct_fields,
    extract_btf_struct_size,
    find_nearest_profiles,
    jaccard_similarity,
    version_distance,
)

# ---------------------------------------------------------------------------
# Mock BTF helpers
# ---------------------------------------------------------------------------


def _make_mock_btf_member(name: str) -> MagicMock:
    """Create a mock BTFMember with given name."""
    member = MagicMock()
    member.name = name
    return member


def _make_mock_btf_type(
    name: str,
    kind_name: str = "STRUCT",
    size: int = 1024,
    member_names: tuple[str, ...] = (),
) -> MagicMock:
    """Create a mock BTFType with given properties."""
    from pakunoda.parsers.btf.kinds import BTFKind

    t = MagicMock()
    t.name = name
    t.kind = BTFKind.STRUCT if kind_name == "STRUCT" else BTFKind.INT
    t.size = size
    t.members = [_make_mock_btf_member(n) for n in member_names]
    return t


def _make_mock_btf_table(
    structs: dict[str, tuple[int, tuple[str, ...]]],
) -> MagicMock:
    """Create a mock BTFTypeTable.

    ``structs`` maps struct_name -> (size, (field_names...)).
    """

    table = MagicMock()

    def get_by_name(name: str) -> list[MagicMock]:
        if name in structs:
            size, fields = structs[name]
            return [_make_mock_btf_type(name, "STRUCT", size, fields)]
        return []

    table.get_by_name = get_by_name
    return table


def _make_mock_context(
    kernel_version: str | None = "6.14.0-37-generic",
    btf_structs: dict[str, tuple[int, tuple[str, ...]]] | None = None,
    pointer_size: int = 8,
) -> ResearchContext:
    """Create a mock ResearchContext for testing."""
    ctx = MagicMock(spec=ResearchContext)
    ctx.kernel_version = kernel_version
    ctx.btf_table = _make_mock_btf_table(btf_structs) if btf_structs else None
    ctx.arch = MagicMock()
    ctx.arch.pointer_size = pointer_size
    ctx.config = MagicMock()
    ctx.config.profile_db_path = None
    # Ensure hasattr works for profile_db_path
    type(ctx.config).profile_db_path = None
    return ctx


# ---------------------------------------------------------------------------
# Jaccard similarity tests
# ---------------------------------------------------------------------------


class TestJaccardSimilarity:
    def test_identical_sets(self) -> None:
        s = frozenset({"a", "b", "c"})
        assert jaccard_similarity(s, s) == 1.0

    def test_disjoint_sets(self) -> None:
        a = frozenset({"a", "b"})
        b = frozenset({"c", "d"})
        assert jaccard_similarity(a, b) == 0.0

    def test_partial_overlap(self) -> None:
        a = frozenset({"a", "b", "c"})
        b = frozenset({"b", "c", "d"})
        # intersection=2, union=4
        assert jaccard_similarity(a, b) == pytest.approx(0.5)

    def test_subset(self) -> None:
        a = frozenset({"a", "b"})
        b = frozenset({"a", "b", "c"})
        # intersection=2, union=3
        assert jaccard_similarity(a, b) == pytest.approx(2.0 / 3.0)

    def test_empty_sets(self) -> None:
        assert jaccard_similarity(frozenset(), frozenset()) == 0.0

    def test_one_empty(self) -> None:
        a = frozenset({"a"})
        assert jaccard_similarity(a, frozenset()) == 0.0

    def test_single_element_match(self) -> None:
        a = frozenset({"x"})
        b = frozenset({"x"})
        assert jaccard_similarity(a, b) == 1.0


# ---------------------------------------------------------------------------
# Version distance tests
# ---------------------------------------------------------------------------


class TestVersionDistance:
    def test_same_version(self) -> None:
        assert version_distance((6, 14, 0), (6, 14, 0)) == 0.0

    def test_patch_difference(self) -> None:
        assert version_distance((6, 14, 0), (6, 14, 5)) == 5.0

    def test_minor_difference(self) -> None:
        assert version_distance((6, 14, 0), (6, 10, 0)) == 40.0

    def test_major_difference(self) -> None:
        assert version_distance((6, 14, 0), (5, 14, 0)) == 1000.0

    def test_combined_difference(self) -> None:
        # |6-5|*1000 + |14-10|*10 + |0-3|*1 = 1000+40+3 = 1043
        assert version_distance((6, 14, 0), (5, 10, 3)) == 1043.0


# ---------------------------------------------------------------------------
# Nearest profile selection tests
# ---------------------------------------------------------------------------


class TestFindNearestProfiles:
    def _make_profile(
        self,
        version: str,
        vtuple: tuple[int, int, int],
    ) -> ProfileEntry:
        return ProfileEntry(
            kernel_version=version,
            version_tuple=vtuple,
            struct_fields={"task_struct": frozenset({"pid", "comm"})},
            struct_sizes={"task_struct": 1024},
        )

    def test_empty_profiles(self) -> None:
        assert find_nearest_profiles((6, 14, 0), []) == []

    def test_single_profile(self) -> None:
        p = self._make_profile("5.4.0", (5, 4, 0))
        result = find_nearest_profiles((6, 14, 0), [p])
        assert len(result) == 1
        assert result[0] is p

    def test_nearest_first(self) -> None:
        profiles = [
            self._make_profile("5.4.0", (5, 4, 0)),
            self._make_profile("6.14.1", (6, 14, 1)),
            self._make_profile("6.8.0", (6, 8, 0)),
        ]
        result = find_nearest_profiles((6, 14, 0), profiles, max_results=2)
        assert len(result) == 2
        assert result[0].kernel_version == "6.14.1"
        assert result[1].kernel_version == "6.8.0"

    def test_max_results(self) -> None:
        profiles = [self._make_profile(f"6.{i}.0", (6, i, 0)) for i in range(20)]
        result = find_nearest_profiles((6, 10, 0), profiles, max_results=3)
        assert len(result) == 3


# ---------------------------------------------------------------------------
# BTF field extraction tests
# ---------------------------------------------------------------------------


class TestExtractBtfStructFields:
    def test_struct_found(self) -> None:
        table = _make_mock_btf_table(
            {
                "task_struct": (8192, ("pid", "comm", "mm", "parent")),
            }
        )
        fields = extract_btf_struct_fields(table, "task_struct")
        assert fields == frozenset({"pid", "comm", "mm", "parent"})

    def test_struct_not_found(self) -> None:
        table = _make_mock_btf_table({})
        assert extract_btf_struct_fields(table, "task_struct") is None

    def test_struct_size(self) -> None:
        table = _make_mock_btf_table(
            {
                "cred": (176, ("uid", "gid")),
            }
        )
        assert extract_btf_struct_size(table, "cred") == 176
        assert extract_btf_struct_size(table, "nonexistent") is None


# ---------------------------------------------------------------------------
# Phylogenetics algorithm tests
# ---------------------------------------------------------------------------


class TestPhylogenetics:
    """Tests for the Phylogenetics research algorithm."""

    def test_properties(self) -> None:
        algo = Phylogenetics()
        assert algo.name == "phylogenetics"
        assert algo.mode.value == "parallel"
        assert "phylogenetics" in algo.description.lower()

    def test_early_return_no_kernel_version(self) -> None:
        ctx = _make_mock_context(kernel_version=None, btf_structs=None)
        algo = Phylogenetics()
        results = algo._execute(ctx)
        assert len(results) == 1
        assert results[0].confidence == 0.0
        assert "kernel_version is None" in results[0].evidence[0]

    def test_early_return_no_btf_table(self) -> None:
        ctx = _make_mock_context(kernel_version="6.14.0", btf_structs=None)
        algo = Phylogenetics()
        results = algo._execute(ctx)
        assert len(results) == 1
        assert results[0].confidence == 0.0
        assert "btf_table is None" in results[0].evidence[0]

    def test_size_validation_fallback_all_in_range(self) -> None:
        """Without profile DB, falls back to size range validation."""
        btf_structs = {
            "task_struct": (8192, ("pid", "comm")),
            "mm_struct": (1024, ("mmap", "pgd")),
            "cred": (176, ("uid", "gid")),
            "file": (256, ("f_path", "f_op")),
            "dentry": (192, ("d_name", "d_parent")),
            "module": (512, ("name", "list")),
        }
        ctx = _make_mock_context(btf_structs=btf_structs)
        algo = Phylogenetics()
        results = algo._execute(ctx)

        assert len(results) == 1
        result = results[0]
        # All sizes in range -> 0.5 max confidence for size-only mode
        assert 0.0 < result.confidence <= 0.5
        assert result.validation_report["mode"] == "size_validation_only"
        assert result.validation_report["structs_validated"] == 6

    def test_size_validation_out_of_range(self) -> None:
        """Size outside known range reduces confidence."""
        btf_structs = {
            "task_struct": (100, ("pid",)),  # way too small
            "cred": (176, ("uid",)),
        }
        ctx = _make_mock_context(btf_structs=btf_structs)
        algo = Phylogenetics()
        results = algo._execute(ctx)
        result = results[0]

        report = result.validation_report["per_struct"]
        assert not report["task_struct"]["size_in_range"]
        assert report["cred"]["size_in_range"]

    def test_with_profile_database(self, tmp_path: object) -> None:
        """Test with mock profile entries injected."""
        # BTF has: pid, comm, mm, parent, btf_only_field
        btf_structs = {
            "task_struct": (8192, ("pid", "comm", "mm", "parent", "btf_only_field")),
            "cred": (176, ("uid", "gid", "euid", "egid")),
        }
        ctx = _make_mock_context(btf_structs=btf_structs)

        # Profile has: pid, comm, mm, parent, tasks (no btf_only_field)
        mock_profiles = [
            ProfileEntry(
                kernel_version="6.14.0-36-generic",
                version_tuple=(6, 14, 0),
                struct_fields={
                    "task_struct": frozenset({"pid", "comm", "mm", "parent", "tasks"}),
                    "cred": frozenset({"uid", "gid", "euid", "egid", "suid"}),
                },
                struct_sizes={"task_struct": 8192, "cred": 176},
            ),
        ]

        algo = Phylogenetics()
        with patch.object(algo, "_load_profiles", return_value=mock_profiles):
            results = algo._execute(ctx)

        result = results[0]
        assert result.confidence > 0.0
        assert result.validation_report["mode"] == "profile_comparison"

        # Check task_struct validation
        ts_report = result.validation_report["per_struct"]["task_struct"]
        assert ts_report["jaccard_score"] is not None
        assert ts_report["jaccard_score"] > 0.5
        # Jaccard: intersection={pid,comm,mm,parent}=4, union=6 -> 4/6=0.667
        assert ts_report["jaccard_score"] == pytest.approx(4.0 / 6.0)
        # "btf_only_field" is in BTF but not in profile -> novel
        assert "btf_only_field" in ts_report["novel_fields"]
        # "tasks" is in profile but not in BTF -> missing
        assert "tasks" in ts_report["missing_fields"]
        # "pid", "comm" etc are expected (in both)
        assert "pid" in ts_report["expected_fields"]

    def test_profile_comparison_high_jaccard(self) -> None:
        """Nearly identical field sets produce high Jaccard and confidence."""
        shared_fields = (
            "pid",
            "comm",
            "mm",
            "parent",
            "tasks",
            "children",
            "sibling",
            "group_leader",
            "real_parent",
            "prio",
        )
        btf_structs = {
            "task_struct": (8192, shared_fields),
        }
        ctx = _make_mock_context(btf_structs=btf_structs)

        mock_profiles = [
            ProfileEntry(
                kernel_version="6.14.0",
                version_tuple=(6, 14, 0),
                struct_fields={
                    "task_struct": frozenset(shared_fields),
                },
                struct_sizes={"task_struct": 8192},
            ),
        ]

        algo = Phylogenetics()
        with patch.object(algo, "_load_profiles", return_value=mock_profiles):
            results = algo._execute(ctx)

        result = results[0]
        # Identical fields -> Jaccard 1.0 -> high confidence
        ts_report = result.validation_report["per_struct"]["task_struct"]
        assert ts_report["jaccard_score"] == pytest.approx(1.0)
        assert len(ts_report["novel_fields"]) == 0
        assert len(ts_report["missing_fields"]) == 0

    def test_no_key_structs_in_btf(self) -> None:
        """When BTF has none of the key structs, return zero confidence."""
        btf_structs = {"some_random_struct": (64, ("x", "y"))}
        ctx = _make_mock_context(btf_structs=btf_structs)
        algo = Phylogenetics()
        results = algo._execute(ctx)
        assert results[0].confidence == 0.0
        assert "no key structs" in results[0].evidence[0]

    def test_32bit_size_ranges(self) -> None:
        """32-bit architecture uses different size ranges."""
        btf_structs = {
            "task_struct": (4096, ("pid", "comm")),
        }
        ctx = _make_mock_context(
            btf_structs=btf_structs,
            pointer_size=4,
        )
        algo = Phylogenetics()
        results = algo._execute(ctx)
        result = results[0]
        report = result.validation_report["per_struct"]["task_struct"]
        assert report["size_in_range"]  # 4096 is in 32-bit range

    def test_execute_wrapper_catches_exception(self) -> None:
        """The base class execute() wrapper catches exceptions."""
        ctx = _make_mock_context(
            btf_structs={"task_struct": (8192, ("pid",))},
        )
        algo = Phylogenetics()
        with patch.object(algo, "_execute", side_effect=RuntimeError("boom")):
            results = algo.execute(ctx)
        assert len(results) == 1
        assert results[0].confidence == 0.0


# ---------------------------------------------------------------------------
# StructValidation serialization test
# ---------------------------------------------------------------------------


class TestStructValidation:
    def test_to_dict(self) -> None:
        v = StructValidation(
            struct_name="task_struct",
            btf_field_count=5,
            btf_size=8192,
            nearest_version="6.14.0",
            jaccard_score=0.85,
            expected_fields=("pid", "comm"),
            novel_fields=("new_field",),
            missing_fields=("old_field",),
            size_in_range=True,
        )
        d = v.to_dict()
        assert d["struct_name"] == "task_struct"
        assert d["jaccard_score"] == 0.85
        assert d["novel_fields"] == ["new_field"]
        assert d["size_in_range"] is True

    def test_to_dict_none_values(self) -> None:
        v = StructValidation(
            struct_name="cred",
            btf_field_count=3,
            btf_size=176,
            nearest_version=None,
            jaccard_score=None,
            expected_fields=(),
            novel_fields=(),
            missing_fields=(),
            size_in_range=True,
        )
        d = v.to_dict()
        assert d["nearest_version"] is None
        assert d["jaccard_score"] is None
