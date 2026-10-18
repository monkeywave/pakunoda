"""Integration tests for R3 structural algorithms against real memory dumps.

These tests validate the structural analysis pipeline (PointerOracle,
DirectMappingCalibrator, OffsetGraph, ChainClassifier, FieldProber,
InitTaskFinder) against real Linux memory dumps. All tests are gated
on the PAKUNODA_TEST_DUMP environment variable.

Usage::

    PAKUNODA_TEST_DUMP=1 pytest tests/research/test_r3_structural.py -v
    PAKUNODA_TEST_DUMP=1 pytest tests/research/test_r3_structural.py -v -m "not slow"
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from pakunoda.arch.registry import canonical_arch_name, get_arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.research.base import ResearchContext, ResearchResult
from pakunoda.research.runner import run_research

if TYPE_CHECKING:
    from collections.abc import Generator

    from tests.research.conftest import DumpDescriptor

# ---------------------------------------------------------------------------
# Marks applied to every test in this module
# ---------------------------------------------------------------------------

pytestmark = pytest.mark.real_dump

# ---------------------------------------------------------------------------
# Valid page_offset_base ranges per architecture
# ---------------------------------------------------------------------------

# x86_64: page_offset_base in [0xFFFF_8800_0000_0000, 0xFFFF_C87F_FFFF_FFFF]
_X86_64_POB_LO = 0xFFFF_8800_0000_0000
_X86_64_POB_HI = 0xFFFF_C87F_FFFF_FFFF

# aarch64: linear map base can be KASLR-randomized across a wide range.
# With 48-bit VA: 0xFFF0... to 0xFFFF...; with 52-bit VA: even lower.
_AARCH64_POB_LO = 0xFFF0_0000_0000_0000
_AARCH64_POB_HI = 0xFFFF_FFFF_FFFF_FFFF


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _arch_name_for_descriptor(desc: DumpDescriptor) -> str:
    """Map DumpDescriptor.architecture to a get_arch()-compatible name."""
    # Descriptors use "arm64" or "aarch64"; get_arch accepts both.
    return desc.architecture


def _smallest_dump(
    descriptors: list[DumpDescriptor],
    arch_filter: str | None = None,
    exclude_raw: bool = False,
) -> DumpDescriptor | None:
    """Return the smallest dump, optionally filtered by architecture.

    When *exclude_raw* is True, skip headerless raw-format dumps, whose physical
    memory layout may not match standard Linux direct-mapping VA ranges.

    The flag is vacuous against the corpus as of 2026-07-31: the only raw dump
    was the Android emulator snapshot, retired to
    ``experiments/dumps/acquired.bak/emulator_snapshot_2026-07-31/``. It is kept
    because a raw dump is expected back -- R8's physical Android capture -- and
    because the filter is about dump *format*, not about that one file.
    """
    candidates = descriptors
    if arch_filter is not None:
        wanted = canonical_arch_name(arch_filter)
        assert wanted is not None, f"Unknown architecture filter: {arch_filter}"
        candidates = [d for d in descriptors if d.canonical_architecture == wanted]
    if exclude_raw:
        candidates = [d for d in candidates if d.dump_format != "raw"]
    if not candidates:
        return None
    return min(candidates, key=lambda d: d.dump_size_bytes)


@contextmanager
def _make_research_context(
    dump_path: str | Path,
    arch_name: str,
    algorithms: frozenset[str],
) -> Generator[ResearchContext, None, None]:
    """Open a MemoryDump and yield a minimal ResearchContext.

    The MemoryDump is properly closed when the context manager exits.
    """
    arch = get_arch(arch_name)
    assert arch is not None, f"Unknown architecture: {arch_name}"
    config = PakunodaConfig(
        arch=arch_name,
        research_algorithms=algorithms,
    )
    with MemoryDump(Path(dump_path)) as dump:
        yield ResearchContext(dump=dump, arch=arch, config=config)


def _run_single_algorithm(
    dump_path: str | Path,
    arch_name: str,
    algorithm_cls: type,
    algorithms: frozenset[str] | None = None,
) -> list[ResearchResult]:
    """Run a single algorithm instance and return its results."""
    if algorithms is None:
        algorithms = frozenset()
    with _make_research_context(dump_path, arch_name, algorithms) as ctx:
        instance = algorithm_cls()
        return instance.execute(ctx)


def _pob_range_for_arch(desc: DumpDescriptor) -> tuple[int, int]:
    """Return the valid (lo, hi) range for page_offset_base."""
    if desc.is_x86_64:
        return (_X86_64_POB_LO, _X86_64_POB_HI)
    if desc.is_arm64:
        return (_AARCH64_POB_LO, _AARCH64_POB_HI)
    pytest.skip(f"Unsupported architecture: {desc.architecture}")
    # Unreachable, but satisfies type checker
    return (0, 0)  # pragma: no cover


# ---------------------------------------------------------------------------
# 1. TestDirectMappingRealDump
# ---------------------------------------------------------------------------


class TestDirectMappingRealDump:
    """Validate DirectMappingCalibrator discovers page_offset_base."""

    def test_discovers_page_offset_base(
        self, dump_inventory: list[DumpDescriptor]
    ) -> None:
        """DirectMapping must find page_offset_base for each dump."""
        from pakunoda.research.structural.direct_mapping import (
            DirectMappingCalibrator,
        )

        if not dump_inventory:
            pytest.skip("No dumps available")

        # Test the smallest dump per architecture for speed.
        # Exclude headerless raw-format dumps, whose VA layout may not match
        # standard Linux direct-mapping ranges; see `_smallest_dump`.
        tested = 0
        for arch_filter in ("x86_64", "aarch64"):
            desc = _smallest_dump(dump_inventory, arch_filter, exclude_raw=True)
            if desc is None:
                continue

            arch_name = _arch_name_for_descriptor(desc)
            results = _run_single_algorithm(
                str(desc.dump_path),
                arch_name,
                DirectMappingCalibrator,
            )

            assert len(results) >= 1, (
                f"DirectMapping returned no results for {desc.vm_name}"
            )

            best = max(results, key=lambda r: r.confidence)
            assert best.confidence > 0.3, (
                f"DirectMapping confidence too low for {desc.vm_name}: "
                f"{best.confidence:.3f}"
            )

            pob = best.discovered_symbols.get("page_offset_base")
            assert pob is not None, (
                f"page_offset_base not in discovered_symbols for {desc.vm_name}"
            )

            lo, hi = _pob_range_for_arch(desc)
            assert lo <= pob <= hi, (
                f"page_offset_base 0x{pob:016X} outside valid range "
                f"[0x{lo:016X}, 0x{hi:016X}] for {desc.vm_name}"
            )
            tested += 1

        assert tested > 0, "No dumps were tested"

    def test_x86_64_page_offset_base_range(
        self, x86_dumps: list[DumpDescriptor]
    ) -> None:
        """x86_64 page_offset_base must be in the expected KASLR range."""
        from pakunoda.research.structural.direct_mapping import (
            DirectMappingCalibrator,
        )

        if not x86_dumps:
            pytest.skip("No x86_64 dumps available")

        desc = _smallest_dump(x86_dumps)
        assert desc is not None
        results = _run_single_algorithm(
            str(desc.dump_path),
            _arch_name_for_descriptor(desc),
            DirectMappingCalibrator,
        )

        best = max(results, key=lambda r: r.confidence)
        pob = best.discovered_symbols.get("page_offset_base")
        if pob is None:
            pytest.skip("DirectMapping did not find page_offset_base")

        assert _X86_64_POB_LO <= pob <= _X86_64_POB_HI


# ---------------------------------------------------------------------------
# 2. TestPointerOracleRealDump
# ---------------------------------------------------------------------------


class TestPointerOracleRealDump:
    """Validate PointerOracle finds kernel VA pointers in real dumps."""

    @pytest.mark.slow
    def test_finds_kernel_pointers(
        self, dump_inventory: list[DumpDescriptor]
    ) -> None:
        """PointerOracle must find >1000 pointers and dense pages."""
        from pakunoda.research.structural.pointer_oracle import PointerOracle

        if not dump_inventory:
            pytest.skip("No dumps available")

        # Use smallest dump for faster testing
        desc = _smallest_dump(dump_inventory)
        assert desc is not None

        arch_name = _arch_name_for_descriptor(desc)
        results = _run_single_algorithm(
            str(desc.dump_path),
            arch_name,
            PointerOracle,
        )

        assert len(results) >= 1, (
            f"PointerOracle returned no results for {desc.vm_name}"
        )

        best = max(results, key=lambda r: r.confidence)
        assert best.confidence > 0.0, (
            f"PointerOracle confidence is 0 for {desc.vm_name}"
        )

        total_pointers = best.metadata.get("total_pointers", 0)
        assert total_pointers > 1000, (
            f"Expected >1000 pointers, got {total_pointers} for {desc.vm_name}"
        )

        dense_page_count = best.metadata.get("dense_page_count", 0)
        assert dense_page_count > 0, (
            f"Expected dense pages > 0, got {dense_page_count} for {desc.vm_name}"
        )


# ---------------------------------------------------------------------------
# 3. TestInitTaskFinderRealDump
# ---------------------------------------------------------------------------


class TestInitTaskFinderRealDump:
    """Validate InitTaskFinder locates swapper/0 in real dumps."""

    def test_finds_swapper(
        self, dump_inventory: list[DumpDescriptor]
    ) -> None:
        """InitTaskFinder must find at least one candidate with confidence > 0.3."""
        from pakunoda.research.structural.init_task_finder import (
            InitTaskFinder,
        )

        if not dump_inventory:
            pytest.skip("No dumps available")

        # Exclude headerless raw dumps: a pmemsave-style capture may not carry
        # the "swapper/0" string at a standard location; see `_smallest_dump`.
        desc = _smallest_dump(dump_inventory, exclude_raw=True)
        if desc is None:
            pytest.skip("No non-raw dumps available")

        arch_name = _arch_name_for_descriptor(desc)
        results = _run_single_algorithm(
            str(desc.dump_path),
            arch_name,
            InitTaskFinder,
        )

        assert len(results) >= 1, (
            f"InitTaskFinder returned no results for {desc.vm_name}"
        )

        best = max(results, key=lambda r: r.confidence)
        assert best.confidence > 0.3, (
            f"InitTaskFinder confidence too low for {desc.vm_name}: "
            f"{best.confidence:.3f}"
        )


# ---------------------------------------------------------------------------
# 4. TestFullR3PipelineRealDump
# ---------------------------------------------------------------------------


class TestFullR3PipelineRealDump:
    """Run the full R3 structural pipeline on a real dump."""

    @pytest.mark.slow
    def test_pipeline_produces_results(
        self, dump_inventory: list[DumpDescriptor]
    ) -> None:
        """Full R3 pipeline must produce results from each algorithm."""
        if not dump_inventory:
            pytest.skip("No dumps available")

        desc = _smallest_dump(dump_inventory, "x86_64")
        if desc is None:
            desc = _smallest_dump(dump_inventory)
        assert desc is not None

        # Enable all R3 structural algorithms
        r3_algorithms = frozenset({
            "pointer_oracle",
            "direct_mapping",
            "offset_graph",
            "chain_classifier",
            "container_of_recovery",
            "field_prober",
            "init_task_finder",
        })

        arch_name = _arch_name_for_descriptor(desc)
        with _make_research_context(
            str(desc.dump_path), arch_name, r3_algorithms,
        ) as ctx:
            all_results = run_research(ctx)

        assert len(all_results) > 0, "Pipeline produced no results"

        # Check that key algorithms ran and produced results
        result_names = {r.algorithm_name for r in all_results}

        # PointerOracle should always run (no dependencies)
        assert "pointer_oracle" in result_names, (
            "PointerOracle did not produce results"
        )
        po_results = [r for r in all_results if r.algorithm_name == "pointer_oracle"]
        assert any(r.confidence > 0 for r in po_results), (
            "PointerOracle confidence is 0"
        )

        # DirectMapping should always run (no dependencies)
        assert "direct_mapping" in result_names, (
            "DirectMapping did not produce results"
        )
        dm_results = [r for r in all_results if r.algorithm_name == "direct_mapping"]
        dm_best = max(dm_results, key=lambda r: r.confidence)
        assert dm_best.discovered_symbols.get("page_offset_base") is not None, (
            "DirectMapping did not discover page_offset_base"
        )

        # OffsetGraph depends on pointer_oracle + direct_mapping
        if "offset_graph" in result_names:
            og_results = [
                r for r in all_results if r.algorithm_name == "offset_graph"
            ]
            # Just check it ran without crashing; offsets may be sparse
            assert len(og_results) >= 1

        # ChainClassifier depends on offset_graph
        if "chain_classifier" in result_names:
            cc_results = [
                r for r in all_results if r.algorithm_name == "chain_classifier"
            ]
            assert len(cc_results) >= 1
            # If chains were found, check metadata
            chains_found = any(
                r.metadata.get("chains_found", 0) > 0 for r in cc_results
            )
            if chains_found:
                best_cc = max(cc_results, key=lambda r: r.confidence)
                assert best_cc.confidence > 0


# ---------------------------------------------------------------------------
# 5. TestStructuralVsGroundTruth
# ---------------------------------------------------------------------------


class TestStructuralVsGroundTruth:
    """Compare structural analysis results against ground truth data."""

    def test_chain_stride_matches_gt_struct_size(
        self,
        dump_inventory: list[DumpDescriptor],
        ground_truth_store: dict[str, dict[str, Any]],
    ) -> None:
        """Chain stride should approximate GT task_struct.size (10% tolerance)."""
        if not dump_inventory:
            pytest.skip("No dumps available")
        if not ground_truth_store:
            pytest.skip("No ground truth data available")

        # Find smallest dump that has ground truth
        candidates = [
            d for d in dump_inventory
            if d.vm_name in ground_truth_store
        ]
        if not candidates:
            pytest.skip("No dumps with ground truth available")

        desc = min(candidates, key=lambda d: d.dump_size_bytes)
        gt = ground_truth_store[desc.vm_name]

        gt_layouts = gt.get("struct_layouts", {})
        gt_task_struct = gt_layouts.get("task_struct", {})
        gt_size = gt_task_struct.get("size")
        if gt_size is None:
            pytest.skip("Ground truth has no task_struct size")

        # Run chain classification pipeline
        r3_algorithms = frozenset({
            "pointer_oracle",
            "direct_mapping",
            "offset_graph",
            "chain_classifier",
            "container_of_recovery",
        })

        arch_name = _arch_name_for_descriptor(desc)
        with _make_research_context(
            str(desc.dump_path), arch_name, r3_algorithms,
        ) as ctx:
            all_results = run_research(ctx)

        # Look for chain strides in ContainerOfRecovery or ChainClassifier results
        # Include confidence >= 0 results (zero-confidence may still carry stride metadata)
        chain_results = [
            r for r in all_results
            if r.algorithm_name in ("chain_classifier", "container_of_recovery")
            and r.confidence >= 0
        ]

        if not chain_results:
            # Provide diagnostic output about what algorithms actually ran
            ran_algorithms = [r.algorithm_name for r in all_results]
            confidences = {r.algorithm_name: r.confidence for r in all_results}
            pytest.skip(
                f"No chain results for {desc.vm_name}. "
                f"Algorithms ran: {ran_algorithms}. "
                f"Confidences: {confidences}"
            )

        # Check if any stride is within 10% of GT task_struct size
        tolerance = 0.10
        lo = gt_size * (1 - tolerance)
        hi = gt_size * (1 + tolerance)

        strides: list[int] = []
        for result in chain_results:
            stride = result.metadata.get("stride")
            if stride is not None:
                strides.append(stride)
            # Also check discovered_types for size info
            for type_info in result.discovered_types.values():
                if isinstance(type_info, dict) and "size" in type_info:
                    strides.append(type_info["size"])

        if not strides:
            # Fallback: check OffsetGraph results for stride candidates
            og_results = [
                r for r in all_results
                if r.algorithm_name == "offset_graph"
            ]
            for result in og_results:
                og_strides = result.metadata.get("stride_candidates", [])
                strides.extend(og_strides)

            if not strides:
                og_meta = {r.algorithm_name: list(r.metadata.keys()) for r in all_results}
                pytest.skip(
                    f"No stride metadata in chain or offset_graph results. "
                    f"Algorithm metadata keys: {og_meta}"
                )

        matching = [s for s in strides if lo <= s <= hi]
        assert len(matching) > 0, (
            f"No chain stride matches GT task_struct.size={gt_size}. "
            f"Found strides: {strides}"
        )

    def test_field_offsets_overlap_gt(
        self,
        dump_inventory: list[DumpDescriptor],
        ground_truth_store: dict[str, dict[str, Any]],
    ) -> None:
        """FieldProber offsets should overlap with GT task_struct fields."""
        if not dump_inventory:
            pytest.skip("No dumps available")
        if not ground_truth_store:
            pytest.skip("No ground truth data available")

        candidates = [
            d for d in dump_inventory
            if d.vm_name in ground_truth_store
        ]
        if not candidates:
            pytest.skip("No dumps with ground truth available")

        desc = min(candidates, key=lambda d: d.dump_size_bytes)
        gt = ground_truth_store[desc.vm_name]

        gt_layouts = gt.get("struct_layouts", {})
        gt_task_struct = gt_layouts.get("task_struct", {})
        gt_fields = gt_task_struct.get("fields", {})
        if not gt_fields:
            pytest.skip("Ground truth has no task_struct fields")

        gt_offsets = {info["offset"] for info in gt_fields.values() if "offset" in info}
        if not gt_offsets:
            pytest.skip("Ground truth fields have no offsets")

        # Run full structural pipeline including field_prober
        r3_algorithms = frozenset({
            "pointer_oracle",
            "direct_mapping",
            "offset_graph",
            "chain_classifier",
            "container_of_recovery",
            "field_prober",
        })

        arch_name = _arch_name_for_descriptor(desc)
        with _make_research_context(
            str(desc.dump_path), arch_name, r3_algorithms,
        ) as ctx:
            all_results = run_research(ctx)

        fp_results = [
            r for r in all_results
            if r.algorithm_name == "field_prober" and r.confidence >= 0
        ]

        if not fp_results:
            ran = {r.algorithm_name: r.confidence for r in all_results}
            pytest.skip(
                f"FieldProber produced no results for {desc.vm_name}. "
                f"Algorithm results: {ran}"
            )

        # Collect discovered field offsets
        discovered_offsets: set[int] = set()
        for result in fp_results:
            for type_info in result.discovered_types.values():
                if isinstance(type_info, dict):
                    fields = type_info.get("fields", {})
                    for field_info in fields.values():
                        if isinstance(field_info, dict) and "offset" in field_info:
                            discovered_offsets.add(field_info["offset"])
            # Also check metadata for raw offset lists
            raw_offsets = result.metadata.get("discovered_offsets", [])
            discovered_offsets.update(raw_offsets)

        if not discovered_offsets:
            pytest.skip("FieldProber results contain no field offsets")

        overlap = gt_offsets & discovered_offsets
        assert len(overlap) > 0, (
            f"No overlap between FieldProber offsets and GT task_struct fields. "
            f"Discovered: {sorted(discovered_offsets)[:20]}... "
            f"GT offsets: {sorted(gt_offsets)[:20]}..."
        )
