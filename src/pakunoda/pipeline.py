"""Sequential pipeline orchestrator.

Ties all components together: scan -> parse -> generate.
NOT threaded (mmap is not thread-safe; scanning is CPU-bound).

Error handling follows abort/skip/degrade decision table:
- MemoryMapError: ABORT
- ArchDetectionError + no override: ABORT
- BTF scan no candidates: ABORT (ISF without types is useless)
- BTF parse corrupted: SKIP candidate, try next
- Kallsyms not found: DEGRADE (types-only ISF + warning)
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pakunoda.arch.base import ArchDefinition, Endianness
from pakunoda.arch.detection import detect_arch_from_banner
from pakunoda.arch.registry import get_arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.type_store import TypeStore
from pakunoda.errors import (
    ArchDetectionError,
    MemoryAccessError,
    PakunodaError,
    ParseError,
)
from pakunoda.generators.isf_generator import ISFGenerator
from pakunoda.research.base import ResearchContext, ResearchResult
from pakunoda.generators.isf_validator import validate_isf
from pakunoda.parsers.btf.parser import BTFParser, BTFTypeTable
from pakunoda.scanners.btf_scanner import BTFScanner
from pakunoda.scanners.dtb_scanner import DTBScanner
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
from pakunoda.scanners.linux_banner_scanner import LinuxBannerScanner

logger = logging.getLogger(__name__)

# ARM64 VA_BITS=48: boundary between the linear/direct map (below) and
# the kernel image map (above).  Used to distinguish kernel-image VAs
# from linear-map VAs when synthesizing data symbols.
_KIMAGE_VA_FLOOR = 0xFFFF_8000_0000_0000


@dataclass
class PipelineResult:
    """Result of a complete extraction pipeline run."""

    success: bool = False
    isf_json: dict[str, Any] | None = None
    type_store: TypeStore | None = None
    scan_results: list[ScanResult] = field(default_factory=list)
    architecture: ArchDefinition | None = None
    kernel_version: str | None = None
    banner_bytes: bytes | None = None
    research_results: list[ResearchResult] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class InitTaskResult:
    """Result of init_task VA synthesis, including data needed for pointer-following."""

    va: int  # de-shifted VA for ISF
    phys: int  # physical address (for pointer following)
    va_to_pa_delta: int  # runtime_VA - phys (for VA->PA conversion)


def _btf_member_offset(
    btf_table: BTFTypeTable, struct_name: str, field_name: str,
) -> int | None:
    """Return the byte offset of *field_name* within *struct_name*, or None.

    Handles anonymous inner structs (common in modern kernels where
    mm_struct wraps its real fields inside an unnamed struct).  Searches
    up to one level of anonymous nesting.
    """
    from pakunoda.parsers.btf.kinds import BTFKind

    for t in btf_table.get_by_name(struct_name):
        if t.kind == BTFKind.STRUCT and t.members:
            # Direct member lookup.
            for m in t.members:
                if m.name == field_name and m.bit_size == 0:
                    return m.bit_offset // 8

            # Search inside anonymous inner structs (one level deep).
            for m in t.members:
                if not m.name or m.name.startswith("unnamed") or m.is_anonymous:
                    inner = btf_table[m.type_id]
                    if inner.kind == BTFKind.STRUCT and inner.members:
                        parent_off = m.bit_offset
                        for im in inner.members:
                            if im.name == field_name and im.bit_size == 0:
                                return (parent_off + im.bit_offset) // 8
            break  # only check first STRUCT definition
    return None


class Pipeline:
    """Sequential extraction pipeline: scan -> parse -> generate."""

    def run(
        self,
        dump_path: Path,
        config: PakunodaConfig | None = None,
    ) -> PipelineResult:
        """Run the full extraction pipeline."""
        if config is None:
            config = PakunodaConfig()

        result = PipelineResult()
        total_start = time.monotonic()

        try:
            self._execute(dump_path, config, result)
        except MemoryAccessError as e:
            result.errors.append(f"Fatal: {e}")
            logger.error("Pipeline aborted: %s", e)
        except PakunodaError as e:
            result.errors.append(str(e))
            logger.error("Pipeline error: %s", e)
        except Exception as e:
            result.errors.append(f"Unexpected error: {e}")
            logger.exception("Pipeline crashed")

        result.timings["total"] = time.monotonic() - total_start
        return result

    def _execute(
        self,
        dump_path: Path,
        config: PakunodaConfig,
        result: PipelineResult,
    ) -> None:
        """Internal pipeline execution."""

        # Step 1: Open dump
        with MemoryDump(dump_path) as dump:
            logger.info("Opened dump: %s (%d bytes)", dump_path, len(dump))

            # Step 2: Discovery wave — banner + DTB + arch detection
            t0 = time.monotonic()
            arch = self._discovery_wave(dump, config, result)
            result.timings["discovery_wave"] = time.monotonic() - t0
            result.architecture = arch

            # Step 2.5: Run Mode A (ACCELERATE) research if enabled
            narrowed_scan_regions: list[tuple[int, int]] = []
            if config.is_research_active("pointer_oracle") and arch is not None:
                from pakunoda.research.structural.pointer_oracle import PointerOracle

                t0 = time.monotonic()
                accel_context = ResearchContext(
                    dump=dump,
                    arch=arch,
                    config=config,
                    scan_results=list(result.scan_results),
                    banner_bytes=result.banner_bytes,
                    kernel_version=result.kernel_version,
                )
                oracle = PointerOracle()
                accel_results = oracle.execute(accel_context)
                result.research_results.extend(accel_results)
                result.timings["research_accelerate"] = time.monotonic() - t0

                # Extract narrowed regions from results
                for r in accel_results:
                    if r.narrowed_regions:
                        narrowed_scan_regions.extend(r.narrowed_regions)
                        logger.info(
                            "PointerOracle narrowed scan to %d regions",
                            len(r.narrowed_regions),
                        )

            # Step 3: Scan for BTF (skipped if --no-btf / skip_btf)
            banner_hints = [
                sr.offset for sr in result.scan_results
                if sr.scanner_name == "linux_banner"
            ]
            btf_results: list[ScanResult] = []
            if not config.skip_btf:
                t0 = time.monotonic()
                btf_scanner = BTFScanner(
                    banner_phys_hints=banner_hints,
                    narrowed_scan_regions=(
                        narrowed_scan_regions if narrowed_scan_regions else None
                    ),
                )
                btf_results = btf_scanner.scan(dump, arch, config)
                result.scan_results.extend(btf_results)
                result.timings["btf_scan"] = time.monotonic() - t0
            else:
                logger.info("BTF scanning skipped (--no-btf mode)")

            if not btf_results:
                # No-BTF fallback: try profile selection via struct detection
                isf_json = self._no_btf_fallback(dump, arch, config, result)
                if isf_json is not None:
                    result.isf_json = isf_json
                    result.success = True
                    return
                # WS8: structural recovery as last resort
                if config.research_enabled and arch is not None:
                    isf_json = self._ws8_structural_recovery(
                        dump, arch, config, result,
                    )
                    if isf_json is not None:
                        result.isf_json = isf_json
                        result.success = True
                        return
                result.errors.append(
                    "No BTF blob found and all fallbacks failed. "
                    "The kernel may not have CONFIG_DEBUG_INFO_BTF=y."
                )
                return

            # Step 4: Parse BTF — try candidates in confidence order
            t0 = time.monotonic()
            btf_table = None
            endianness = arch.endianness if arch else Endianness.LITTLE
            parser = BTFParser(endianness=endianness)

            # (scan_result, type_table, named_struct_count)
            parsed_candidates: list[tuple[ScanResult, BTFTypeTable, int]] = []
            for btf_result in btf_results:
                if btf_result.data is None:
                    continue
                try:
                    table = parser.parse(btf_result.data)
                    n_named = len(table.structs) + len(table.unions)
                    logger.info(
                        "Parsed BTF at %#x: %d types, %d named structs/unions",
                        btf_result.offset, len(table), n_named,
                    )
                    parsed_candidates.append((btf_result, table, n_named))
                except ParseError as e:
                    logger.warning(
                        "BTF at %#x parse failed: %s", btf_result.offset, e
                    )
                    result.warnings.append(
                        f"BTF at {btf_result.offset:#x} corrupted: {e}"
                    )
            result.timings["btf_parse"] = time.monotonic() - t0

            if parsed_candidates:
                parsed_candidates.sort(key=lambda c: c[2], reverse=True)
                best_scan, btf_table, best_named = parsed_candidates[0]
                logger.info(
                    "Selected BTF at %#x: %d named structs/unions "
                    "(best of %d candidates)",
                    best_scan.offset, best_named, len(parsed_candidates),
                )
                if best_named == 0:
                    result.warnings.append(
                        "Best BTF candidate has 0 named types. "
                        "ISF will lack user types."
                    )
            if not parsed_candidates:
                # Mode C: Try research structural analysis as BTF alternative
                if config.research_enabled and arch is not None:
                    from pakunoda.research.research_type_table import ResearchTypeTable
                    from pakunoda.research.runner import run_research

                    logger.info("BTF parse failed; attempting Mode C structural analysis")
                    t0_mc = time.monotonic()
                    mode_c_context = ResearchContext(
                        dump=dump,
                        arch=arch,
                        config=config,
                        scan_results=list(result.scan_results),
                        banner_bytes=result.banner_bytes,
                        kernel_version=result.kernel_version,
                    )
                    # Pre-populate prior research from earlier Mode A
                    for r in result.research_results:
                        if r.algorithm_name not in mode_c_context.prior_research:
                            mode_c_context.prior_research[r.algorithm_name] = []
                        mode_c_context.prior_research[r.algorithm_name].append(r)

                    mode_c_results = run_research(mode_c_context)
                    result.research_results.extend(mode_c_results)
                    result.timings["research_mode_c"] = time.monotonic() - t0_mc

                    # Check if structural analysis discovered any types
                    for r in mode_c_results:
                        if r.discovered_types:
                            btf_table = ResearchTypeTable(r.discovered_types)
                            result.warnings.append(
                                f"Using research-discovered types ({len(btf_table.structs)} structs) — no BTF available"
                            )
                            logger.info(
                                "Mode C: ResearchTypeTable with %d types",
                                len(btf_table),
                            )
                            break

                if btf_table is None:
                    # WS8: try structural recovery before giving up
                    if config.research_enabled and arch is not None:
                        isf_json = self._ws8_structural_recovery(
                            dump, arch, config, result,
                        )
                        if isf_json is not None:
                            result.isf_json = isf_json
                            result.success = True
                            return
                    result.errors.append(
                        "All BTF candidates failed to parse and recovery failed"
                    )
                    return

            # Step 5: Scan for kallsyms
            # Pass one banner location per unique kernel version so the
            # scanner searches near the actual kernel load address,
            # which may be outside the default [16MB, 1GB] region.
            # Dedup by version to avoid scanning the same region for
            # duplicate banners of the same kernel.
            version_hints: dict[str, int] = {}
            for sr in result.scan_results:
                if sr.scanner_name == "linux_banner":
                    ver = str(sr.metadata.get("kernel_version", ""))
                    if ver not in version_hints:
                        version_hints[ver] = sr.offset
            # Use BTF candidate offsets as additional search anchors.
            # On ARM64 with full physical KASLR the canonical .rodata can
            # sit hundreds of MB away from any non-canonical banner copy,
            # so banner hints alone miss kallsyms. The vmlinux BTF blob
            # is unambiguous and co-located with kallsyms in .rodata, so
            # it's a much stronger anchor.
            btf_phys_hints = [sr.offset for sr in btf_results]
            symbols: dict[str, int] = {}
            kaslr_shift = 0
            kallsyms_results: list[ScanResult] = []
            t0 = time.monotonic()
            try:
                kallsyms_scanner = KallsymsScanner(
                    banner_phys_hints=list(version_hints.values()),
                    btf_phys_hints=btf_phys_hints,
                )
                if kallsyms_scanner.can_run(dump, arch):
                    kallsyms_results = kallsyms_scanner.scan(dump, arch, config)
                    result.scan_results.extend(kallsyms_results)
                    if kallsyms_results:
                        best = kallsyms_results[0]
                        syms = best.metadata.get("symbols", {})
                        if isinstance(syms, dict):
                            symbols = syms
                            logger.info("Found %d kallsyms symbols", len(symbols))
                            # Check that critical Vol3 symbols are present
                            from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS
                            missing = [s for s in VOL3_REQUIRED_SYMBOLS if s not in symbols]
                            if missing:
                                logger.warning(
                                    "%d Vol3-required symbols missing: %s",
                                    len(missing), ", ".join(missing[:10]),
                                )
                            # De-shift KASLR: Vol3 expects un-randomized addresses
                            if arch is not None:
                                kaslr_shift = arch.compute_kaslr_shift(symbols)
                                if kaslr_shift > 0:
                                    symbols = {k: v - kaslr_shift for k, v in symbols.items()}
                                    logger.info("De-shifted KASLR offset: 0x%x", kaslr_shift)
                    else:
                        result.warnings.append(
                            "Kallsyms not found. ISF will lack symbol addresses."
                        )
            except PakunodaError as e:
                result.warnings.append(f"Kallsyms scan failed: {e}")
                logger.warning("Kallsyms failed: %s", e)
            result.timings["kallsyms"] = time.monotonic() - t0

            # Step 5.5 (A10): Revalidate banner against BTF/kallsyms anchors.
            # On ARM64 or when stale banners are in page cache, the
            # highest-confidence banner may be >128 MB from .rodata
            # anchors. If a closer candidate exists, switch to it.
            self._revalidate_banner_proximity(
                result, btf_results, kallsyms_results
            )

            # Step 5.6: Run research algorithms if enabled
            if config.research_enabled and arch is not None:
                research_context = ResearchContext(
                    dump=dump,
                    arch=arch,
                    config=config,
                    btf_table=btf_table,
                    symbols=symbols,
                    scan_results=list(result.scan_results),
                    banner_bytes=result.banner_bytes,
                    kernel_version=result.kernel_version,
                )

                # Pre-populate results from Mode A algorithms that already ran
                for r in result.research_results:
                    if r.algorithm_name not in research_context.prior_research:
                        research_context.prior_research[r.algorithm_name] = []
                    research_context.prior_research[r.algorithm_name].append(r)

                t0 = time.monotonic()
                from pakunoda.research.runner import run_research
                research_results = run_research(research_context)
                result.research_results.extend(research_results)
                result.timings["research"] = time.monotonic() - t0

                # Merge any research-discovered symbols into symbols dict
                for r in research_results:
                    if r.discovered_symbols:
                        for sym_name, sym_addr in r.discovered_symbols.items():
                            if sym_name not in symbols:
                                symbols[sym_name] = sym_addr
                                logger.info(
                                    "Research discovered symbol: %s = %#x",
                                    sym_name, sym_addr,
                                )

            # Synthesize init_task VA if absent from kallsyms.
            # CONFIG_KALLSYMS_ALL=n kernels lack data symbols like init_task.
            # Vol3 requires init_task to walk the process list.
            init_task_result: InitTaskResult | None = None
            if "init_task" not in symbols and arch is not None:
                t0 = time.monotonic()
                init_task_result = self._synthesize_init_task_va(
                    dump, arch, kaslr_shift, symbols,
                    btf_table=btf_table,
                )
                if init_task_result is not None:
                    symbols["init_task"] = init_task_result.va
                    logger.info(
                        "Synthesized init_task VA: %#x "
                        "(CONFIG_KALLSYMS_ALL=n workaround)",
                        init_task_result.va,
                    )
                else:
                    result.warnings.append(
                        "init_task absent from kallsyms and VA synthesis "
                        "failed. Vol3 will lack process listing."
                    )
                result.timings["init_task_synthesis"] = time.monotonic() - t0

            # Synthesize data symbols via pointer-following from init_task.
            # When CONFIG_KALLSYMS_ALL=n, data symbols like init_files and
            # swapper_pg_dir are absent from kallsyms. Vol3 ARM64 automagic
            # requires init_files (ASLR shift) and swapper_pg_dir (DTB).
            # We follow pointers: init_task.files -> init_files,
            # init_task.active_mm -> init_mm -> pgd -> swapper_pg_dir,
            # init_task.nsproxy -> nsproxy.net_ns -> init_net.
            # Also scans .data near init_task for the modules list_head.
            if init_task_result is not None and btf_table is not None:
                needed = (
                    {"init_files", "swapper_pg_dir", "init_mm",
                     "init_net", "modules"}
                    - symbols.keys()
                )
                if needed:
                    assert arch is not None  # guaranteed by init_task gate
                    t0 = time.monotonic()
                    data_syms = self._synthesize_data_symbols(
                        dump, arch, init_task_result, kaslr_shift, btf_table,
                    )
                    for sym_name, sym_addr in data_syms.items():
                        if sym_name not in symbols:
                            symbols[sym_name] = sym_addr
                            logger.info(
                                "Synthesized %s via pointer-following: %#x",
                                sym_name, sym_addr,
                            )
                    result.timings["data_symbol_synthesis"] = (
                        time.monotonic() - t0
                    )

            # Synthesize linux_banner VA if kallsyms missed it.
            # Vol3 ARM64 automagic uses linux_banner.address to compute
            # VA_BITS: va_bits = (addr ^ (2^64 - 1)).bit_length() + 1.
            # With address=0 this gives VA_BITS=65 → translation fails.
            # We compute the real VA from the banner's physical scan
            # address + the kernel-image VA-to-PA delta from init_task.
            #
            # Complication: the dump may contain multiple copies of the
            # banner string (dmesg log buffer, /proc/version, loaded
            # modules).  Only the copy in the kernel image's .rodata
            # section has the correct VA.  We identify it by checking
            # that phys + delta lands in the kernel-image VA range
            # (≥ 0xffff_8000… on ARM64 VA_BITS=48).
            if result.banner_bytes and "linux_banner" not in symbols:
                banner_va = self._compute_banner_va(
                    result, init_task_result, arch, kaslr_shift,
                )
                symbols["linux_banner"] = banner_va

            # Step 6: Generate ISF (arch guaranteed non-None by _discovery_wave)
            t0 = time.monotonic()
            assert arch is not None
            assert btf_table is not None
            generator = ISFGenerator(
                btf_table=btf_table,
                arch=arch,
                symbols=symbols if symbols else None,
                banner_bytes=result.banner_bytes,
            )
            type_store = generator.generate()
            result.type_store = type_store
            result.timings["isf_generate"] = time.monotonic() - t0

            # Step 7: Validate
            isf_dict = type_store.to_isf_dict()
            validation = validate_isf(isf_dict)
            for w in validation.warnings:
                result.warnings.append(f"Validation: {w}")
            if validation.errors:
                for err in validation.errors:
                    result.errors.append(f"Validation: {err}")

            result.isf_json = isf_dict
            result.success = True

    def _discovery_wave(
        self,
        dump: MemoryDump,
        config: PakunodaConfig,
        result: PipelineResult,
    ) -> ArchDefinition | None:
        """Run discovery scanners: banner + DTB -> arch detection."""
        arch: ArchDefinition | None = None

        # User-specified architecture
        if config.arch != "auto":
            arch = get_arch(config.arch)
            if arch is None:
                raise ArchDetectionError(
                    f"Unknown architecture: {config.arch}. "
                    f"Supported: x86_64, aarch64"
                )

        # Always run banner scan (needed for kernel_version and banner_bytes)
        banner_scanner = LinuxBannerScanner()
        banner_results = banner_scanner.scan(dump, arch, config)
        result.scan_results.extend(banner_results)

        if banner_results:
            banner_results.sort(
                key=lambda r: (
                    r.confidence,
                    "has_build_number" in r.evidence,
                    "has_timestamp" in r.evidence,
                    "clean_termination" in r.evidence,
                ),
                reverse=True,
            )
            best_banner = banner_results[0]
            banner_text = best_banner.metadata.get("banner_text", "")
            result.banner_bytes = best_banner.data
            result.kernel_version = str(
                best_banner.metadata.get("kernel_version", "")
            )

            # Detect arch from banner (only if not explicitly specified)
            if arch is None:
                detected = detect_arch_from_banner(str(banner_text))
                if detected:
                    arch = detected
                    logger.info("Detected arch from banner: %s", arch.name)

        # DTB scan (useful for ARM64, skipped on x86)
        dtb_scanner = DTBScanner()
        dtb_results: list[ScanResult] = []
        if dtb_scanner.can_run(dump, arch):
            dtb_results = dtb_scanner.scan(dump, arch, config)
            result.scan_results.extend(dtb_results)

        if dtb_results and hasattr(arch, 'with_dram_ranges'):
            best_dtb = dtb_results[0]
            dram_base = best_dtb.metadata.get("dram_base")
            if dram_base is not None:
                logger.info(
                    "DTB detected SoC: %s, DRAM base: %#x",
                    best_dtb.metadata.get("soc_vendor", "unknown"),
                    dram_base,
                )

        # Default to x86_64 if nothing detected
        if arch is None:
            from pakunoda.arch.registry import X86_64
            arch = X86_64
            result.warnings.append(
                "Could not detect architecture; defaulting to x86_64. "
                "Specify --arch if this is wrong."
            )

        return arch

    # ------------------------------------------------------------------
    # A10: Banner proximity revalidation
    # ------------------------------------------------------------------

    _BANNER_ISOLATION_RADIUS = 128 * 1024 * 1024  # 128 MB

    def _revalidate_banner_proximity(
        self,
        result: PipelineResult,
        btf_results: list[ScanResult],
        kallsyms_results: list[ScanResult],
    ) -> None:
        """A10: reject the selected banner if it is isolated from anchors.

        After BTF and kallsyms scans complete, their physical addresses
        serve as ground-truth .rodata anchors. If the highest-confidence
        banner is >128 MB from every anchor AND another banner candidate
        is closer, switch to that candidate and update the result's
        banner_bytes, kernel_version, and scan_results ordering.

        When all banners are equally isolated (e.g. no BTF / no kallsyms),
        the original selection stands — this filter only acts when
        proximity evidence is available AND contradicts the initial pick.
        """
        banner_candidates = [
            sr for sr in result.scan_results
            if sr.scanner_name == "linux_banner"
        ]
        if len(banner_candidates) < 2:
            return  # nothing to revalidate

        anchors = [sr.offset for sr in btf_results] + [
            sr.offset for sr in kallsyms_results
        ]
        if not anchors:
            return  # no ground-truth anchors to compare against

        def min_distance(banner_phys: int) -> int:
            return min(abs(banner_phys - a) for a in anchors)

        current_best = banner_candidates[0]
        current_dist = min_distance(current_best.offset)

        if current_dist <= self._BANNER_ISOLATION_RADIUS:
            return  # current selection is fine

        # Find the closest alternative.
        closest = min(banner_candidates, key=lambda sr: min_distance(sr.offset))
        closest_dist = min_distance(closest.offset)

        if closest_dist >= current_dist:
            return  # no better candidate available

        # Switch to the closer banner.
        logger.warning(
            "A10: re-selecting banner at phys %#x (%.1f MB from nearest anchor) "
            "over previous best at %#x (%.1f MB away)",
            closest.offset,
            closest_dist / (1024 * 1024),
            current_best.offset,
            current_dist / (1024 * 1024),
        )
        result.banner_bytes = closest.data
        result.kernel_version = str(
            closest.metadata.get("kernel_version", "")
        )
        result.warnings.append(
            f"A10: banner re-selected from {current_best.offset:#x} "
            f"to {closest.offset:#x} (closer to .rodata anchors)"
        )

    # ------------------------------------------------------------------
    # WS8: Structural type recovery (last-resort fallback)
    # ------------------------------------------------------------------

    def _ws8_structural_recovery(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        config: PakunodaConfig,
        result: PipelineResult,
    ) -> dict[str, Any] | None:
        """Reconstruct types structurally when both BTF and profile fail.

        Runs the full structural pipeline (PointerOracle -> ChainClassifier
        -> FieldProber) combined with ProfileHMM in COMPLEMENT mode, then
        uses TypeLabeler and FieldMapper to name recovered types.

        Returns ISF JSON dict, or None on failure.
        """
        from pakunoda.research.research_type_table import ResearchTypeTable
        from pakunoda.research.runner import run_research
        from pakunoda.research.structural.field_mapper import FieldMapper
        from pakunoda.research.structural.type_labeler import TypeLabeler

        logger.info("WS8: attempting structural recovery (no BTF, no profile)")
        t0 = time.monotonic()

        ws8_context = ResearchContext(
            dump=dump,
            arch=arch,
            config=config,
            scan_results=list(result.scan_results),
            banner_bytes=result.banner_bytes,
            kernel_version=result.kernel_version,
        )
        # Carry forward prior research results.
        for r in result.research_results:
            ws8_context.prior_research.setdefault(r.algorithm_name, []).append(r)

        ws8_results = run_research(ws8_context)
        result.research_results.extend(ws8_results)

        # Collect FieldProber and ProfileHMM discovered types.
        fp_types: dict[str, dict[str, Any]] = {}
        hmm_types: dict[str, dict[str, Any]] = {}
        for r in ws8_results:
            if r.algorithm_name == "field_prober" and r.discovered_types:
                fp_types.update(r.discovered_types)
            elif r.algorithm_name == "profile_hmm" and r.discovered_types:
                hmm_types.update(r.discovered_types)

        if not fp_types and not hmm_types:
            logger.warning("WS8: no types recovered from structural analysis or HMM")
            result.warnings.append("WS8 structural recovery found no types")
            result.timings["ws8_structural_recovery"] = time.monotonic() - t0
            return None

        # TypeLabeler: match anonymous chains to HMM names.
        labeled = TypeLabeler().label(fp_types, hmm_types)

        # FieldMapper: assign real field names from conservation data.
        mapped, field_overrides = FieldMapper().map_fields(labeled)

        rtt = ResearchTypeTable(mapped, field_name_overrides=field_overrides)
        if not rtt.structs:
            logger.warning("WS8: ResearchTypeTable produced no structs")
            result.timings["ws8_structural_recovery"] = time.monotonic() - t0
            return None

        # Extract kallsyms if available from earlier scan results.
        symbols: dict[str, int] | None = None
        for sr in result.scan_results:
            if sr.scanner_name == "kallsyms_scanner":
                syms = sr.metadata.get("symbols", {})
                if isinstance(syms, dict) and syms:
                    symbols = syms
                    if arch is not None:
                        kaslr_shift = arch.compute_kaslr_shift(symbols)
                        if kaslr_shift > 0:
                            symbols = {k: v - kaslr_shift for k, v in symbols.items()}
                    break

        generator = ISFGenerator(
            btf_table=rtt,
            arch=arch,
            symbols=symbols,
            banner_bytes=result.banner_bytes,
        )
        type_store = generator.generate()
        isf_dict = type_store.to_isf_dict()

        result.timings["ws8_structural_recovery"] = time.monotonic() - t0
        result.metadata["ws8_recovery"] = True
        result.warnings.append(
            f"WS8: Structural recovery produced {len(rtt.structs)} types. "
            "Layouts are approximate."
        )
        logger.info(
            "WS8: structural recovery produced %d types in %.1fs",
            len(rtt.structs), time.monotonic() - t0,
        )
        return isf_dict

    # ------------------------------------------------------------------
    # No-BTF fallback: version-based profile selection
    # ------------------------------------------------------------------

    _PROFILE_MANIFEST_PATH = Path.home() / ".cache/pakunoda/profile_manifest.json"
    _ISF_CACHE_DIR = Path.home() / ".cache/pakunoda/isf_profiles"

    def _no_btf_fallback(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        config: PakunodaConfig,
        result: PipelineResult,
    ) -> dict[str, Any] | None:
        """Fallback when BTF is absent: detect init_task, select profile.

        Uses InitTaskFinder (string search for "swapper/0") to locate
        init_task without any BTF or prior knowledge. Then selects the
        closest-version profile from the manifest and returns its ISF
        JSON dict.

        Returns the selected ISF JSON dict, or None on failure.
        """
        logger.info("No BTF found — attempting no-BTF fallback via profile selection")
        t0 = time.monotonic()

        init_task_phys = self._find_init_task_blind(dump, arch, result=result)
        if init_task_phys is None:
            logger.warning("No-BTF fallback: could not locate init_task")
            result.warnings.append(
                "No-BTF fallback failed: init_task not found via swapper/0 scan"
            )
            return None

        logger.info("No-BTF fallback: init_task at %#x", init_task_phys)
        result.timings["no_btf_init_task"] = time.monotonic() - t0

        # Store the detected address for downstream consumers
        result.metadata["init_task_phys"] = init_task_phys
        result.metadata["no_btf_fallback"] = True

        # Select and load the closest-version profile ISF.
        dump_version = result.kernel_version or ""
        if not dump_version:
            result.warnings.append(
                "No-BTF fallback: no kernel version detected from banner, "
                "cannot select profile."
            )
            return None

        t0 = time.monotonic()
        profile = self._select_profile_from_manifest(dump_version)
        if profile is None:
            # Secondary fallback: try closest profile + live kallsyms
            return self._no_btf_best_effort_fallback(
                dump, arch, config, result, dump_version,
            )

        logger.info(
            "No-BTF fallback: selected profile '%s' (version %s, distro %s)",
            profile.get("filename", "?"),
            profile.get("kernel_version", "?"),
            profile.get("distro", "?"),
        )

        isf_dict = self._load_profile_isf(profile)
        if isf_dict is None:
            result.warnings.append(
                f"No-BTF fallback: failed to load ISF for profile "
                f"'{profile.get('filename', '?')}'"
            )
            return None

        result.timings["no_btf_profile_select"] = time.monotonic() - t0

        # Try extracting live kallsyms to replace profile's static symbols.
        # Profile symbols have addresses from a reference vmlinux which may
        # differ from the running kernel (different patch version, KASLR).
        try:
            from pakunoda.scanners.kallsyms_scanner import KallsymsScanner
            from pakunoda.generators.known_symbols import get_symbol_type

            banner_hints = [
                sr.offset for sr in result.scan_results
                if sr.scanner_name == "linux_banner"
            ]
            ks = KallsymsScanner(
                banner_phys_hints=banner_hints, btf_phys_hints=[]
            )
            if ks.can_run(dump, arch):
                ks_results = ks.scan(dump, arch, config)
                if ks_results:
                    syms = ks_results[0].metadata.get("symbols", {})
                    if isinstance(syms, dict) and syms:
                        # De-shift KASLR: Vol3 expects base addresses
                        if arch is not None:
                            kaslr_shift = arch.compute_kaslr_shift(syms)
                            if kaslr_shift > 0:
                                syms = {
                                    k: v - kaslr_shift for k, v in syms.items()
                                }
                                logger.info(
                                    "De-shifted KASLR offset: 0x%x", kaslr_shift
                                )
                        isf_dict["symbols"] = {
                            name: {"address": addr, "type": get_symbol_type(name)}
                            for name, addr in syms.items()
                        }
                        logger.info(
                            "No-BTF profile: %d live kallsyms symbols injected "
                            "(replacing profile addresses)",
                            len(syms),
                        )
        except Exception as exc:
            logger.warning("Kallsyms extraction in profile path failed: %s", exc)

        # Stamp the dump's actual banner as constant_data so Vol3 can
        # match this ISF to the dump via linux_banner.
        if result.banner_bytes and "symbols" in isf_dict:
            self._stamp_banner_constant_data(isf_dict, result.banner_bytes)

        result.metadata["profile_selected"] = profile.get("filename", "?")
        result.metadata["profile_version"] = profile.get("kernel_version", "?")
        result.warnings.append(
            f"No BTF available. Using version-matched profile "
            f"'{profile.get('filename', '?')}' (version "
            f"{profile.get('kernel_version', '?')}). Struct layouts may "
            f"differ from the running kernel if CONFIG options differ."
        )
        return isf_dict

    def _no_btf_best_effort_fallback(
        self,
        dump: "MemoryDump",
        arch: "ArchDefinition | None",
        config: "PakunodaConfig",
        result: "PipelineResult",
        dump_version: str,
    ) -> dict[str, Any] | None:
        """Secondary no-BTF fallback: closest profile types + live kallsyms.

        When exact profile selection fails, this method:
        1. Finds the closest profile (relaxed version matching)
        2. Extracts live kallsyms symbols from the dump
        3. Combines: profile types + live symbols + dump banner
        """
        logger.warning(
            "No exact profile match for '%s' — attempting best-effort ISF",
            dump_version,
        )

        # Find closest profile (relax major.minor requirement)
        closest = self._select_closest_profile(dump_version)
        if closest is None:
            result.warnings.append(
                f"No-BTF fallback: no profile found matching version "
                f"'{dump_version}' in manifest (not even approximate)."
            )
            return None

        isf_dict = self._load_profile_isf(closest)
        if isf_dict is None:
            return None

        # Try extracting kallsyms from the dump for live symbols.
        # Pass banner offsets as hints so the scanner searches near the
        # actual kernel .rodata (which may be outside the default scan
        # region, e.g. kernel at physical >1GB on large-RAM VMs).
        try:
            from pakunoda.scanners.kallsyms_scanner import KallsymsScanner

            banner_hints = [
                sr.offset for sr in result.scan_results
                if sr.scanner_name == "linux_banner"
            ]
            ks = KallsymsScanner(
                banner_phys_hints=banner_hints, btf_phys_hints=[]
            )
            if ks.can_run(dump, arch):
                ks_results = ks.scan(dump, arch, config)
                if ks_results:
                    syms = ks_results[0].metadata.get("symbols", {})
                    if isinstance(syms, dict) and syms:
                        # De-shift KASLR: Vol3 expects base addresses
                        if arch is not None:
                            kaslr_shift = arch.compute_kaslr_shift(syms)
                            if kaslr_shift > 0:
                                syms = {
                                    k: v - kaslr_shift for k, v in syms.items()
                                }
                                logger.info(
                                    "De-shifted KASLR offset: 0x%x", kaslr_shift
                                )
                        # Replace profile symbols with live kallsyms
                        from pakunoda.generators.known_symbols import get_symbol_type

                        isf_dict["symbols"] = {
                            name: {"address": addr, "type": get_symbol_type(name)}
                            for name, addr in syms.items()
                        }
                        logger.info(
                            "Best-effort ISF: %d live kallsyms symbols injected",
                            len(syms),
                        )
        except Exception as exc:
            logger.warning("Kallsyms extraction failed in best-effort: %s", exc)

        # Stamp banner
        if result.banner_bytes and "symbols" in isf_dict:
            self._stamp_banner_constant_data(isf_dict, result.banner_bytes)

        result.metadata["profile_selected"] = closest.get("filename", "?")
        result.metadata["profile_version"] = closest.get("kernel_version", "?")
        result.metadata["best_effort"] = True
        result.warnings.append(
            f"Best-effort ISF: types from approximate profile "
            f"'{closest.get('kernel_version', '?')}', symbols from "
            f"live kallsyms. Struct layouts may not be exact."
        )
        return isf_dict

    def _select_closest_profile(
        self, dump_version: str
    ) -> dict[str, Any] | None:
        """Find the closest profile even without major.minor match.

        Relaxes _select_profile_from_manifest by scoring ALL profiles
        based on version distance rather than requiring same X.Y.
        """
        import json

        if not self._PROFILE_MANIFEST_PATH.exists():
            return None

        try:
            with self._PROFILE_MANIFEST_PATH.open(encoding="utf-8") as f:
                manifest = json.load(f)
        except (json.JSONDecodeError, OSError):
            return None

        profiles: list[dict[str, Any]] = manifest.get("profiles", [])
        if not profiles:
            return None

        from pakunoda.core.version_utils import parse_kernel_version_full

        dump_parts = parse_kernel_version_full(dump_version)
        if dump_parts == (0, 0, 0):
            return None

        def version_distance(kv: str) -> float:
            parts = parse_kernel_version_full(kv)
            if parts == (0, 0, 0):
                return float("inf")
            return (
                abs(dump_parts[0] - parts[0]) * 10000
                + abs(dump_parts[1] - parts[1]) * 100
                + abs(dump_parts[2] - parts[2])
            )

        closest = min(profiles, key=lambda p: version_distance(p.get("kernel_version", "")))
        dist = version_distance(closest.get("kernel_version", ""))
        if dist == float("inf"):
            return None

        logger.info(
            "Closest profile: '%s' (distance %.0f from '%s')",
            closest.get("kernel_version", "?"), dist, dump_version,
        )
        return closest

    def _select_profile_from_manifest(
        self, dump_version: str
    ) -> dict[str, Any] | None:
        """Find the closest-version profile entry from the manifest.

        Scoring (A11-aware):
        - Exact kernel_version match: 100 points
        - Same X.Y.Z prefix: 50 points
        - Same X.Y major.minor: 30 points
        - Matching patch_variant (generic/rt/cloud/...): +20 points
        - Same base version (X.Y.Z-ABI): +15 points

        Returns the highest-scoring profile dict, or None if the manifest
        is missing or no profile scores above 0.
        """
        import json

        from pakunoda.core.version_utils import extract_patch_variant

        if not self._PROFILE_MANIFEST_PATH.exists():
            logger.warning(
                "Profile manifest not found at %s", self._PROFILE_MANIFEST_PATH
            )
            return None

        try:
            with self._PROFILE_MANIFEST_PATH.open(encoding="utf-8") as f:
                manifest = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            logger.warning("Failed to load profile manifest: %s", e)
            return None

        profiles: list[dict[str, Any]] = manifest.get("profiles", [])
        if not profiles:
            return None

        dump_mmp = dump_version.split("-")[0]  # "3.10.0"
        dump_mm = ".".join(dump_mmp.split(".")[:2])  # "3.10"
        dump_variant = extract_patch_variant(dump_version)

        best_score = 0.0
        best_profile: dict[str, Any] | None = None

        for profile in profiles:
            kv = profile.get("kernel_version", "")
            if not kv:
                continue

            if kv == dump_version:
                return profile  # exact match, short-circuit

            score = 0.0
            prof_mmp = kv.split("-")[0]
            prof_mm = ".".join(prof_mmp.split(".")[:2])

            if dump_mmp == prof_mmp:
                score += 50.0
            elif dump_mm == prof_mm:
                score += 30.0
            else:
                continue  # completely different version family

            prof_variant = extract_patch_variant(kv)
            if dump_variant == prof_variant:
                score += 20.0
            elif dump_variant is None or prof_variant is None:
                score += 10.0

            if score > best_score:
                best_score = score
                best_profile = profile

        if best_profile is not None:
            logger.info(
                "Profile selection: best match score %.1f for '%s'",
                best_score, best_profile.get("kernel_version", "?"),
            )
        return best_profile

    def _load_profile_isf(self, profile: dict[str, Any]) -> dict[str, Any] | None:
        """Load an ISF JSON dict from a cached profile file.

        Handles both ``.json`` and ``.json.xz`` (lzma-compressed) formats.
        """
        import json
        import lzma

        filename = profile.get("filename", "")
        if not filename:
            return None

        path = self._ISF_CACHE_DIR / filename
        if not path.exists():
            logger.warning("Profile ISF not found: %s", path)
            return None

        try:
            result: dict[str, Any]
            if path.suffix == ".xz" or filename.endswith(".json.xz"):
                with lzma.open(path, "rt", encoding="utf-8") as f:
                    result = json.load(f)
            else:
                with path.open(encoding="utf-8") as f:
                    result = json.load(f)
            return result
        except (json.JSONDecodeError, lzma.LZMAError, OSError) as e:
            logger.warning("Failed to load profile ISF %s: %s", path, e)
            return None

    @staticmethod
    def _stamp_banner_constant_data(
        isf_dict: dict[str, Any], banner_bytes: bytes
    ) -> None:
        """Stamp the dump's actual linux_banner as constant_data in the ISF.

        Vol3 uses linux_banner.constant_data for identifier matching.
        The profile's original banner may differ (different build of the
        same version), so we replace it with the dump's observed banner.
        """
        import base64

        symbols = isf_dict.get("symbols", {})
        if "linux_banner" in symbols:
            symbols["linux_banner"]["constant_data"] = base64.b64encode(
                banner_bytes
            ).decode("ascii")

    def _find_init_task_blind(
        self,
        dump: MemoryDump,
        arch: ArchDefinition | None,
        symbols: dict[str, int] | None = None,
        result: PipelineResult | None = None,
    ) -> int | None:
        """Find init_task via swapper/0 string scan (no BTF required).

        Scans for the "swapper/0" comm string and validates each hit by
        looking for a PID=0 + tasks list_head pair within the expected
        task_struct window. See ``_validate_init_task_at`` for the
        validation strategy.

        A12: collects ALL validated candidates rather than early-returning
        on the first hit, then disambiguates via
        ``_disambiguate_init_task_candidates``. Containerized hosts expose
        the host-kernel init_task plus one per guest VM — the first hit
        is not reliably the host.
        """
        from pakunoda.arch.base import ScanRegion

        patterns = [b"swapper/0\x00", b"swapper\x00\x00"]
        # Scan the full physical address space. On systems with >4 GB RAM,
        # the PCI hole (typically 2-4 GB) pushes kernel .data above 4 GB
        # physical, so a 6 GB cap misses init_task on large-RAM systems.
        phys_ranges = dump.format.physical_ranges()
        max_phys = max(end for _, end in phys_ranges) if phys_ranges else len(dump)
        regions = [ScanRegion(start=0, end=max_phys, alignment=1, description="init_task")]

        candidates: list[int] = []
        for pattern in patterns:
            offsets = dump.scan_pattern(pattern, regions, max_results=256)
            for comm_phys in offsets:
                task_phys = self._validate_init_task_at(dump, comm_phys, arch)
                if task_phys is not None and task_phys not in candidates:
                    candidates.append(task_phys)

        return self._disambiguate_init_task_candidates(
            candidates, symbols, arch, result
        )

    def _disambiguate_init_task_candidates(
        self,
        candidates: list[int],
        symbols: dict[str, int] | None,
        arch: ArchDefinition | None,
        result: PipelineResult | None,
    ) -> int | None:
        """Pick the host init_task from a list of validated candidates.

        Ranking rules (A12):

        1. If zero candidates → None.
        2. If exactly one candidate → that candidate.
        3. If ``symbols`` contains a kallsyms ``init_task`` VA and one
           candidate's virtual address matches, prefer that candidate.
           (Kallsyms is the ground truth when available.)
        4. Otherwise pick the candidate with the LOWEST virtual address
           and tag the result with ``container_host=True`` + a warning.
           Rationale: the bootstrap host kernel loads at the lowest
           kernel VA; guest kernels under containers/virtualization sit
           above it in memory.

        Returns the selected physical address (candidates already hold
        physical addresses from ``_validate_init_task_at``).
        """
        if not candidates:
            return None
        if len(candidates) == 1:
            return candidates[0]

        logger.info(
            "A12: %d init_task candidates validated, disambiguating", len(candidates)
        )

        # Rule 3: prefer kallsyms-matching candidate when kallsyms is present.
        # The scan returned physical addresses, so compare against kallsyms'
        # init_task VA only when we can translate — in practice the phys/VA
        # relation is preserved by the low bits (page offset), so match on
        # the low 12 bits as a conservative proxy.
        if symbols is not None and "init_task" in symbols:
            kallsyms_va = symbols["init_task"]
            page_mask = 0xFFF
            for cand_phys in candidates:
                if (cand_phys & page_mask) == (kallsyms_va & page_mask):
                    logger.info(
                        "A12: selected candidate %#x matching kallsyms init_task %#x",
                        cand_phys, kallsyms_va,
                    )
                    return cand_phys
            logger.info(
                "A12: no candidate matched kallsyms init_task page offset, "
                "falling through to lowest-VA rule",
            )

        # Rule 4: lowest kernel VA wins, flag container_host.
        selected = min(candidates)
        logger.warning(
            "A12: no kallsyms anchor available, selecting lowest-VA "
            "candidate %#x from %d candidates (container_host=True)",
            selected, len(candidates),
        )
        if result is not None:
            result.metadata["container_host"] = True
            result.warnings.append(
                f"Multiple init_task candidates detected ({len(candidates)}); "
                f"no kallsyms anchor available; selected lowest-VA candidate "
                f"{selected:#x}. Result may be a containerized guest rather "
                f"than the bootstrap host kernel."
            )
        return selected

    @staticmethod
    def _compute_banner_va(
        result: "PipelineResult",
        init_task_result: InitTaskResult | None,
        arch: ArchDefinition | None,
        kaslr_shift: int,
    ) -> int:
        """Compute the linux_banner VA for the ISF symbol table.

        The dump may contain multiple copies of the banner string
        (dmesg log, /proc/version, modules).  Only the copy in the
        kernel image's ``.rodata`` has the correct VA.  We identify it
        by applying the kernel-image VA-to-PA delta from init_task and
        checking that the result is in the kernel-image VA range
        (≥ 0xFFFF_8000_0000_0000 on ARM64 VA_BITS=48).

        Returns a de-shifted VA, or 0 if the VA cannot be determined.
        """
        if init_task_result is None or arch is None:
            return 0

        delta = init_task_result.va_to_pa_delta
        best_va = 0
        best_dist = 2**63

        for sr in result.scan_results:
            if sr.scanner_name != "linux_banner":
                continue
            # Must match the selected banner content (avoid mixing
            # linux_banner with linux_proc_banner on 6.1+ kernels).
            if sr.data != result.banner_bytes:
                continue
            raw_va = sr.offset + delta
            masked = arch.mask_pointer(raw_va & ((1 << 64) - 1))
            if masked < _KIMAGE_VA_FLOOR:
                continue  # not in kernel image — spurious copy
            de_shifted = arch.mask_pointer(
                (masked - kaslr_shift) & ((1 << 64) - 1)
            )
            dist = abs(sr.offset - init_task_result.phys)
            if dist < best_dist:
                best_dist = dist
                best_va = de_shifted
        if best_va != 0:
            logger.info(
                "Synthesized linux_banner VA: %#x "
                "(kernel-image copy, %d bytes from init_task)",
                best_va, best_dist,
            )
        else:
            logger.info(
                "Synthesized linux_banner with address=0 "
                "(no kernel-image banner copy found)"
            )
        return best_va

    def _validate_init_task_at(
        self,
        dump: MemoryDump,
        comm_phys: int,
        arch: ArchDefinition | None,
    ) -> int | None:
        """Validate a swapper/0 candidate as init_task.

        A6: replaces the prior hardcoded ``pid_deltas`` tuple
        ``(1200, 1208, ..., 400, 392, ...)`` which only "happened to
        work" on a handful of kernel versions and silently failed
        elsewhere.

        Strategy:

        1. Read a backward window from comm in one I/O so per-offset
           probing is in-memory.
        2. Pass 1: scan every 4-byte aligned position for ``u32 == 0``
           (PID candidates).
        3. Pass 2: for each PID candidate, search forward (toward comm)
           for a ``list_head`` pair — two consecutive 8-byte aligned
           values that both pass ``arch.is_kernel_va`` (which masks
           ARM64 KASAN/MTE top-byte tags via A7).
        4. The first PID candidate that has BOTH zero AND a downstream
           list_head wins. Return its physical address.

        The window covers 56..2400 bytes before comm — wide enough for
        every ``task_struct`` size from kernel 3.10 (~3 KB) through 6.14
        (~14 KB) without requiring per-version offset tables.
        """
        import struct

        # Conservative: covers comm offsets 1200..3200 (research.md)
        # plus older kernels' ~600-byte task_struct pre-comm region.
        SEARCH_WINDOW = 2400
        window_size = min(SEARCH_WINDOW, comm_phys)
        if window_size < 56:  # smallest plausible task_struct prefix
            return None
        window_start = comm_phys - window_size
        try:
            window = dump.read(window_start, window_size)
        except Exception:
            return None
        if len(window) != window_size:
            return None

        endian = "<"
        if arch is not None and arch.endianness.value == ">":
            endian = ">"

        def is_kernel_va(value: int) -> bool:
            if arch is not None:
                return arch.is_kernel_va(value)
            # Fallback: assume x86_64 4-level paging canonical kernel range.
            return 0xFFFF_8000_0000_0000 <= value <= 0xFFFF_FFFF_FFFF_FFFF

        # Pass 1: collect PID=0 candidates (4-byte aligned u32 == 0).
        # Skip the last 8 bytes of the window; PID must sit before any
        # following list_head and well before comm.
        pid_candidates: list[int] = []
        for off in range(0, window_size - 16, 4):
            val = struct.unpack_from(f"{endian}I", window, off)[0]
            if val == 0:
                pid_candidates.append(off)
        if not pid_candidates:
            return None

        # Pass 2: validate via a list_head pair (two consecutive 8-byte
        # aligned kernel VA pointers) appearing AFTER the PID and BEFORE
        # comm. The tasks list_head sits between pid and comm in every
        # known task_struct layout (kernel 3.x through 6.x).
        for pid_off in pid_candidates:
            search_start = ((pid_off + 4) + 7) & ~7  # round up to 8
            for lh_off in range(search_start, window_size - 16, 8):
                p1 = struct.unpack_from(f"{endian}Q", window, lh_off)[0]
                p2 = struct.unpack_from(f"{endian}Q", window, lh_off + 8)[0]
                if is_kernel_va(p1) and is_kernel_va(p2):
                    # PID=0 + tasks list_head confirmed.
                    return window_start + pid_off
        return None

    def _synthesize_init_task_va(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        kaslr_shift: int,
        symbols: dict[str, int],
        btf_table: "BTFTypeTable | None" = None,
    ) -> InitTaskResult | None:
        """Derive init_task virtual address from self-referential list_head fields.

        When CONFIG_KALLSYMS_ALL=n, init_task (a .data symbol) is absent
        from kallsyms.  This method recovers its de-shifted VA by:

        1. Scanning for "swapper/0" to locate init_task physically.
        2. Validating via PID=0 + list_head (existing ``_validate_init_task_at``).
        3. Reading a window covering the full task_struct.
        4. Finding self-referential ``list_head`` pairs where ``next == prev``
           and both are kernel VAs.  init_task (PID 0) is always single-
           threaded and never ptraced, so ``thread_group``, ``ptraced``,
           and ``ptrace_entry`` point to themselves.
        5. Computing virt-to-phys delta from majority vote of agreeing pairs.
        6. Determining struct base precisely using BTF field offsets (preferred)
           or cache-line alignment heuristic (fallback).
        7. Returning ``InitTaskResult(va, phys, delta)``.

        Returns an InitTaskResult with de-shifted VA, physical address,
        and the VA-to-PA delta (for pointer-following), or None on failure.
        """
        import struct as _struct
        from collections import Counter
        from pakunoda.arch.base import ScanRegion

        # --- Get known self-referential field offsets from BTF ---
        # These fields are self-referential on init_task because it's
        # single-threaded (thread_group) and never ptraced (ptraced,
        # ptrace_entry).
        _SELF_REF_FIELDS = ("ptraced", "ptrace_entry", "thread_group")
        btf_field_offsets: dict[int, str] = {}  # byte_offset -> field_name
        if btf_table is not None:
            for ts in btf_table.get_by_name("task_struct"):
                if ts.members:
                    for m in ts.members:
                        if m.name in _SELF_REF_FIELDS and m.bit_offset % 8 == 0:
                            btf_field_offsets[m.bit_offset // 8] = m.name
                    break

        patterns = [b"swapper/0\x00", b"swapper\x00\x00"]
        phys_ranges = dump.format.physical_ranges()
        if not phys_ranges:
            return None
        max_phys = max(end for _, end in phys_ranges)
        regions = [ScanRegion(
            start=0, end=max_phys, alignment=1, description="init_task_va",
        )]

        endian = arch.endianness.value
        ptr_size = arch.pointer_size
        ptr_fmt = f"{endian}Q" if ptr_size == 8 else f"{endian}I"

        for pattern in patterns:
            offsets = dump.scan_pattern(pattern, regions, max_results=256)
            for comm_phys in offsets:
                task_phys = self._validate_init_task_at(dump, comm_phys, arch)
                if task_phys is None:
                    continue

                # Read window: 4KB before PID field (covers struct base)
                # through 2KB past comm (covers late-struct list_heads).
                read_start = max(0, task_phys - 4096)
                read_end = comm_phys + 2048
                read_size = read_end - read_start
                if read_size <= 0 or read_size > 32768:
                    continue
                try:
                    data = dump.read(read_start, read_size)
                except Exception:
                    continue
                if len(data) < read_size:
                    continue

                # --- Stage A: find self-referential list_head pairs ---
                self_ref_pairs: list[tuple[int, int]] = []  # (phys, masked_va)
                for off in range(0, len(data) - 2 * ptr_size, ptr_size):
                    next_val = _struct.unpack_from(ptr_fmt, data, off)[0]
                    prev_val = _struct.unpack_from(ptr_fmt, data, off + ptr_size)[0]
                    if next_val == 0 or next_val != prev_val:
                        continue
                    if not arch.is_kernel_va(next_val):
                        continue
                    pair_phys = read_start + off
                    self_ref_pairs.append((pair_phys, arch.mask_pointer(next_val)))

                if len(self_ref_pairs) < 2:
                    continue

                # --- Stage B: compute virt-to-phys delta (majority vote) ---
                deltas = [v - p for p, v in self_ref_pairs]
                delta_counts = Counter(deltas)
                best_delta, best_count = delta_counts.most_common(1)[0]
                if best_count < 2:
                    continue

                agreeing = [(p, v) for p, v in self_ref_pairs if v - p == best_delta]

                # --- Stage C: determine struct base ---
                resolved = self._resolve_init_task_base(
                    agreeing, best_delta, task_phys, read_start, data,
                    btf_field_offsets, arch, kaslr_shift, symbols, ptr_fmt,
                )
                if resolved is not None:
                    va, base_phys = resolved
                    return InitTaskResult(
                        va=va, phys=base_phys,
                        va_to_pa_delta=best_delta,
                    )

        return None

    def _resolve_init_task_base(
        self,
        agreeing: list[tuple[int, int]],
        delta: int,
        task_phys: int,
        read_start: int,
        data: bytes,
        btf_field_offsets: dict[int, str],
        arch: "ArchDefinition",
        kaslr_shift: int,
        symbols: dict[str, int],
        ptr_fmt: str,
    ) -> tuple[int, int] | None:
        """Compute init_task de-shifted VA from self-referential pairs + delta.

        Uses BTF field offsets (precise) when available, falls back to
        cache-line-alignment + first-bytes heuristic.

        Returns ``(de_shifted_va, base_phys)`` or None.
        """
        import struct as _struct

        # --- Strategy 1 (preferred): BTF-guided exact computation ---
        # If BTF gives us the byte offset of a known self-ref field within
        # task_struct, we can compute init_task_phys directly:
        #   field_phys = init_task_phys + field_byte_offset
        #   init_task_phys = field_phys - field_byte_offset
        # We do NOT rely on task_phys here because the validator's PID=0
        # match may hit a zero in an adjacent struct.
        if btf_field_offsets:
            from collections import Counter as _Ctr

            # Track (va, base_phys) for each candidate.
            va_with_phys: list[tuple[int, int]] = []
            for pair_phys, pair_va in agreeing:
                for byte_offset, field_name in btf_field_offsets.items():
                    base_phys = pair_phys - byte_offset
                    if base_phys % 64 != 0 or base_phys < 0:
                        continue
                    va = arch.mask_pointer(
                        (base_phys + delta - kaslr_shift) & ((1 << 64) - 1)
                    )
                    if not arch.is_kernel_va(va):
                        continue
                    va_with_phys.append((va, base_phys))

            if va_with_phys:
                va_counts = _Ctr(va for va, _ in va_with_phys)
                best_va, count = va_counts.most_common(1)[0]
                # Require ≥2 independent fields to agree (prevents false
                # positives from non-init_task self-ref pairs).
                if count >= 2:
                    # Pick the base_phys that produced best_va.
                    best_phys = next(p for v, p in va_with_phys if v == best_va)
                    logger.info(
                        "init_task VA (BTF-guided): %#x (%d/%d fields agree)",
                        best_va, count, len(va_with_phys),
                    )
                    return best_va, best_phys
                logger.debug(
                    "BTF-guided: best VA %#x has only %d agreement(s), "
                    "falling through to heuristic",
                    best_va, count,
                )

        # --- Strategy 2 (fallback): heuristic struct base estimation ---
        stext_va = symbols.get("_stext") or symbols.get("_text")
        earliest_pair_phys = min(p for p, _ in agreeing)
        best_base: int | None = None
        best_score = -1

        for pid_offset in range(200, 3200, 4):
            base = task_phys - pid_offset
            if base % 64 != 0 or base < 0:
                continue
            if base > earliest_pair_phys:
                continue

            va = arch.mask_pointer((base + delta) & ((1 << 64) - 1))
            if not arch.is_kernel_va(va):
                continue
            if not all(0 < (p - base) < 14336 for p, _ in agreeing):
                continue

            score = 0
            if stext_va is not None:
                dist = abs(va - kaslr_shift - stext_va)
                if dist > 256 * 1024 * 1024:
                    continue
                score += max(0, 28 - (dist >> 20))

            # First-bytes heuristic: thread_info.flags at offset 0
            base_in_window = base - read_start
            if 0 <= base_in_window <= len(data) - 16:
                first_qword = _struct.unpack_from(ptr_fmt, data, base_in_window)[0]
                if first_qword == 0:
                    score += 30
                elif first_qword < 0x100:
                    score += 10
                # Check for a kernel VA at offset 16-32 (stack pointer)
                for stack_off in (16, 24):
                    if base_in_window + stack_off + 8 <= len(data):
                        stack_val = _struct.unpack_from(
                            ptr_fmt, data, base_in_window + stack_off
                        )[0]
                        if arch.is_kernel_va(stack_val):
                            score += 20
                            break

            if score > best_score:
                best_score = score
                best_base = base

        if best_base is not None:
            result_va = arch.mask_pointer(
                (best_base + delta - kaslr_shift) & ((1 << 64) - 1)
            )
            logger.info(
                "init_task VA (heuristic): %#x (base_phys=%#x, score=%d, "
                "%d self-ref ptrs)",
                result_va, best_base, best_score, len(agreeing),
            )
            return result_va, best_base

        return None

    # ------------------------------------------------------------------
    # Pointer-following: synthesize data symbols from init_task
    # ------------------------------------------------------------------

    def _synthesize_data_symbols(
        self,
        dump: MemoryDump,
        arch: ArchDefinition,
        init_task: InitTaskResult,
        kaslr_shift: int,
        btf_table: BTFTypeTable,
    ) -> dict[str, int]:
        """Follow pointers from init_task to synthesize missing data symbols.

        Uses BTF field offsets to read pointer fields from init_task in
        physical memory, then de-shifts the runtime VAs to produce ISF
        symbol addresses.

        Pointer chains::

            init_task.files      -> init_files   (files_struct)
            init_task.active_mm  -> init_mm      (mm_struct)
            init_mm.pgd          -> swapper_pg_dir (page table base)
            init_task.nsproxy    -> nsproxy.net_ns -> init_net (struct net)
            .data scan near init_task -> modules  (list_head sentinel)

        Note: init_task.mm is NULL for kernel threads (PID 0 = swapper).
        We use active_mm instead, which always points to init_mm.

        All steps are wrapped in try/except for graceful degradation —
        partial results are still useful (e.g. init_files alone unblocks
        Vol3 ASLR shift computation).
        """
        import struct as _struct

        synthesized: dict[str, int] = {}
        endian = arch.endianness
        ptr_size = arch.pointer_size
        ptr_fmt = f"{endian.value}Q" if ptr_size == 8 else f"{endian.value}I"
        delta = init_task.va_to_pa_delta

        # ARM64 VA_BITS=48 layout has TWO kernel mapping regions with
        # different VA-to-PA mappings:
        #   Linear/direct map:  0xFFFF_0000_0000_0000 .. 0xFFFF_7FFF_FFFF_FFFF
        #     phys = (va - PAGE_OFFSET) + PHYS_OFFSET
        #   Kernel image map:   0xFFFF_8000_0000_0000 .. 0xFFFF_FFFF_FFFF_FFFF
        #     phys = va - delta  (delta from self-ref list_head pointers)
        #
        # init_task sits in the kernel image map (.data section), but
        # active_mm may point to an mm_struct in the linear map region
        # (kernel allocates via slab / the linear map at runtime).
        # We must detect which region a VA is in to convert correctly.
        #
        # PHYS_OFFSET (memstart_addr) is the physical DRAM base — the
        # start of the first LiME segment.  PAGE_OFFSET = -(1 << VA_BITS)
        # maps the linear region starting at PHYS_OFFSET, so the
        # conversion is: phys = (va - PAGE_OFFSET) + PHYS_OFFSET.
        _LINEAR_MAP_CEILING = _KIMAGE_VA_FLOOR  # ARM64 VA_BITS=48
        _PAGE_OFFSET = 0xFFFF_0000_0000_0000  # -(1 << 48)

        # Derive PHYS_OFFSET from the dump's physical memory layout.
        phys_ranges = dump.format.physical_ranges()
        _PHYS_OFFSET = min(start for start, _ in phys_ranges) if phys_ranges else 0

        def _va_to_phys(va: int) -> int | None:
            """Convert a kernel VA to physical address.

            Detects linear-map vs kernel-image-map on ARM64 and uses the
            appropriate conversion.  Returns None if the result is
            negative or outside the dump's physical range.
            """
            if ptr_size == 8 and va < _LINEAR_MAP_CEILING:
                # Linear/direct mapping (ARM64):
                #   phys = (va - PAGE_OFFSET) + PHYS_OFFSET
                phys = (va - _PAGE_OFFSET) + _PHYS_OFFSET
            else:
                # Kernel image mapping: use the delta from init_task.
                phys = va - delta
            if phys < 0:
                return None
            return phys

        def _read_ptr(phys: int) -> int | None:
            """Read a pointer at *phys*, mask tags, validate as kernel VA."""
            try:
                raw = _struct.unpack(
                    ptr_fmt, dump.read(phys, ptr_size),
                )[0]
            except Exception:
                return None
            if raw == 0:
                return None
            masked = arch.mask_pointer(raw)
            return masked if arch.is_kernel_va(masked) else None

        def _de_shift(runtime_va: int) -> int:
            """Convert runtime VA to de-shifted ISF base VA."""
            return arch.mask_pointer(
                (runtime_va - kaslr_shift) & ((1 << (ptr_size * 8)) - 1)
            )

        # --- init_files: init_task.files -> files_struct ---
        files_off = _btf_member_offset(btf_table, "task_struct", "files")
        if files_off is not None:
            files_va = _read_ptr(init_task.phys + files_off)
            if files_va is not None:
                synthesized["init_files"] = _de_shift(files_va)
                logger.debug(
                    "Pointer-following: init_task.files=%#x -> init_files=%#x",
                    files_va, synthesized["init_files"],
                )

        # --- init_mm: init_task.active_mm -> mm_struct ---
        # (init_task.mm is NULL because swapper is a kernel thread)
        mm_va: int | None = None
        for mm_field in ("active_mm", "mm"):
            mm_off = _btf_member_offset(btf_table, "task_struct", mm_field)
            if mm_off is not None:
                mm_va = _read_ptr(init_task.phys + mm_off)
                if mm_va is not None:
                    synthesized["init_mm"] = _de_shift(mm_va)
                    logger.debug(
                        "Pointer-following: init_task.%s=%#x -> init_mm=%#x",
                        mm_field, mm_va, synthesized["init_mm"],
                    )
                    break

        # --- swapper_pg_dir: init_mm.pgd -> pgd_t* ---
        #
        # On swapper (PID 0), active_mm borrows the LAST running
        # process's mm — it is NOT necessarily the static init_mm.
        # init_mm.pgd → swapper_pg_dir (kernel-image VA, 0xffff8000…),
        # whereas a user mm.pgd → user page table (linear-map VA,
        # 0xffff0000…).  We try active_mm first; if the pgd is in the
        # linear map we fall back to scanning .data for the real init_mm.
        pgd_off = _btf_member_offset(btf_table, "mm_struct", "pgd")
        swapper_pgd_va: int | None = None

        if mm_va is not None and pgd_off is not None:
            mm_phys = _va_to_phys(mm_va)
            if mm_phys is not None:
                pgd_va = _read_ptr(mm_phys + pgd_off)
                if pgd_va is not None:
                    # Check: is pgd in kernel-image range?  If yes this
                    # is the real init_mm and pgd == swapper_pg_dir.
                    if pgd_va >= _KIMAGE_VA_FLOOR:
                        swapper_pgd_va = pgd_va
                        logger.debug(
                            "Pointer-following: init_mm.pgd=%#x "
                            "(kernel-image range) -> swapper_pg_dir",
                            pgd_va,
                        )
                    else:
                        # active_mm is a user-space mm.  Need to find
                        # the static init_mm by scanning .data.
                        logger.debug(
                            "active_mm.pgd=%#x is linear-map (user mm);"
                            " falling back to init_mm scan", pgd_va,
                        )

        # Fallback: scan .data near init_task for init_mm.
        # init_mm is the ONLY mm_struct whose pgd points to the
        # kernel-image range (swapper_pg_dir is a static linker symbol
        # at 0xffff8000…).  Empirical distance from init_task to
        # init_mm is 800 KB – 1.6 MB, so a ±4 MB window covers it.
        if swapper_pgd_va is None and pgd_off is not None:
            mm_count_off = _btf_member_offset(btf_table, "mm_struct", "mm_count")
            mm_users_off = _btf_member_offset(btf_table, "mm_struct", "mm_users")
            swapper_pgd_va = self._scan_for_kernel_pgd(
                dump, arch, init_task.phys, pgd_off,
                mm_count_off=mm_count_off,
                mm_users_off=mm_users_off,
            )

        if swapper_pgd_va is not None:
            synthesized["swapper_pg_dir"] = _de_shift(swapper_pgd_va)
            logger.debug(
                "swapper_pg_dir=%#x (runtime VA %#x)",
                synthesized["swapper_pg_dir"], swapper_pgd_va,
            )

        # --- init_net: init_task.nsproxy -> nsproxy.net_ns -> net ---
        # Vol3 sockstat needs init_net to access network namespace data.
        init_net_va = self._follow_nsproxy_to_init_net(
            btf_table, init_task.phys,
            _btf_member_offset, _read_ptr, _va_to_phys,
        )
        if init_net_va is not None:
            synthesized["init_net"] = _de_shift(init_net_va)
            logger.debug(
                "Pointer-following: init_task.nsproxy"
                ".net_ns=%#x -> init_net=%#x",
                init_net_va, synthesized["init_net"],
            )

        # --- modules: scan .data near init_task for modules list_head ---
        # Vol3 check_modules needs the 'modules' symbol to walk the
        # loaded module list.  The sentinel is a standalone list_head in
        # .data — not reachable from init_task via pointer chains.
        # We scan ±4 MB and validate by following next→struct module.name.
        mod_list_off = _btf_member_offset(btf_table, "module", "list")
        mod_name_off = _btf_member_offset(btf_table, "module", "name")
        if mod_list_off is not None and mod_name_off is not None:
            modules_va = self._scan_for_modules_list(
                dump, arch, init_task.phys,
                mod_list_off, mod_name_off,
                va_to_phys=_va_to_phys,
                va_pa_delta=delta,
            )
            if modules_va is not None:
                synthesized["modules"] = _de_shift(modules_va)
                logger.debug(
                    "modules list_head=%#x (runtime VA %#x)",
                    synthesized["modules"], modules_va,
                )

        return synthesized

    # ------------------------------------------------------------------
    # Pointer-chain helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _follow_nsproxy_to_init_net(
        btf_table: BTFTypeTable,
        init_task_phys: int,
        _btf_member_offset: Any,
        _read_ptr: Any,
        _va_to_phys: Any,
    ) -> int | None:
        """Follow init_task.nsproxy -> nsproxy.net_ns to find init_net VA.

        Returns the runtime VA of init_net, or None if any step fails.
        """
        nsproxy_off = _btf_member_offset(btf_table, "task_struct", "nsproxy")
        if nsproxy_off is None:
            return None
        nsproxy_va = _read_ptr(init_task_phys + nsproxy_off)
        if nsproxy_va is None:
            return None
        nsproxy_phys = _va_to_phys(nsproxy_va)
        if nsproxy_phys is None:
            return None
        net_ns_off = _btf_member_offset(btf_table, "nsproxy", "net_ns")
        if net_ns_off is None:
            return None
        result: int | None = _read_ptr(nsproxy_phys + net_ns_off)
        return result

    # ------------------------------------------------------------------
    # Scan for init_mm in .data section
    # ------------------------------------------------------------------

    @staticmethod
    def _scan_for_kernel_pgd(
        dump: MemoryDump,
        arch: ArchDefinition,
        init_task_phys: int,
        pgd_byte_offset: int,
        *,
        mm_count_off: int | None = None,
        mm_users_off: int | None = None,
    ) -> int | None:
        """Find swapper_pg_dir by scanning for init_mm near init_task.

        init_mm is the only ``mm_struct`` whose ``pgd`` field points to
        the kernel-image mapping (0xffff8000… on ARM64 VA_BITS=48).
        All user-space mm_structs have ``pgd`` in the linear/direct map
        (0xffff0000…).  We exploit this unique discriminator, plus
        validate ``mm_count`` (should be 1) and ``mm_users`` (≥ 1).

        Scans ±4 MB of physical memory around *init_task_phys* at
        8-byte (pointer-aligned) granularity.

        Returns the runtime VA of swapper_pg_dir, or None.
        """
        import struct as _struct

        SCAN_RADIUS = 4 * 1024 * 1024
        STEP = 8  # pointer-aligned (mm_struct may not be cache-line aligned)
        endian = arch.endianness.value
        ptr_size = arch.pointer_size
        ptr_fmt = f"{endian}Q" if ptr_size == 8 else f"{endian}I"
        i32_fmt = f"{endian}i"

        # Determine the maximum field offset we need to read.
        max_field = pgd_byte_offset + ptr_size
        if mm_count_off is not None:
            max_field = max(max_field, mm_count_off + 4)
        if mm_users_off is not None:
            max_field = max(max_field, mm_users_off + 4)

        scan_start = max(0, init_task_phys - SCAN_RADIUS)
        scan_size = 2 * SCAN_RADIUS
        need = scan_size + max_field

        try:
            window = dump.read(scan_start, need)
        except Exception:
            return None
        if len(window) < max_field:
            return None

        best_va: int | None = None
        best_dist = scan_size  # pick candidate closest to init_task

        for off in range(0, len(window) - max_field, STEP):
            pgd_val = _struct.unpack_from(ptr_fmt, window, off + pgd_byte_offset)[0]
            if pgd_val == 0:
                continue
            masked = arch.mask_pointer(pgd_val)
            # Must be in kernel-image range AND page-aligned (≥4 KB).
            if masked < _KIMAGE_VA_FLOOR or (masked & 0xFFF) != 0:
                continue

            # Validate mm_count: init_mm has mm_count ≥ 1 (always
            # referenced by the kernel).  Upper bound filters noise.
            if mm_count_off is not None:
                mm_count = _struct.unpack_from(
                    i32_fmt, window, off + mm_count_off,
                )[0]
                if mm_count < 1 or mm_count > 10:
                    continue

            # Validate mm_users: init_mm has mm_users ≥ 1.  Upper
            # bound 1000 is generous (typical value is 2).
            if mm_users_off is not None:
                mm_users = _struct.unpack_from(
                    i32_fmt, window, off + mm_users_off,
                )[0]
                if mm_users < 1 or mm_users > 1000:
                    continue

            # Pick the candidate closest to init_task.
            dist = abs((scan_start + off) - init_task_phys)
            if dist < best_dist:
                best_dist = dist
                best_va = masked
                logger.debug(
                    "init_mm candidate at phys %#x "
                    "(pgd=%#x, mm_count=%s, dist=%d)",
                    scan_start + off, masked,
                    mm_count if mm_count_off is not None else "?",
                    dist,
                )

        if best_va is not None:
            logger.info(
                "Found init_mm via .data scan: pgd (swapper_pg_dir) "
                "= %#x (%d bytes from init_task)",
                best_va, best_dist,
            )
        return best_va

    # ------------------------------------------------------------------
    # Scan for modules list_head in .data section
    # ------------------------------------------------------------------

    @staticmethod
    def _scan_for_modules_list(
        dump: MemoryDump,
        arch: ArchDefinition,
        init_task_phys: int,
        mod_list_off: int,
        mod_name_off: int,
        *,
        va_to_phys: Any,
        va_pa_delta: int,
    ) -> int | None:
        """Find the ``modules`` list_head by scanning .data near init_task.

        The ``modules`` global is a ``list_head`` sentinel linking all
        loaded ``struct module`` instances via their ``list`` member.
        We validate candidates by following ``next`` to a putative
        module, then checking that its ``name`` field is printable
        ASCII and its ``list.prev`` points back to the sentinel
        (doubly-linked consistency).

        *va_to_phys* translates kernel VAs to physical addresses,
        handling both kernel-image and linear-map regions on ARM64.
        Module structs are slab-allocated and may reside in the linear
        map, so a simple kernel-image delta is insufficient.

        *va_pa_delta* is the kernel-image mapping offset, used only for
        the sentinel itself (which lives in ``.data``).

        Returns the runtime VA of the sentinel, or None.
        """
        import struct as _struct

        SCAN_RADIUS = 4 * 1024 * 1024
        STEP = 8
        endian = arch.endianness.value
        ptr_size = arch.pointer_size
        ptr_fmt = f"{endian}Q" if ptr_size == 8 else f"{endian}I"

        scan_start = max(0, init_task_phys - SCAN_RADIUS)
        scan_size = 2 * SCAN_RADIUS
        lh_size = 2 * ptr_size  # next + prev

        try:
            window = dump.read(scan_start, scan_size + lh_size)
        except Exception:
            return None
        if len(window) < lh_size:
            return None

        best_va: int | None = None
        best_dist = scan_size

        for off in range(0, len(window) - lh_size, STEP):
            next_val = _struct.unpack_from(ptr_fmt, window, off)[0]
            prev_val = _struct.unpack_from(
                ptr_fmt, window, off + ptr_size,
            )[0]
            if next_val == 0 or prev_val == 0:
                continue
            next_m = arch.mask_pointer(next_val)
            prev_m = arch.mask_pointer(prev_val)
            if not arch.is_kernel_va(next_m) or not arch.is_kernel_va(prev_m):
                continue

            candidate_phys = scan_start + off
            # Sentinel is in .data (kernel image), so use the image delta.
            candidate_va = candidate_phys + va_pa_delta

            if next_m == candidate_va and prev_m == candidate_va:
                continue  # empty list -- no modules loaded

            # Module structs may be in a different VA region (linear map
            # on ARM64), so use the region-aware va_to_phys converter.
            mod_list_phys = va_to_phys(next_m)
            if mod_list_phys is None or mod_list_phys < 0:
                continue

            # Doubly-linked invariant: module.list.prev must point back
            # to the sentinel VA for this to be a valid list_head pair.
            try:
                prev_of_next = _struct.unpack(
                    ptr_fmt,
                    dump.read(mod_list_phys + ptr_size, ptr_size),
                )[0]
            except Exception:
                continue
            if arch.mask_pointer(prev_of_next) != candidate_va:
                continue

            # Validate that the module's name field is printable ASCII.
            mod_base_phys = mod_list_phys - mod_list_off
            if mod_base_phys < 0:
                continue
            try:
                name_bytes = dump.read(mod_base_phys + mod_name_off, 56)
            except Exception:
                continue
            nul = name_bytes.find(b"\x00")
            if nul < 1:
                continue
            name = name_bytes[:nul]
            if not all(32 <= b < 127 for b in name):
                continue

            dist = abs(candidate_phys - init_task_phys)
            if dist < best_dist:
                best_dist = dist
                best_va = candidate_va
                logger.debug(
                    "modules candidate at phys %#x (VA %#x, "
                    "first module=%s, dist=%d)",
                    candidate_phys, candidate_va,
                    name.decode("ascii", errors="replace"), dist,
                )

        if best_va is not None:
            logger.info(
                "Found modules list_head via .data scan: "
                "VA=%#x (%d bytes from init_task)",
                best_va, best_dist,
            )
        return best_va
