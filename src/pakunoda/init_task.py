"""init_task finding, validation, VA synthesis, and banner VA computation.

Extracted from pipeline.py to keep the pipeline orchestrator thin.
All functions are module-level (no Pipeline dependency).  The pipeline
calls into this module for init_task-related work.
"""

from __future__ import annotations

import logging
import struct
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch.base import ArchDefinition, ScanRegion
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.errors import OutOfBoundsError
from pakunoda.parsers.btf.parser import BTFTypeTable
from pakunoda.profile_probe import max_physical_address

if TYPE_CHECKING:
    from pakunoda.core.scan_result import ScanResult

logger = logging.getLogger(__name__)

# Where the kernel image sits is `ArchDefinition.kernel_image_va_range`, an
# inclusive window that differs per architecture and, on AArch64, per address
# width and kernel release. It used to be a literal here, named for ARM64 and
# applied to everything, and then a bare floor on the architecture -- which was
# still only half an answer, because a floor cannot exclude the module and
# vmalloc space that sits above the image on every port.

#: Largest plausible distance from ``_stext`` to ``init_task``, in bytes.
#:
#: Measured across all 16 ground-truth profiles in the corpus, kernels 3.10
#: through 6.11 and both architectures: ``init_task`` always *follows*
#: ``_stext`` -- it is in ``.data``, which the linker places after ``.text`` --
#: and the largest gap is 51.2 MiB, on ``ubuntu-24.04-arm64``. This bound is
#: that with two and a half times headroom.
#:
#: It is what separates a candidate derived against the running kernel from one
#: derived against a different copy of the kernel image, which is the R25
#: defect: a dump acquired with LEMON can carry a pristine, never-booted image
#: whose ``init_task.comm`` still reads the static ``swapper`` rather than the
#: running kernel's ``swapper/0``, and whose pointers are link-frame. Deriving a
#: VA from it de-shifts an already-link-frame address a second time. The three
#: wrong answers R25 measured sit 256 MiB, 398 MiB and 441 MiB from ``_stext``,
#: and the tightest of them cleared the previous 256 MiB bound *exactly* --
#: which is why that bound is not merely loose, it was inoperative.
MAX_STEXT_TO_INIT_TASK = 128 * 1024 * 1024

#: Upper bound on ``task_struct`` size, in bytes.
#:
#: Used by ``_resolve_init_task_base``'s Strategy 2 to test whether a
#: self-referential list_head field is close enough to a candidate base to
#: belong to the same struct, and, since R69, by
#: ``disambiguate_init_task_candidates`` to test whether a candidate falls
#: inside the ``task_struct`` window starting at an independently-derived
#: anchor (``profile_probe.resolve_init_task_phys``). Kernel task_struct size
#: ranges from ~3 KB (3.10) to ~14 KB (6.14) across the corpus; this bound
#: covers that with headroom.
MAX_TASK_STRUCT_SIZE = 14336

#: How far *before* a ``task_struct`` base a candidate returned by
#: ``validate_init_task_at`` can legitimately lie.
#:
#: The validator reads backwards from the ``comm`` string and returns the first
#: 4-byte-aligned zero word that has a downstream ``list_head`` -- which is a
#: proxy for the ``pid`` field, not the field itself, and by its own docstring
#: "may hit a zero in an adjacent struct". Since the window starts at
#: ``comm_phys - min(this, comm_phys)`` and ``comm`` sits inside the struct, a
#: returned candidate can precede the base by at most this much.
#:
#: **The safety of using it as an admissibility bound is tautological, which is
#: the strongest form available here.** The candidate is
#: ``window_start + pid_off`` with ``pid_off >= 0``, and ``comm`` lies inside
#: the struct, so ``candidate - base >= -SPAN`` for *any* layout on *any*
#: architecture. The bound is the same constant that bounds the scan producing
#: the candidate, so it can never reject a true candidate -- no measurement
#: required, and none that could invalidate it.
#:
#: A caution about the empirical figure, because it reads like evidence and is
#: not: on ``centos-7`` and ``debian-10`` the winning candidate sits 744 bytes
#: below its anchor, but both have ``offsetof(task_struct, comm) == 1656`` and
#: ``1656 - 2400 == -744``. That is the window's own start reached with
#: ``pid_off == 0`` -- an artifact of this constant, not a fact about
#: ``task_struct``. Change the constant and the "measurement" moves with it. What
#: *is* a layout fact, measured across all 16 ground-truth profiles, is the
#: ``comm``-to-``pid`` distance: **424 to 560 bytes**, so 2400 carries over 4x
#: headroom, and the arm64 range sits inside the x86_64 range -- there is no
#: architectural signal in the number. What matters for discrimination is that
#: the decoys on those two dumps are 2.5 GB and 5.7 GB away.
VALIDATOR_BACKWARD_SPAN = 2400

#: How far *below* the validated candidate ``sweep_window`` reaches.
#:
#: The quantity this has to cover is ``offsetof(task_struct, pid)``, because
#: `validate_init_task_at` returns a proxy for ``pid`` and Stage A has to reach
#: the struct base from there. Measured: 2456 on 6.5.0-41, 2496 on 5.15.0-173,
#: 2768 on 6.14.0-37 -- so 4096 carries roughly 1.5x headroom, not the 4x its
#: sibling above enjoys. It is inherited from the original implementation
#: rather than calibrated; do not quote it as a measured value, and do not
#: shrink it without re-measuring ``offsetof(pid)`` across the whole corpus.
#:
#: Note it is *not* bounded by `VALIDATOR_BACKWARD_SPAN`. That constant bounds
#: ``comm_phys - task_phys``, a different distance: `validate_init_task_at`
#: says outright that its window does not reach the struct base on 11 of the
#: 16 ground-truth profiles and does not need to.
_SWEEP_BACKWARD_SPAN = 4096

#: How far past ``comm`` the same window runs, to cover the late-struct
#: ``list_head`` fields Stage A votes on.
#:
#: Not the `_SELF_REF_FIELDS` -- ``ptraced``, ``ptrace_entry`` and
#: ``thread_group`` all sit *before* ``comm`` (2840/2856/absent on 6.14.0-37,
#: 2528/2544/2632 on 6.5.0-41, against ``comm`` at 3312 and 2960), so they are
#: already inside the backward half and justify nothing here. They are also
#: `_resolve_init_task_base`'s input, not Stage A's: Stage A matches any
#: self-referential pointer pair and never consults a field name. What this
#: span buys is the fields after ``comm``: on 6.14.0-37 ``cg_list`` 3936,
#: ``pi_state_list`` 3976 and ``perf_event_list`` 4080, all inside
#: ``comm + 2048``. The magnitude is inherited, with the same caution.
_SWEEP_FORWARD_SPAN = 2048

#: Sanity ceiling on the whole window, and the only number constraining the two
#: spans jointly.
#:
#: It cannot fire from `synthesize_init_task_va`: that caller's ``task_phys``
#: came from `validate_init_task_at`, so ``comm_phys - task_phys`` is under
#: `VALIDATOR_BACKWARD_SPAN` and the window is at most
#: ``2400 + 4096 + 2048 + 7 = 8551`` bytes. It guards a *second* caller, which
#: is why `sweep_window` returns None rather than asserting. The value is a
#: little over twice `MAX_TASK_STRUCT_SIZE` and is likewise inherited -- the
#: gap between 14336 and 32768 is slack, not a derivation.
_MAX_SWEEP_WINDOW = 32768


def sweep_window(
    task_phys: int, comm_phys: int, arch: ArchDefinition
) -> tuple[int, int] | None:
    """The physical window `synthesize_init_task_va` sweeps for pointer pairs.

    ``(read_start, read_end)``, or None when the two ends do not describe a
    window worth reading. Extracted from the sweep loop so the spans, the
    pointer-boundary rounding and the size ceiling stay one unit: a caller --
    or a test -- that wants to know what the sweep will read asks this rather
    than reassembling it from the constants, which is how a mirror of it comes
    to omit the ceiling or hardcode an 8-byte pointer.

    *read_start* is rounded **down** to a pointer boundary, because Stage A
    walks the buffer at ``arch.pointer_size`` stride from offset 0 and so
    inherits this alignment. `validate_init_task_at` returns the first zero u32
    with a downstream list_head, which is only 4-byte aligned and in practice
    is not the `pid` field at all -- so on every dump where it landed at
    ``phys % 8 == 4``, every "pointer" read here straddled two real ones, no
    self-referential pair survived, the majority vote collapsed below its own
    threshold, and the *correct* init_task was discarded. Execution then fell
    through to the ``b"swapper\\x00\\x00"`` pattern, which matches a never-booted
    copy of the kernel image. Roadmap R25; measured on 3 of 5 affected dumps,
    and a no-op on an already-aligned candidate.

    Neither end is clamped to the physical range the candidate sits in, so a
    candidate near either boundary yields a window `MemoryDump.read` refuses.
    That refusal is handled at the call site, deliberately: see the `except`
    arm there for why declining beats reading short.
    """
    read_start = (
        max(0, task_phys - _SWEEP_BACKWARD_SPAN) & ~(arch.pointer_size - 1)
    )
    read_end = comm_phys + _SWEEP_FORWARD_SPAN
    if not 0 < read_end - read_start <= _MAX_SWEEP_WINDOW:
        return None
    return read_start, read_end


@dataclass(frozen=True)
class InitTaskResult:
    """Result of init_task VA synthesis, including data needed for pointer-following."""

    va: int  # de-shifted VA for ISF
    phys: int  # physical address (for pointer following)
    va_to_pa_delta: int  # runtime_VA - phys (for VA->PA conversion)


def btf_member_offset(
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


def find_init_task_blind(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    symbols: dict[str, int] | None = None,
    result: object | None = None,
    *,
    anchor_phys: int | None = None,
) -> int | None:
    """Find init_task via swapper/0 string scan (no BTF required).

    Scans for the "swapper/0" comm string and validates each hit by
    looking for a PID=0 + tasks list_head pair within the expected
    task_struct window. See ``validate_init_task_at`` for the
    validation strategy.

    A12: collects ALL validated candidates rather than early-returning
    on the first hit, then disambiguates via
    ``disambiguate_init_task_candidates``. Containerized hosts expose
    the host-kernel init_task plus one per guest VM — the first hit
    is not reliably the host.

    ``anchor_phys`` (R69) is the physical address of the task_struct base,
    derived independently of any candidate here -- see
    ``profile_probe.resolve_init_task_phys``. Passed straight through to
    ``disambiguate_init_task_candidates``; keyword-only with a default of
    None so every existing caller keeps working unchanged.
    """
    patterns = [b"swapper/0\x00", b"swapper\x00\x00"]
    # Scan the full physical address space. On systems with >4 GB RAM,
    # the PCI hole (typically 2-4 GB) pushes kernel .data above 4 GB
    # physical, so a 6 GB cap misses init_task on large-RAM systems.
    max_phys = max_physical_address(dump)
    regions = [ScanRegion(start=0, end=max_phys, alignment=1, description="init_task")]

    candidates: list[int] = []
    for pattern in patterns:
        offsets = dump.scan_pattern(pattern, regions, max_results=256)
        for comm_phys in offsets:
            task_phys = validate_init_task_at(dump, comm_phys, arch)
            if task_phys is not None and task_phys not in candidates:
                candidates.append(task_phys)

    return disambiguate_init_task_candidates(
        candidates, symbols, arch, result, anchor_phys=anchor_phys,
    )


def disambiguate_init_task_candidates(
    candidates: list[int],
    symbols: dict[str, int] | None,
    arch: ArchDefinition | None,
    result: object | None,
    *,
    anchor_phys: int | None = None,
) -> int | None:
    """Pick the host init_task from a list of validated candidates.

    Ranking rules (A12, revised by R69):

    1. If zero candidates -> None.
    2. If exactly one candidate -> that candidate.
    3. If ``anchor_phys`` is given -- the physical address of the
       task_struct base, derived independently of any candidate here
       (see ``profile_probe.resolve_init_task_phys``) -- prefer the
       candidate that falls inside ``[anchor_phys -
       VALIDATOR_BACKWARD_SPAN, anchor_phys + MAX_TASK_STRUCT_SIZE)``.
       The window reaches *backwards* as well, and that half is the
       point: ``validate_init_task_at`` scans back from ``comm`` and
       returns a proxy that in practice sits **below** the base -- 744
       bytes below it on both no-BTF dumps measured. Both operands are
       physical, absolute addresses,
       so this is commensurable, unlike the low-12-bit VA/phys
       aliasing check this replaced (that compared a PID-field
       physical address's page offset against a struct-base virtual
       address's page offset, which only agree when
       ``offsetof(task_struct, pid) % 4096 == 0`` -- true of no
       measured kernel). Exactly one candidate must land inside the
       window; two or more is ambiguous, not a win, and falls through
       to rule 4 with a distinct cause.
    4. Otherwise pick the candidate with the LOWEST physical address.
       (Every candidate here is a physical address -- see the return
       note below -- so this rule, and every log line naming it, is
       ``min()`` over physical addresses. It was labelled "lowest VA"
       until R78; the label was wrong, never the behaviour.)
       ``container_host=True`` + a warning is attached ONLY when no
       anchor was available at all -- that is the one case where "this
       might be some other, unrelated kernel entirely" is still an open
       question. When an anchor exists but rule 3 could not settle on
       it (no candidate inside its window, or several), the anchor
       already answers that question -- the real init_task's physical
       neighbourhood is known -- so calling the result a container
       guest would stack a second wrong guess on top of whatever made
       rule 3 miss.

    Returns the selected physical address (candidates already hold
    physical addresses from ``validate_init_task_at``).
    """
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]

    logger.info(
        "A12: %d init_task candidates validated, disambiguating", len(candidates)
    )

    # Rule 3: prefer the candidate inside the anchor's task_struct window.
    in_window: list[int] = []
    if anchor_phys is not None:
        in_window = [
            cand_phys
            for cand_phys in candidates
            if -VALIDATOR_BACKWARD_SPAN
            <= cand_phys - anchor_phys
            < MAX_TASK_STRUCT_SIZE
        ]
        if len(in_window) == 1:
            selected = in_window[0]
            logger.info(
                "A12: selected candidate %#x inside task_struct window "
                "anchored at %#x", selected, anchor_phys,
            )
            return selected
        if in_window:
            logger.info(
                "A12: %d candidates fell inside the task_struct window "
                "anchored at %#x -- ambiguous, falling through to "
                "lowest-physical rule", len(in_window), anchor_phys,
            )
        else:
            logger.info(
                "A12: no candidate fell inside the task_struct window "
                "anchored at %#x, falling through to lowest-physical rule",
                anchor_phys,
            )

    # Rule 4: lowest physical address wins -- but among the corroborated
    # candidates when the anchor produced any. Two candidates within 16 KB of
    # a verified anchor are both in or beside the real `task_struct`; a decoy
    # gigabytes lower is not, and letting it win because it sorts first would
    # discard the one piece of evidence this function actually has. Ambiguity
    # means "the anchor cannot choose between these", not "ignore the anchor".
    # Not reachable on today's corpus, where no dump puts two candidates in the
    # window, so this is a correctness argument rather than a measured fix.
    selected = min(in_window) if in_window else min(candidates)
    if anchor_phys is None:
        logger.warning(
            "A12: no kallsyms anchor available, selecting lowest-physical "
            "candidate %#x from %d candidates (container_host=True)",
            selected, len(candidates),
        )
        if result is not None:
            # result is a PipelineResult; access metadata/warnings duck-typed.
            result.metadata["container_host"] = True  # type: ignore[attr-defined]
            result.warnings.append(  # type: ignore[attr-defined]
                f"Multiple init_task candidates detected ({len(candidates)}); "
                f"no kallsyms anchor available; selected lowest-physical candidate "
                f"{selected:#x}. Result may be a containerized guest rather "
                f"than the bootstrap host kernel."
            )
    elif in_window:
        logger.warning(
            "A12: %d candidates matched the kallsyms-derived anchor %#x "
            "ambiguously, selecting lowest-physical candidate %#x",
            len(in_window), anchor_phys, selected,
        )
        if result is not None:
            result.warnings.append(  # type: ignore[attr-defined]
                f"Multiple init_task candidates detected ({len(candidates)}); "
                f"{len(in_window)} fell inside the kallsyms-derived "
                f"task_struct window at {anchor_phys:#x}, which is ambiguous "
                f"rather than corroborating; selected lowest-physical candidate "
                f"{selected:#x}."
            )
    else:
        logger.warning(
            "A12: kallsyms-derived anchor %#x matched none of %d "
            "candidates, selecting lowest-physical candidate %#x",
            anchor_phys, len(candidates), selected,
        )
        if result is not None:
            result.warnings.append(  # type: ignore[attr-defined]
                f"Multiple init_task candidates detected ({len(candidates)}); "
                f"the kallsyms-derived task_struct anchor {anchor_phys:#x} "
                f"matched none of them; selected lowest-physical candidate "
                f"{selected:#x}."
            )
    return selected


def validate_init_task_at(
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
       for a ``list_head`` pair — two consecutive pointer-aligned,
       pointer-wide values that both pass ``arch.is_kernel_va`` (which masks
       ARM64 KASAN/MTE top-byte tags via A7).
    4. The first PID candidate that has BOTH zero AND a downstream
       list_head wins. Return its physical address.

    The window covers 56..2400 bytes before comm — wide enough for
    every ``task_struct`` size from kernel 3.10 (~3 KB) through 6.14
    (~14 KB) without requiring per-version offset tables.
    """
    # The requirement is NOT "reach the struct base" -- 11 of the 16
    # ground-truth profiles have `offsetof(comm) >= 2400`, so the window does
    # not reach it there and does not need to. What the window must span is
    # `comm` back past `pid`, measured at 424..560 bytes across those same 16
    # profiles, so 2400 carries over 4x headroom. (An earlier comment here
    # justified the constant by "comm offsets 1200..3200", which is the wrong
    # quantity and would invite shrinking it toward a value that breaks.)
    window_size = min(VALIDATOR_BACKWARD_SPAN, comm_phys)
    if window_size < 56:  # smallest plausible task_struct prefix
        return None
    window_start = comm_phys - window_size
    # `OutOfBoundsError`, not a bare `Exception`. The window is clamped to
    # `comm_phys` -- physical zero -- and not to the start of the physical
    # range `comm_phys` sits in, so a `comm` less than `VALIDATOR_BACKWARD_SPAN`
    # bytes into a range begins the read inside the preceding hole and `read`
    # refuses it. That refusal is an expected outcome and declining is the
    # right answer to it: widening the read would splice the container's own
    # bytes, and narrowing it would validate against a window too short to hold
    # `pid`. Every *other* exception is a fault in this function, and used to
    # be swallowed into the same silent `None`. Now it propagates.
    try:
        window = dump.read(window_start, window_size)
    except OutOfBoundsError:
        logger.debug(
            "init_task candidate at %#x declined: its %d-byte backward window "
            "from %#x crosses a physical range boundary",
            comm_phys, window_size, window_start,
        )
        return None
    if len(window) != window_size:
        return None

    endian = "<"
    if arch is not None and arch.endianness.value == ">":
        endian = ">"

    # Pointer width and its struct format come from the architecture, not from
    # a hardcoded 8. `pointer_format` already carries endianness, so it is used
    # bare -- never concatenated onto `endian`. On the two 64-bit
    # architectures the pipeline currently admits this is the same "<Q"/">Q"
    # and the same stride as before.
    ptr_size = arch.pointer_size if arch is not None else 8
    ptr_fmt = arch.pointer_format if arch is not None else "<Q"

    def is_kernel_va(value: int) -> bool:
        if arch is not None:
            return arch.is_kernel_va(value)
        # Fallback: assume x86_64 4-level paging canonical kernel range.
        return 0xFFFF_8000_0000_0000 <= value <= 0xFFFF_FFFF_FFFF_FFFF

    # Pass 1: collect PID=0 candidates (4-byte aligned u32 == 0).
    # Skip the tail of the window; PID must sit before any
    # following list_head and well before comm.
    #
    # The margin is deliberately `2 * ptr_size` -- exactly today's literal 16
    # at ptr_size == 8 -- and not the principled `4 + 2 * ptr_size` (a PID
    # needs a whole list_head to still fit after it). The two happen to be
    # observationally equal, because the candidates the tighter bound drops
    # all satisfy `search_start >= window_size - 2 * ptr_size`, which makes
    # pass 2's range empty and so they could never have returned anything.
    # That equality is an argument about pass 2's stop bound, not about pass 1,
    # so it stops holding the moment pass 2 changes. Keeping the literal value
    # keeps this a refactor; tightening the reach is a separate, measured
    # change that has to re-derive the argument.
    pid_candidates: list[int] = []
    for off in range(0, window_size - 2 * ptr_size, 4):
        val = struct.unpack_from(f"{endian}I", window, off)[0]
        if val == 0:
            pid_candidates.append(off)
    if not pid_candidates:
        return None

    # Pass 2: validate via a list_head pair (two consecutive
    # pointer-aligned kernel VA pointers) appearing AFTER the PID and
    # BEFORE comm. The tasks list_head sits between pid and comm in every
    # known task_struct layout (kernel 3.x through 6.x).
    for pid_off in pid_candidates:
        # Round the first probe up to a pointer boundary.
        search_start = ((pid_off + 4) + ptr_size - 1) & ~(ptr_size - 1)
        for lh_off in range(search_start, window_size - 2 * ptr_size, ptr_size):
            p1 = struct.unpack_from(ptr_fmt, window, lh_off)[0]
            p2 = struct.unpack_from(ptr_fmt, window, lh_off + ptr_size)[0]
            if is_kernel_va(p1) and is_kernel_va(p2):
                # PID=0 + tasks list_head confirmed.
                return window_start + pid_off
    return None


def synthesize_init_task_va(
    dump: MemoryDump,
    arch: ArchDefinition,
    kaslr_shift: int,
    symbols: dict[str, int],
    btf_table: BTFTypeTable | None = None,
    *,
    text_base: int | None = None,
) -> InitTaskResult | None:
    """Derive init_task virtual address from self-referential list_head fields.

    When CONFIG_KALLSYMS_ALL=n, init_task (a .data symbol) is absent
    from kallsyms.  This method recovers its de-shifted VA by:

    1. Scanning for "swapper/0" to locate init_task physically.
    2. Validating via PID=0 + list_head (existing ``validate_init_task_at``).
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

    *text_base* is a kallsyms-free start-of-kernel-text VA -- in practice the
    hardware anchor's (`recovery.hardware_anchors`), carved from the x86-64
    IDT with no symbols at all. It exists so the R25 plausibility bound still
    binds when *symbols* holds neither ``_stext`` nor ``_text``: see
    `_is_plausible_init_task_va`. It must be expressed in the same de-shifted
    frame as *symbols*, so a caller holding a runtime-frame anchor subtracts
    *kaslr_shift* before passing it. This function does not do that conversion
    itself and must not: it cannot tell a runtime-frame anchor from an
    already-de-shifted one, and guessing wrong moves the bound by the whole
    KASLR slide. Deliberately *not* written into *symbols* as a synthetic
    ``_stext`` -- that dict is emitted into the ISF, and a carved estimate is
    not a symbol the kernel has.
    """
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

    # `comm` is what the scan actually matched, so its offset turns the struct
    # base from a vote into arithmetic. That matters most exactly where the vote
    # is weakest: `thread_group` left `task_struct` in 6.7, leaving the two
    # remaining self-referential fields to produce two votes, which a decoy
    # 0x100 lower can tie -- and `Counter.most_common` breaks a tie by insertion
    # order, which here is ascending address, so the decoy wins. Measured on
    # ubuntu-24.04, and it is why every kernel >= 6.7 in the corpus came out
    # exactly 0x100 low. Roadmap R25.
    comm_offset = (
        btf_member_offset(btf_table, "task_struct", "comm")
        if btf_table is not None
        else None
    )

    patterns = [b"swapper/0\x00", b"swapper\x00\x00"]
    # Deliberately not `profile_probe.max_physical_address`: that helper falls
    # back to `len(dump)` when the format declares no ranges, whereas synthesis
    # declines outright. Do not unify the two.
    phys_ranges = dump.format.physical_ranges()
    if not phys_ranges:
        return None
    max_phys = max(end for _, end in phys_ranges)
    regions = [ScanRegion(
        start=0, end=max_phys, alignment=1, description="init_task_va",
    )]

    ptr_size = arch.pointer_size
    ptr_fmt = arch.pointer_format

    for pattern in patterns:
        offsets = dump.scan_pattern(pattern, regions, max_results=256)
        for comm_phys in offsets:
            task_phys = validate_init_task_at(dump, comm_phys, arch)
            if task_phys is None:
                continue

            window = sweep_window(task_phys, comm_phys, arch)
            if window is None:
                continue
            read_start, read_end = window
            read_size = read_end - read_start
            # `OutOfBoundsError`, not a bare `Exception`, for
            # `validate_init_task_at`'s reason. `sweep_window` clamps neither
            # end to the containing physical range, so a candidate near either
            # boundary has its read refused. Declining is right -- `read_chunk`
            # would answer short and Stage A's majority vote would then be
            # taken over a truncated struct -- but it is no longer silent, and
            # a fault in this loop no longer looks like one.
            try:
                data = dump.read(read_start, read_size)
            except OutOfBoundsError:
                logger.debug(
                    "init_task candidate at %#x declined: its pointer-sweep "
                    "window [%#x, %#x) crosses a physical range boundary",
                    task_phys, read_start, read_end,
                )
                continue
            if len(data) < read_size:
                continue

            # --- Stage A: find self-referential list_head pairs ---
            self_ref_pairs: list[tuple[int, int]] = []  # (phys, masked_va)
            for off in range(0, len(data) - 2 * ptr_size, ptr_size):
                next_val = struct.unpack_from(ptr_fmt, data, off)[0]
                prev_val = struct.unpack_from(ptr_fmt, data, off + ptr_size)[0]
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
            resolved = _resolve_init_task_base(
                agreeing, best_delta, task_phys, read_start, data,
                btf_field_offsets, arch, kaslr_shift, symbols, ptr_fmt,
                comm_phys=comm_phys, comm_offset=comm_offset,
                text_base=text_base,
            )
            if resolved is not None:
                va, base_phys = resolved
                return InitTaskResult(
                    va=va, phys=base_phys,
                    va_to_pa_delta=best_delta,
                )

    return None


def _text_anchor(
    symbols: dict[str, int], text_base: int | None,
) -> tuple[int, str] | None:
    """The start-of-text VA an ``init_task`` candidate is judged against, named.

    Returns ``(virtual_address, source_name)``, or None when no source answered.
    The name travels with the address because `_implausibility_reason` has to
    say which oracle it judged against: "beyond 128 MiB from ``_stext``" and
    "beyond 128 MiB from a carved IDT's text base" are different statements
    with different confidence, and a rejection that blurs them is the R24
    defect again.

    kallsyms answers first -- ``_stext``, else ``_text`` -- because it is the
    sharpest statement of where ``.text`` begins and it already lives in the
    de-shifted frame the candidate is expressed in. The kallsyms-free hardware
    anchor (`recovery.hardware_anchors`, the x86-64 IDT's lowest handler
    rounded down to the KASLR alignment) is the fallback. It is coarser, and
    coarse downwards: rounding can place it below the true ``_stext``, which
    can only widen the accepted window, never narrow it below the truth. That
    is the safe direction for a bound whose job is to reject answers 256 MiB
    and further out.

    None means neither source answered -- an absence of evidence, which callers
    must not read as evidence of absence.
    """
    for name in ("_stext", "_text"):
        va = symbols.get(name)
        if va:
            return va, name
    if text_base is not None:
        return text_base, "the hardware-anchor text base"
    return None


def _stext_distance(
    de_shifted_va: int,
    symbols: dict[str, int],
    *,
    text_base: int | None = None,
) -> int | None:
    """Distance from the start of kernel text to a candidate init_task.

    Both operands are de-shifted, so this is a comparison within one frame --
    kallsyms' own when kallsyms answered, and the frame *text_base* was handed
    over in when it did not (the caller owes that conversion; see
    `synthesize_init_task_va`). None means neither kallsyms nor a hardware
    anchor supplied a text anchor -- an absence of evidence, which callers must
    not read as evidence of absence.
    """
    anchor = _text_anchor(symbols, text_base)
    if anchor is None:
        return None
    return de_shifted_va - anchor[0]


def _is_plausible_init_task_va(
    de_shifted_va: int,
    symbols: dict[str, int],
    arch: ArchDefinition,
    *,
    text_base: int | None = None,
) -> bool:
    """Whether *de_shifted_va* can be ``init_task`` at all.

    The cheapest true statement about ``init_task`` that a wrong answer cannot
    satisfy: it lives in ``.data``, which the linker places after ``.text``, so
    it follows ``_stext`` by a bounded amount (see
    :data:`MAX_STEXT_TO_INIT_TASK`).

    This guard existed only on the heuristic strategy, which is the one that
    almost never runs. The BTF-guided strategy accepted any candidate with two
    agreeing votes and a kernel-range VA, and that is how a VA derived against
    an entirely different copy of the kernel image was published as
    ``init_task`` and then used to anchor every pointer-following recovery in
    the pipeline. Roadmap R25.

    *text_base* is why the guard no longer collapses under
    ``CONFIG_KALLSYMS=n``. Without it the distance test was reachable only when
    kallsyms had supplied ``_stext``, so on a kernel built with no kallsyms at
    all -- exactly the regime the R25 wrong answers were measured in -- the
    guard degraded to ``arch.is_kernel_va()`` on *every* candidate and
    published the first plausible-looking address. A kallsyms-free text base
    from the hardware anchor closes that: the bound is enforced whenever any
    source can state where text starts, and the fail-open below survives only
    for the case where genuinely nothing can.
    """
    if not arch.is_kernel_va(de_shifted_va):
        return False
    distance = _stext_distance(de_shifted_va, symbols, text_base=text_base)
    if distance is None:
        return True
    return 0 <= distance <= MAX_STEXT_TO_INIT_TASK


def _implausibility_reason(
    de_shifted_va: int,
    symbols: dict[str, int],
    arch: ArchDefinition,
    *,
    text_base: int | None = None,
) -> str:
    """Say which clause of `_is_plausible_init_task_va` a candidate failed.

    A rejection that cannot name its cause is the R24 defect in miniature, and
    this one rejects the anchor everything else is built on. The message names
    the oracle it judged against, not just the distance, because a rejection
    measured from a carved IDT's text base carries different weight from one
    measured against kallsyms' ``_stext``.
    """
    if not arch.is_kernel_va(de_shifted_va):
        return f"{de_shifted_va:#x} is not a kernel virtual address"
    anchor = _text_anchor(symbols, text_base)
    if anchor is None:
        return (
            "no reason (neither kallsyms nor a hardware anchor supplied a "
            "text base to judge against)"
        )
    text_va, source = anchor
    distance = de_shifted_va - text_va
    if distance < 0:
        return (
            f"it precedes {source} ({text_va:#x}) by "
            f"{-distance / 1048576:.1f} MiB, and .data follows .text"
        )
    return (
        f"it follows {source} ({text_va:#x}) by {distance / 1048576:.1f} MiB, "
        f"beyond the {MAX_STEXT_TO_INIT_TASK / 1048576:.0f} MiB seen across "
        f"the corpus"
    )


def _resolve_init_task_base(
    agreeing: list[tuple[int, int]],
    delta: int,
    task_phys: int,
    read_start: int,
    data: bytes,
    btf_field_offsets: dict[int, str],
    arch: ArchDefinition,
    kaslr_shift: int,
    symbols: dict[str, int],
    ptr_fmt: str,
    *,
    comm_phys: int,
    comm_offset: int | None,
    text_base: int | None = None,
) -> tuple[int, int] | None:
    """Compute init_task de-shifted VA from self-referential pairs + delta.

    Three strategies, strongest first: arithmetic from the matched ``comm``
    string, a vote over BTF-known self-referential fields, and a scoring
    heuristic. Every one of them is now filtered through
    `_is_plausible_init_task_va`, so a strategy can decline rather than publish
    a confident wrong answer.

    Returns ``(de_shifted_va, base_phys)`` or None.
    """
    def de_shift(base_phys: int) -> int:
        """Runtime VA of *base_phys*, brought into kallsyms' frame."""
        return arch.mask_pointer((base_phys + delta - kaslr_shift) & ((1 << 64) - 1))

    # --- Strategy 0 (exact): the matched string *is* the anchor ---
    # `comm_phys` is where "swapper/0" was found, and BTF says how far `comm`
    # sits into `task_struct`, so the base is a subtraction rather than a
    # majority verdict. Nothing here can tie, which is the point: the vote
    # below has only two candidates to work with on kernels >= 6.7, and a decoy
    # that ties it wins on insertion order.
    if comm_offset is not None and comm_phys - comm_offset >= 0:
        base_phys = comm_phys - comm_offset
        va = de_shift(base_phys)
        if base_phys % 64 != 0:
            # Not fatal, just not corroborated: `task_struct` is cache-line
            # aligned on every kernel measured, so a misaligned base means the
            # match or the offset is not what it claims. Fall through rather
            # than trust it.
            logger.debug(
                "comm-anchored init_task base %#x is not 64-byte aligned; "
                "falling through to the vote", base_phys,
            )
        elif _is_plausible_init_task_va(va, symbols, arch, text_base=text_base):
            logger.info(
                "init_task VA (comm-anchored): %#x (base_phys=%#x, "
                "comm at +%d)", va, base_phys, comm_offset,
            )
            return va, base_phys
        else:
            logger.warning(
                "Rejecting comm-anchored init_task VA %#x: %s. This is the "
                "signature of a candidate derived against a different copy of "
                "the kernel image than the running one.",
                va,
                _implausibility_reason(va, symbols, arch, text_base=text_base),
            )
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
                va = de_shift(base_phys)
                # Filtered before the vote, not after: an implausible candidate
                # that out-votes a plausible one used to win outright.
                if not _is_plausible_init_task_va(
                    va, symbols, arch, text_base=text_base
                ):
                    continue
                va_with_phys.append((va, base_phys))

        if va_with_phys:
            va_counts = _Ctr(va for va, _ in va_with_phys)
            best_count = max(va_counts.values())
            # Require >=2 independent fields to agree (prevents false
            # positives from non-init_task self-ref pairs).
            tied = [va for va, c in va_counts.items() if c == best_count]
            if best_count >= 2 and len(tied) == 1:
                best_va = tied[0]
                best_phys = next(p for v, p in va_with_phys if v == best_va)
                logger.info(
                    "init_task VA (BTF-guided): %#x (%d/%d fields agree)",
                    best_va, best_count, len(va_with_phys),
                )
                return best_va, best_phys
            if best_count >= 2:
                # A tie is not a verdict, and this vote has no way to break
                # one. `most_common(1)` resolved ties by insertion order, which
                # here is ascending address, so a decoy *below* the real base
                # won by construction -- and since `thread_group` left
                # `task_struct` in 6.7 there are only two fields left to vote,
                # making ties the normal case on modern kernels rather than the
                # exception. Nor is proximity to `_stext` a fix: the decoy is
                # the nearer one. Nothing inside this strategy distinguishes
                # them, so it declines and lets Strategy 2 decide on
                # independent evidence -- the bytes at the candidate base.
                # Roadmap R25.
                logger.info(
                    "BTF-guided: %d candidates tied at %d votes; the vote "
                    "cannot separate them, deferring to the scoring heuristic",
                    len(tied), best_count,
                )
            else:
                logger.debug(
                    "BTF-guided: best candidate has only %d agreement(s), "
                    "falling through to heuristic", best_count,
                )

    # --- Strategy 2 (fallback): heuristic struct base estimation ---
    earliest_pair_phys = min(p for p, _ in agreeing)
    best_base: int | None = None
    best_score = -1

    for pid_offset in range(200, 3200, 4):
        base = task_phys - pid_offset
        if base % 64 != 0 or base < 0:
            continue
        if base > earliest_pair_phys:
            continue

        de_shifted = de_shift(base)
        # One bound for every strategy, and the one the corpus actually
        # supports. This branch used to carry its own 256 MiB test, which the
        # tightest R25 wrong answer cleared *exactly*; the shared predicate is
        # both tighter and directional, since .data cannot precede .text.
        if not _is_plausible_init_task_va(
            de_shifted, symbols, arch, text_base=text_base
        ):
            continue
        if not all(0 < (p - base) < MAX_TASK_STRUCT_SIZE for p, _ in agreeing):
            continue

        score = 0
        dist = _stext_distance(de_shifted, symbols, text_base=text_base)
        if dist is not None:
            score += max(0, 28 - (dist >> 20))

        # First-bytes heuristic: thread_info.flags at offset 0
        base_in_window = base - read_start
        if 0 <= base_in_window <= len(data) - 16:
            first_qword = struct.unpack_from(ptr_fmt, data, base_in_window)[0]
            if first_qword == 0:
                score += 30
            elif first_qword < 0x100:
                score += 10
            # Check for a kernel VA at offset 16-32 (stack pointer)
            for stack_off in (16, 24):
                if base_in_window + stack_off + 8 <= len(data):
                    stack_val = struct.unpack_from(
                        ptr_fmt, data, base_in_window + stack_off
                    )[0]
                    if arch.is_kernel_va(stack_val):
                        score += 20
                        break

        if score > best_score:
            best_score = score
            best_base = base

    if best_base is not None:
        result_va = de_shift(best_base)
        logger.info(
            "init_task VA (heuristic): %#x (base_phys=%#x, score=%d, "
            "%d self-ref ptrs)",
            result_va, best_base, best_score, len(agreeing),
        )
        return result_va, best_base

    return None


def compute_banner_va(
    scan_results: list[ScanResult],
    banner_bytes: bytes | None,
    init_task_result: InitTaskResult | None,
    arch: ArchDefinition | None,
    kaslr_shift: int,
    *,
    va_bits: int | None = None,
    kernel_version: str | None = None,
) -> int:
    """Compute the linux_banner VA for the ISF symbol table.

    The dump may contain multiple copies of the banner string
    (dmesg log, /proc/version, modules).  Only the copy in the
    kernel image's ``.rodata`` has the correct VA.  We identify it
    by applying the kernel-image VA-to-PA delta from init_task and
    checking that the result falls inside the architecture's
    kernel-image window.

    *va_bits* and *kernel_version* are the two halves of the key that window is
    drawn from: the address width selects the layout and the kernel release
    selects the link-base generation within it, because the arm64 image base
    moved 1.875 GiB upwards when ``MODULES_VSIZE`` grew between 6.5 and 6.6 --
    the base moves by the growth, from 128 MiB to 2 GiB, not by the 2 GiB. A
    caller that has either should pass it. The window replaced a bare floor
    here, and the two fail in opposite directions -- a floor that is too low
    fails open and merely admits a spurious copy from module or vmalloc space,
    while a window drawn at the wrong width fails closed and admits nothing. A
    39-bit arm64 kernel maps its image at ``0xffffffc0…``, which the 48-bit
    default window misses by 127.75 TiB, so defaulting the width is not free.
    With neither argument the architecture answers with the lowest of its
    candidate windows -- lowest rather than narrowest, since the candidates are
    equally wide and it is the union of them that is too wide to be useful --
    and where it cannot state the window at all this function finds no
    banner rather than accepting a copy it cannot place.

    Returns a de-shifted VA, or 0 if the VA cannot be determined.
    """
    if init_task_result is None or arch is None:
        return 0

    # Resolved once, outside the loop: it is the same window for every candidate
    # copy, and the loop runs over every banner hit in the dump.
    image_window = arch.kernel_image_va_range(
        va_bits=va_bits, kernel_version=kernel_version
    )

    delta = init_task_result.va_to_pa_delta
    best_va = 0
    best_dist = 2**63

    for sr in scan_results:
        if sr.scanner_name != "linux_banner":
            continue
        # Must match the selected banner content (avoid mixing
        # linux_banner with linux_proc_banner on 6.1+ kernels).
        if sr.data != banner_bytes:
            continue
        raw_va = sr.offset + delta
        masked = arch.mask_pointer(raw_va & ((1 << 64) - 1))
        if image_window is None or not (
            image_window[0] <= masked <= image_window[1]
        ):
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
