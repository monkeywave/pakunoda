"""Walker confirmation of ``init_mm`` candidates, and its withdrawal and refusal texts.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import cached_property, partial
from typing import TYPE_CHECKING, ClassVar, TypeVar

from pakunoda.init_task import btf_member_offset
from pakunoda.recovery._reads import read_ptr_at_va

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.pagetable import PageTableWalker
    from pakunoda.core.translate import VirtualTranslator
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.readers import _PhysMemory
    from pakunoda.symbol_synthesis.reporting import _Publication


from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.init_mm_scan import (
    InitMmCandidate,
    _heads_its_own_list,
    _scan_for_init_mm,
)
from pakunoda.symbol_synthesis.readers import _raw_word_reader
from pakunoda.symbol_synthesis.translation import (
    _ImageTranslation,
    _self_tested_translator,
    _with_measured_walker,
    walker_at_pgd,
)

#: Appended to *warning_sink* when a borrowed ``active_mm`` had to be withdrawn.
#:
#: The address is not merely unproven, it is known to be the wrong object: on
#: swapper, ``active_mm`` points at whichever process ran last, so it is a slab
#: ``mm_struct`` rather than the static ``init_mm``. Emitting it put a
#: linear-map address in the profile under a static symbol's name, which is the
#: R16 defect. Withdrawal makes the failure visible instead of plausible.
INIT_MM_WITHDRAWN_WARNING = (
    "'init_mm' was withdrawn, not merely absent: init_task.active_mm held "
    "{:#x}, which is the mm_struct of the last process to run rather than the "
    "static init_mm, and the .data scan near init_task could not identify the "
    "real one. Emitting a slab address under a static symbol's name would make "
    "Volatility read a live process's page tables as the kernel's."
)


#: Filed against ``swapper_pg_dir`` when `_scan_for_init_mm` returned None,
#: which means this recovery has no ``init_mm.pgd`` to report
#: ``swapper_pg_dir`` from.
#:
#: ``swapper_pg_dir`` is derived here from ``init_mm.pgd``; it is never looked
#: up on its own, so the honest claim is narrower than "swapper_pg_dir is
#: missing". ``expected_pgd_va`` is read from vmcoreinfo's own published
#: ``swapper_pg_dir``, so on exactly the dumps where this fires, vmcoreinfo
#: *does* know the value, and ``pipeline.py`` adopts it there through a
#: separate, independent path. This text therefore says only that this
#: *route* produced nothing -- it must never assert the symbol is absent from
#: the profile, which is the whole point of R39.
#:
#: There are now two such separate paths, not one. Beside vmcoreinfo,
#: `ArchDefinition.required_symbol_aliases` supplies the value on x86_64
#: straight from ``init_top_pgt``, because ``#define swapper_pg_dir
#: init_top_pgt`` makes them one object; `pipeline.py` applies that in the
#: kallsyms block, before this recovery runs. So on x86_64 the profile
#: normally *already* carries the symbol when this warning is filed, which
#: makes the narrow wording more load-bearing rather than less.
SWAPPER_PG_DIR_DECLINED_WARNING = (
    "'swapper_pg_dir' was not produced by this recovery: it is derived from "
    "init_mm.pgd, and init_mm could not be identified here because {}. This "
    "says only that this route produced nothing, not that swapper_pg_dir is "
    "absent from the profile -- vmcoreinfo, when it publishes the symbol, "
    "reaches the ISF through a separate path."
)


#: Filed against ``init_mm`` when `_scan_for_init_mm` returned None and there
#: was no borrowed ``active_mm`` value in ``synthesized`` to withdraw -- i.e.
#: init_task had no readable ``mm``/``active_mm`` pointer at all, so this scan
#: was the only route that could have named ``init_mm``. Distinct from
#: :data:`INIT_MM_WITHDRAWN_WARNING`, which covers the other shape: a borrowed
#: value existed and had to be retracted. R39.
INIT_MM_NOT_IDENTIFIED_WARNING = "'init_mm' was not identified: {}."


#: What `_confirm_init_mm_by_walker`'s *walking* yields for a working root.
_Walked = TypeVar("_Walked")


#: At most this many distinct ``pgd`` values get a walker built to test them:
#: the walker route is for a window holding a handful of survivors (2 on Pixel 7
#: Android), not the thousand a filter alone can leave.
_MAX_WALKER_TESTED_PGDS = 16


def _confirm_init_mm_by_walker(
    candidates: Sequence[InitMmCandidate],
    walking: Callable[[int], _Walked | None],
    heads_own_list: Callable[[InitMmCandidate, _Walked], bool],
) -> InitMmCandidate | None:
    """The one candidate whose ``pgd`` is a working page-table root, or None (R249).

    For a dump with no independently-known `swapper_pg_dir` (a LEMON capture
    leaves no vmcoreinfo, and the masked regime withholds the symbol), the scan
    can only rank. *walking* returns a walker (or a translator walking with
    one) anchored at a ``pgd`` that passed `_build_verified_walker`'s
    self-test, or None; it is not asked again once a second ``pgd`` passes,
    since that alone leaves the answer ambiguous. Exactly one
    ``pgd`` may pass, and of the candidates carrying it exactly one may pass
    *heads_own_list* (the `tboot_mm` gate, walked); otherwise None -- a twin or
    a second working root leaves it ambiguous, as before.
    """
    pgds = sorted({c.pgd_va for c in candidates})
    if not pgds or len(pgds) > _MAX_WALKER_TESTED_PGDS:
        return None
    root = _sole_working_root(pgds, walking)
    if root is None:
        return None
    pgd, walked = root
    linked = [c for c in candidates if c.pgd_va == pgd and heads_own_list(c, walked)]
    return replace(linked[0], confirmed=True) if len(linked) == 1 else None


def _sole_working_root(
    pgds: Sequence[int],
    walking: Callable[[int], _Walked | None],
) -> tuple[int, _Walked] | None:
    """The one ``(pgd, walking(pgd))`` that is not None, or None; stops at a second."""
    found: tuple[int, _Walked] | None = None
    for pgd in pgds:
        walked = walking(pgd)
        if walked is None:
            continue
        if found is not None:
            return None
        found = (pgd, walked)
    return found


def _mm_heads_own_list(
    candidate: InitMmCandidate,
    mmlist_off: int | None,
    dump: MemoryDump,
    arch: ArchDefinition,
    translate: Callable[[int], int | None],
) -> bool:
    """`_heads_its_own_list` for *candidate*'s ``mmlist``, every read through *translate*."""
    if mmlist_off is None:
        return True

    raw_word = _raw_word_reader(dump, arch)

    def read_ptr(va: int) -> int | None:
        raw = read_ptr_at_va(va, raw_word, translate)
        return None if raw is None else arch.mask_pointer(raw)

    node = arch.mask_pointer(candidate.mm_va + mmlist_off)
    head_next = read_ptr(node)
    return head_next is not None and _heads_its_own_list(
        node,
        head_next,
        arch.pointer_size,
        read_ptr,
    )


# ------------------------------------------------------------------
# The synthesis's init_mm / swapper_pg_dir step (R251)
# ------------------------------------------------------------------


@dataclass(frozen=True)
class _PgdAnchors:
    """What the ``swapper_pg_dir`` step hands the walker build.

    *swapper_pgd_va* is the identified (published) root; *expected_pgd_va* is
    vmcoreinfo's own ``swapper_pg_dir`` re-shifted into the runtime frame;
    *unconfirmed_hint* is the ``.data`` scan's ranked but unconfirmed
    candidate's ``pgd``, withheld from the result. All runtime VAs.
    """

    swapper_pgd_va: int | None
    expected_pgd_va: int | None
    unconfirmed_hint: int | None

    def hinted_anchors(self) -> list[tuple[str, int]]:
        """The walker's fallback anchors, vmcoreinfo's first.

        The unconfirmed candidate reaches the walker on exactly the terms
        vmcoreinfo's value does -- a hint that must self-test against
        init_task's known mapping. The list never holds both, and that is
        structural rather than lucky: a hint exists only when the candidate
        was unconfirmed, which happens only on the ``expected_pgd_va is None``
        path.
        """
        hinted: list[tuple[str, int]] = []
        if self.expected_pgd_va is not None:
            hinted.append(("vmcoreinfo swapper_pg_dir", self.expected_pgd_va))
        if self.unconfirmed_hint is not None:
            hinted.append(("unconfirmed init_mm.pgd", self.unconfirmed_hint))
        return hinted


@dataclass(frozen=True)
class _MmOffsets:
    """The ``mm_struct`` members the ``.data`` scan reads, from BTF."""

    pgd: int
    mm_count: int | None
    mm_users: int | None
    #: The one member that separates `init_mm` from `tboot_mm`; every other
    #: field the scan reads is byte-identical between them by declaration.
    mmlist: int | None

    @classmethod
    def of(cls, btf_table: BTFTypeTable, pgd_off: int) -> _MmOffsets:
        """Look the three counters up in BTF, in the order the scan always has."""
        mm_count = btf_member_offset(btf_table, "mm_struct", "mm_count")
        mm_users = btf_member_offset(btf_table, "mm_struct", "mm_users")
        mmlist = btf_member_offset(btf_table, "mm_struct", "mmlist")
        return cls(pgd_off, mm_count, mm_users, mmlist)


@dataclass(frozen=True)
class _MmlistReader:
    """Pointer reads at runtime VAs for the ``mmlist`` gate, walking where it can (R249).

    The neighbour is a slab ``mm_struct`` in the linear map, and this runs
    before the pipeline's own walker exists: with a randomised linear map the
    arithmetic answer is not even in the dump (measured on Ubuntu 6.5.0-41 and
    6.14.0-37, where swap keeps ``mmlist`` non-empty), so the real `init_mm`
    failed closed. A walker anchored at vmcoreinfo's `swapper_pg_dir` -- the
    pgd every candidate here must already carry -- is built once, on the first
    read, and kept only if it self-tests; otherwise *translator* is used
    unchanged. Formerly the ``_mmlist_translate``/``_read_ptr_at_va`` closures.
    """

    mem: _PhysMemory
    translator: VirtualTranslator
    init_task: InitTaskResult
    expected_pgd_va: int | None
    vmcoreinfo: VMCoreinfoFacts | None

    @cached_property
    def translate(self) -> Callable[[int], int | None]:
        """The translator for the neighbour read, built at most once."""
        if self.expected_pgd_va is None:
            return self.translator.translate
        return (
            _self_tested_translator(
                self.mem.dump,
                self.translator,
                self.init_task,
                self.expected_pgd_va,
                self.mem.arch,
                self.vmcoreinfo,
            )
            or self.translator
        ).translate

    def ptr_at_va(self, va: int) -> int | None:
        """Read a pointer at runtime VA *va*, or None if it is unreachable."""
        return read_ptr_at_va(va, self.mem.ptr, self.translate)


@dataclass(frozen=True)
class _MmlistGate:
    """`_mm_heads_own_list` for a candidate, read through a measured walker."""

    mmlist_off: int | None
    mem: _PhysMemory
    translator: VirtualTranslator
    init_task: InitTaskResult

    def heads_own_list(self, candidate: InitMmCandidate, walker: PageTableWalker) -> bool:
        """Whether *candidate*'s ``mmlist`` heads its own list, walked by *walker*."""
        return _mm_heads_own_list(
            candidate,
            self.mmlist_off,
            self.mem.dump,
            self.mem.arch,
            _with_measured_walker(self.translator, walker, self.init_task).translate,
        )


def _expected_pgd_va(
    vmcoreinfo: VMCoreinfoFacts | None,
    arch: ArchDefinition,
    kaslr_shift: int,
) -> int | None:
    """vmcoreinfo's ``swapper_pg_dir``, re-shifted into the runtime frame, or None.

    An independently-known swapper_pg_dir turns the ``init_mm`` scan from a
    nearest-neighbour guess into a unique match. vmcoreinfo publishes it on
    both architectures; its symbols are in the link frame, so re-shifting puts
    it in the frame the scan reads. Available whenever vmcoreinfo publishes
    the symbol, independent of ``mm_struct.pgd``: it also serves as a walker
    anchor of last resort, for the dumps where ``active_mm`` borrows a user mm
    and the scan's uniqueness rule correctly declines to name a candidate.
    """
    if vmcoreinfo is None:
        return None
    published = vmcoreinfo.symbols.get("swapper_pg_dir")
    return None if published is None else arch.reshift_va(published, kaslr_shift)


def _file_init_mm_refusals(scan_cause: str, out: _Publication) -> None:
    """Refuse ``swapper_pg_dir``, then withdraw a borrowed ``init_mm`` or refuse it.

    swapper_pg_dir is derived from init_mm.pgd and nothing else, so a failure
    to identify init_mm means this recovery -- not necessarily the profile --
    has nothing for swapper_pg_dir (R40 stays closed: nothing assigns it from
    ``expected_pgd_va``). A borrowed slab address left in the result would
    publish a linear-map value as a static kernel symbol, which is what
    `find_layout_anomalies` exists to catch: absent is a clean failure, wrong
    is Volatility reading garbage. A withdrawal keeps its own wording rather
    than the scan's cause; with nothing borrowed, the scan was the only route
    that could have named init_mm, and it just said why it could not.
    """
    out.reporter.refuse("swapper_pg_dir", SWAPPER_PG_DIR_DECLINED_WARNING.format(scan_cause))
    if "init_mm" not in out.synthesized:
        out.reporter.refuse("init_mm", INIT_MM_NOT_IDENTIFIED_WARNING.format(scan_cause))
        return
    withdrawn = out.synthesized.pop("init_mm")
    logger.warning(
        "Withdrawing init_mm=%#x: it is init_task.active_mm, a "
        "borrowed user mm_struct, and the .data scan could not "
        "identify the real init_mm",
        withdrawn,
    )
    out.reporter.withdraw("init_mm", INIT_MM_WITHDRAWN_WARNING.format(withdrawn))


def _publish_swapper_pg_dir(swapper_pgd_va: int | None, out: _Publication) -> None:
    """Publish the identified root, last in the step, when there is one."""
    if swapper_pgd_va is None:
        return
    out.synthesized["swapper_pg_dir"] = out.de_shift(swapper_pgd_va)
    logger.debug(
        "swapper_pg_dir=%#x (runtime VA %#x)",
        out.synthesized["swapper_pg_dir"],
        swapper_pgd_va,
    )


@dataclass(frozen=True)
class SwapperPgDirStep:
    """``swapper_pg_dir`` from ``init_mm.pgd``, settling the borrowed ``init_mm``.

    On swapper (PID 0), active_mm borrows the LAST running process's mm -- it
    is NOT necessarily the static init_mm. init_mm.pgd is swapper_pg_dir (a
    kernel-image VA), whereas a user mm.pgd is a user page table (linear-map
    VA). The borrowed pointer is tried first; if its pgd is not in the image
    the ``.data`` near init_task is scanned for the real init_mm, and what
    the scan identifies *overwrites* the borrowed value rather than filling a
    gap (R16: Pakunoda emitted ``0xffff0000c4bf70c0`` where ground truth has
    ``0xffff8000098dc448``). How far out the scan looks is settled by
    :data:`_INIT_MM_SCAN_RADIUS`. *borrowed_mm_va* is what
    `recover_borrowed_init_mm` published, already in place in the result.
    """

    name: ClassVar[str] = "swapper_pg_dir"
    dump: MemoryDump
    arch: ArchDefinition
    init_task: InitTaskResult
    btf_table: BTFTypeTable
    mem: _PhysMemory
    image: _ImageTranslation
    kaslr_shift: int
    vmcoreinfo: VMCoreinfoFacts | None
    borrowed_mm_va: int | None

    def run(self, out: _Publication) -> _PgdAnchors:
        """Identify the root (publishing it last), or refuse and withdraw."""
        pgd_off = btf_member_offset(self.btf_table, "mm_struct", "pgd")
        swapper_pgd_va = self._pgd_from_borrowed_mm(pgd_off)
        expected_pgd_va = _expected_pgd_va(self.vmcoreinfo, self.arch, self.kaslr_shift)
        hint: int | None = None
        if swapper_pgd_va is None and pgd_off is not None:
            swapper_pgd_va, hint = self._identify_init_mm(
                _MmOffsets.of(self.btf_table, pgd_off),
                expected_pgd_va,
                out,
            )
        _publish_swapper_pg_dir(swapper_pgd_va, out)
        return _PgdAnchors(swapper_pgd_va, expected_pgd_va, hint)

    def _pgd_from_borrowed_mm(self, pgd_off: int | None) -> int | None:
        """The borrowed mm's ``pgd`` when it lies in the image window, else None.

        The upper bound is what the bare floor never had: a user mm's pgd in
        the linear map fell below the floor and was rejected, but a module or
        vmalloc pgd above it was accepted as image. A None window falls through
        to the scan, which is the fail-closed reading.
        """
        if self.borrowed_mm_va is None or pgd_off is None:
            return None
        mm_phys = self.image.translator.translate(self.borrowed_mm_va)
        pgd_va = None if mm_phys is None else self.mem.ptr(mm_phys + pgd_off)
        if pgd_va is None:
            return None
        window = self.image.image_window
        if window is not None and window[0] <= pgd_va <= window[1]:
            logger.debug(
                "Pointer-following: init_mm.pgd=%#x (kernel-image range) -> swapper_pg_dir",
                pgd_va,
            )
            return pgd_va
        logger.debug(
            "active_mm.pgd=%#x is linear-map (user mm); falling back to init_mm scan",
            pgd_va,
        )
        return None

    def _identify_init_mm(
        self,
        offsets: _MmOffsets,
        expected_pgd_va: int | None,
        out: _Publication,
    ) -> tuple[int | None, int | None]:
        """``(swapper_pgd_va, unconfirmed_hint)`` from the scan, publishing init_mm.

        An unconfirmed candidate is ranked, not identified: it is withheld
        from the result and offered to the walker as a hint. The scan appends
        exactly one cause whenever it declines to identify, so ``causes[0]``
        exists whenever no candidate is confirmed.
        """
        causes: list[str] = []
        candidates: list[InitMmCandidate] = []
        candidate = self._scan(offsets, expected_pgd_va, causes, candidates)
        if expected_pgd_va is None and (candidate is None or not candidate.confirmed):
            candidate = self._confirm_by_walker(candidates, offsets.mmlist) or candidate
        if candidate is not None and candidate.confirmed:
            out.synthesized["init_mm"] = out.de_shift(candidate.mm_va)
            logger.info(
                "init_mm from .data scan: %#x (confirmed against swapper_pg_dir)",
                out.synthesized["init_mm"],
            )
            return candidate.pgd_va, None
        _file_init_mm_refusals(causes[0], out)
        return None, None if candidate is None else candidate.pgd_va

    def _scan(
        self,
        offsets: _MmOffsets,
        expected_pgd_va: int | None,
        causes: list[str],
        candidates: list[InitMmCandidate],
    ) -> InitMmCandidate | None:
        """`_scan_for_init_mm`, keyed on the window the translator was built for.

        Defaulting ``va_bits``/``kernel_version`` would hand a 39-bit kernel
        the 48-bit window and reject every real candidate. *causes* collects
        the scan's own reason for declining (R39).
        """
        return _scan_for_init_mm(
            self.dump,
            self.arch,
            self.init_task.phys,
            offsets.pgd,
            image_delta=self.init_task.va_to_pa_delta,
            mm_count_off=offsets.mm_count,
            mm_users_off=offsets.mm_users,
            mmlist_off=offsets.mmlist,
            expected_pgd_va=expected_pgd_va,
            refusal_sink=causes,
            read_ptr_at_va=_MmlistReader(
                self.mem,
                self.image.translator,
                self.init_task,
                expected_pgd_va,
                self.vmcoreinfo,
            ).ptr_at_va,
            va_bits=self.image.translator.va_bits,
            kernel_version=self.image.release,
            kaslr_shift=self.kaslr_shift,
            candidate_sink=candidates,
        )

    def _confirm_by_walker(
        self,
        candidates: list[InitMmCandidate],
        mmlist_off: int | None,
    ) -> InitMmCandidate | None:
        """`_confirm_init_mm_by_walker` over the scan's candidates (no vmcoreinfo pgd)."""
        translator = self.image.translator
        return _confirm_init_mm_by_walker(
            candidates,
            partial(
                walker_at_pgd,
                self.dump,
                translator,
                self.init_task,
                self.arch,
                self.image.page_size,
            ),
            _MmlistGate(mmlist_off, self.mem, translator, self.init_task).heads_own_list,
        )
