"""The mount and mountpoint hash tables.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from pakunoda.recovery.fingerprints import (
    TABLE_SEARCH_SPAN,
)
from pakunoda.recovery.mount_hash import (
    MOUNT_HASHTABLE,
    MOUNTPOINT_HASHTABLE,
    SCAN_NOTE,
    MembershipInputs,
    recover_mount_hashtables,
)
from pakunoda.recovery.mount_namespace import mount_hash_nodes
from pakunoda.recovery.text_extent import TextExtent, window_after_text

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.core.translate import VirtualTranslator
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.code_reads import _KernelFunctions
    from pakunoda.symbol_synthesis.context import _LateInputs
    from pakunoda.symbol_synthesis.phases import _SharedReads
    from pakunoda.symbol_synthesis.readers import _VaReader
    from pakunoda.symbol_synthesis.reporting import _Publication


from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.code_reads import _table_pointer_predicate
from pakunoda.symbol_synthesis.windows import DATA_WINDOW_UNAVAILABLE_WARNING

#: The mount-hash names this module publishes. `recover_mount_hashtables` also
#: names the four shift/mask ints; they are not in `SYNTHESIZABLE_SYMBOLS` and
#: no plugin requires them, so they are logged rather than published.
_MOUNT_HASH_PUBLISHED = frozenset({MOUNT_HASHTABLE, MOUNTPOINT_HASHTABLE})


def _recover_mount_hash_step(
    btf_table: BTFTypeTable,
    window: tuple[int, int] | None,
    reader: _VaReader,
    read_function: _KernelFunctions | None,
    is_table_pointer: Callable[[int], bool],
    out: _Publication,
    membership: MembershipInputs | None = None,
) -> None:
    """Xref and/or cluster-scan the mount hash variables; publish the two tables."""
    arch = reader.arch
    found, notes = recover_mount_hashtables(
        btf_table=btf_table,
        read_function=read_function,
        decode=None if read_function is None else read_function.decode,
        read_ptr_at_va=reader.ptr,
        read_u32_at_va=reader.u32,
        is_table_pointer=is_table_pointer,
        scan_window=window,
        read_window_bytes=reader.raw,
        pointer_size=arch.pointer_size,
        byte_order=arch.endianness.value,
        membership=membership,
        sweep=arch.sweep_data_references,
    )
    logger.debug(
        "mount hash recovery: found %s, notes %s", {k: hex(v) for k, v in found.items()}, notes
    )
    published = {n: va for n, va in found.items() if n in _MOUNT_HASH_PUBLISHED}
    out.adopt(
        published,
        {
            name: _mount_hash_refusal(name, notes, window)
            for name in sorted(_MOUNT_HASH_PUBLISHED - published.keys())
        },
    )


def _mount_membership_for(
    btf_table: BTFTypeTable,
    reader: _VaReader,
    text_extent: Callable[[], TextExtent | None],
    synthesized: Mapping[str, int],
    reshift: Callable[[int], int],
    *,
    nsproxy: int | None,
    page_size: int | None,
) -> MembershipInputs:
    """`_mount_membership_inputs` fed from what the synthesis has published so far.

    The membership witness enumerates mounts from the `super_blocks` ring
    published just before it (back in the runtime frame), else from
    init_task.nsproxy; both are only walked once its gate lets it run.
    """
    super_blocks_link = synthesized.get("super_blocks")
    return _mount_membership_inputs(
        btf_table,
        reader,
        text_extent,
        super_blocks_head=None if super_blocks_link is None else reshift(super_blocks_link),
        nsproxy=nsproxy,
        page_size=page_size,
    )


def _mount_membership_inputs(
    btf_table: BTFTypeTable,
    reader: _VaReader,
    text_extent: Callable[[], TextExtent | None],
    *,
    super_blocks_head: int | None,
    nsproxy: int | None,
    page_size: int | None = None,
) -> MembershipInputs:
    """The membership witness's lazy inputs: the mount walk and the past-text window.

    Runtime frame throughout. Nothing is read until `recover_mount_hashtables`
    gates the witness in, so a table that names ``__lookup_mnt`` measures no
    text extent and walks no mount on its account. *page_size* is the
    VMCOREINFO ``PAGESIZE`` when the note carried one (as `_build_verified_walker`
    takes it), else the architecture's default.
    """

    def text_window() -> tuple[int, int] | None:
        extent = text_extent()
        return (
            None
            if extent is None
            else window_after_text(extent, TABLE_SEARCH_SPAN, reader.translate)
        )

    return MembershipInputs(
        hashed_nodes=lambda: mount_hash_nodes(
            btf_table, reader.ptr, super_blocks_head=super_blocks_head, nsproxy=nsproxy
        ),
        text_window=text_window,
        mask_pointer=reader.arch.mask_pointer,
        page_size=reader.arch.page_size if page_size is None else page_size,
    )


def _mount_hash_refusal(
    name: str,
    notes: Mapping[str, str],
    window: tuple[int, int] | None,
) -> str:
    """One refusal sentence from the xref note, the scan's report, or its absence."""
    scan = (
        f"scan: {notes[SCAN_NOTE]}"
        if SCAN_NOTE in notes
        else f"scan: {DATA_WINDOW_UNAVAILABLE_WARNING}"
        if window is None
        else "scan: no report"
    )
    return f"'{name}' was not recovered: {notes.get(name, 'no xref note')}; {scan}"


@dataclass(frozen=True)
class MountHashStep:
    """``mount_hashtable`` / ``mountpoint_hashtable`` (R251).

    The pair keeps its scan route on a symbol-less run. The membership
    witness reads the ``super_blocks`` published earlier in this synthesis at
    run time, and `_recover_mount_hash_step` is called by its global name
    here, so a patch of it still takes effect. *translator* is the walking one.
    """

    name: ClassVar[str] = "mount_hash"
    btf_table: BTFTypeTable
    reads: _SharedReads
    translator: VirtualTranslator
    text_extent: Callable[[], TextExtent | None]
    reshift: Callable[[int], int]
    nsproxy_va: int | None
    page_size: int | None

    @classmethod
    def bind(cls, ctx: _LateInputs) -> MountHashStep:
        """Bind to the walking translator, the text extent and ``init_nsproxy``."""
        phases, run = ctx.phases, ctx.run
        walking = phases.walking
        return cls(
            run.btf_table,
            phases.reads,
            walking.translator,
            walking.text_extent,
            run.frame.reshift,
            phases.anchors.nsproxy.nsproxy_va,
            phases.image.page_size,
        )

    def run(self, out: _Publication) -> None:
        """Xref and/or cluster-scan the two tables and publish them."""
        reads = self.reads
        _recover_mount_hash_step(
            self.btf_table,
            reads.data_window,
            reads.reader,
            reads.read_function,
            _table_pointer_predicate(self.translator),
            out,
            membership=_mount_membership_for(
                self.btf_table,
                reads.reader,
                self.text_extent,
                out.synthesized,
                self.reshift,
                nsproxy=self.nsproxy_va,
                page_size=self.page_size,
            ),
        )
