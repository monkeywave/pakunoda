"""The ``super_blocks`` list head and the sockfs operation tables.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from pakunoda.recovery.list_sentinels import (
    SUPER_BLOCKS_NO_ANCHOR_WARNING,
    recover_super_blocks,
)
from pakunoda.recovery.sockfs_ops import SOCKFS_OPS_SYMBOLS, recover_sockfs_ops

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.context import _LateInputs
    from pakunoda.symbol_synthesis.phases import _SharedReads
    from pakunoda.symbol_synthesis.readers import _VaReader
    from pakunoda.symbol_synthesis.reporting import _Publication
    from pakunoda.symbol_synthesis.sources import DerivationSource
    from pakunoda.symbol_synthesis.static_objects import _StaticObjectInputs


from pakunoda.symbol_synthesis.table_end import _layered_get


def _recover_sockfs_ops_step(
    symbols: Mapping[str, int] | None,
    inputs: _StaticObjectInputs,
    in_image: Callable[[int], bool],
    reshift: Callable[[int], int],
    out: _Publication,
) -> None:
    """Fill the sockfs ops the fingerprint route left open, from the sockfs superblock (R249).

    Gap-only: a name kallsyms or an earlier route answered is not sought. Under
    ``CONFIG_KALLSYMS=n`` every fingerprint member is a static function, so the
    fingerprint route can never answer there; this one needs only BTF, the
    published `super_blocks` and the task ring. Its answer supersedes the
    fingerprint's refusal; its own refusal never overwrites an earlier one.
    """
    known = symbols or {}
    # Built as ``SOCKFS_OPS_SYMBOLS - {**known, **synthesized}.keys()`` was --
    # a copy, then discards -- without merging the two tables.
    wanted = set(SOCKFS_OPS_SYMBOLS)
    wanted.difference_update(
        [name for name in SOCKFS_OPS_SYMBOLS if name in known or name in out.synthesized]
    )
    if not wanted:
        return
    head = _layered_get("super_blocks", known, out.synthesized)
    found, refused = recover_sockfs_ops(
        btf_table=inputs.btf_table,
        reads=inputs.reader,
        super_blocks_head=None if head is None else reshift(head),
        init_task_va=inputs.init_task_va,
        in_image=in_image,
        is_text=inputs.is_text,
        wanted=wanted,
    )
    _publish_sockfs_ops(wanted, found, refused, out)


def _publish_sockfs_ops(
    wanted: set[str],
    found: Mapping[str, int],
    refused: Mapping[str, str],
    out: _Publication,
) -> None:
    """Adopt the *wanted* ops found (superseding refusals); refuse the rest only if unexplained."""
    for name in wanted & found.keys():
        out.reporter.supersede(name)
    out.adopt({n: va for n, va in found.items() if n in wanted}, {})
    for name in wanted & refused.keys():
        out.reporter.refuse_if_unexplained(name, refused[name])


def _recover_super_blocks_step(
    init_fs: DerivationSource,
    btf_table: BTFTypeTable,
    reader: _VaReader,
    in_image: Callable[[int], bool],
    out: _Publication,
) -> None:
    """Walk the superblock ring from init_fs, or say init_fs was not there."""
    if init_fs.va is None:
        out.one(
            "super_blocks",
            None,
            f"{SUPER_BLOCKS_NO_ANCHOR_WARNING} init_fs itself was not "
            f"recovered ({init_fs.name}: {init_fs.silence})",
        )
        return
    out.one(
        "super_blocks",
        *recover_super_blocks(
            init_fs.va,
            btf_table=btf_table,
            read_ptr=reader.read_ptr_phys,
            va_to_phys=reader.translate,
            in_image=in_image,
        ),
    )


@dataclass(frozen=True)
class SuperBlocksStep:
    """``super_blocks``: the one image-resident node of the superblock ring (R251).

    Reached from init_fs.root.mnt->mnt_sb, through the walking translator's
    shared reader.
    """

    name: ClassVar[str] = "super_blocks"
    init_fs: DerivationSource
    btf_table: BTFTypeTable
    reads: _SharedReads

    @classmethod
    def bind(cls, ctx: _LateInputs) -> SuperBlocksStep:
        """Bind to the recovered ``init_fs`` and the shared reads."""
        phases = ctx.phases
        return cls(phases.anchors.init_fs, ctx.run.btf_table, phases.reads)

    def run(self, out: _Publication) -> None:
        """Walk the superblock ring from init_fs, or refuse."""
        _recover_super_blocks_step(
            self.init_fs,
            self.btf_table,
            self.reads.reader,
            self.reads.in_image,
            out,
        )


@dataclass(frozen=True)
class SockfsOpsStep:
    """``socket_file_ops`` / ``sockfs_dentry_operations``, name-free (R251).

    From the sockfs superblock, for whatever the fingerprint route could not
    answer; reads the ``super_blocks`` published just before it at run time.
    """

    name: ClassVar[str] = "sockfs_ops"
    symbols: Mapping[str, int] | None
    reads: _SharedReads
    reshift: Callable[[int], int]

    @classmethod
    def bind(cls, ctx: _LateInputs) -> SockfsOpsStep:
        """Bind to the shared reads and the frame's reshift."""
        phases, run = ctx.phases, ctx.run
        return cls(run.symbols, phases.reads, run.frame.reshift)

    def run(self, out: _Publication) -> None:
        """Fill the sockfs ops the fingerprint route left open."""
        _recover_sockfs_ops_step(
            self.symbols,
            self.reads.static,
            self.reads.in_image,
            self.reshift,
            out,
        )
