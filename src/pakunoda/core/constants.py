"""Magic numbers, size limits, and other constants."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from pakunoda.core.version_utils import (
    VERSION_UNAVAILABLE,
    Release,
    parse_kernel_version,
)

if TYPE_CHECKING:
    from collections.abc import Container, Iterable, Mapping

    from pakunoda.arch.base import ArchDefinition

# BTF (BPF Type Format) constants
BTF_MAGIC: int = 0xEB9F
BTF_VERSION: int = 1
BTF_HDR_MIN_SIZE: int = 24
#: ``sizeof(struct btf_header)`` since Linux 7.1 (commit 222edc843c15), which
#: appended ``layout_off`` and ``layout_len``.  libbpf stamps ``hdr_len`` with
#: this unconditionally, so BTF from a 7.1-era pahole carries a 32-byte header
#: whatever kernel it describes.  ``BTF_HDR_MIN_SIZE`` stays 24: that is still
#: the smallest a valid header may be, not the size to expect.
BTF_HDR_WITH_LAYOUT_SIZE: int = 32
BTF_HDR_MAX_SIZE: int = 280  # 32 + generous room for future extensions

# BTF size limits
BTF_MIN_SIZE: int = 1024  # 1 KB - smallest plausible kernel BTF
BTF_MAX_SIZE: int = 33_554_432  # 32 MB - 2x kernel enforced max

# Minimum total_size for a BTF to be treated as "kernel-sized" (i.e. vmlinux
# BTF rather than an eBPF program BTF). Used as a sanity gate for the
# banner-radius optimisation: the heuristic assumes the vmlinux BTF sits
# within a few MB of the linux_banner, but this holds on x86_64 only.
# On ARM64 the banner and BTF can be 100+ MB apart (observed: 187 MB on
# Ubuntu 24.04 aarch64, 6.8.0-106). If the banner-radius search returns
# only tiny program BTFs below this threshold, the scanner falls through
# to a full-dump scan to locate the real vmlinux BTF.
KERNEL_BTF_MIN_TOTAL_SIZE: int = 256 * 1024  # 256 KB

# Kallsyms constants
KALLSYMS_TOKEN_COUNT: int = 256
KALLSYMS_TOKEN_INDEX_SIZE: int = 512  # 256 * sizeof(u16)
#: Longest single token, in bytes without its NUL, that a kallsyms token table
#: is accepted with. The kernel sets no cap: `scripts/kallsyms.c` builds the
#: table by repeatedly merging the most frequent adjacent pair, so a token is
#: as long as the merges make it. (There is no ``MAX_TOK_SIZE``; an earlier
#: comment here citing one of 11 was wrong.) Measured: 47 bytes on Ubuntu
#: 25.04's 6.14.0-37 (``CONFIG_RUST``, whose v0-mangled names such as
#: ``NtNtCsc8B7e0ymEPj_4core7default7Default7default`` compress into long
#: tokens). Every token-length check -- the index step bound, the backward
#: reconstruction window and the slow-path parse -- derives from this one
#: value so the checks cannot disagree about the same table again.
KALLSYMS_MAX_TOKEN_LEN: int = 47
#: Widest step between consecutive ``kallsyms_token_index`` entries: the
#: tables are written back to back, so a token of length L occupies L + 1.
KALLSYMS_TOKEN_STEP_MAX: int = KALLSYMS_MAX_TOKEN_LEN + 1
#: Default token-length bound for the *slow* path only (the forward
#: token-table parse over whole regions, `PakunodaConfig.token_max_length`).
#: Deliberately narrower than `KALLSYMS_MAX_TOKEN_LEN`, and a cost decision
#: rather than a fact about kernels: at 47 the parse follows ordinary string
#: tables ~37 tokens deep instead of a few, which measured the kallsyms scan of
#: the ``CONFIG_KALLSYMS=n`` 6.1.128 capture at 341 s against 105 s -- every
#: negative image pays it. Tables with longer tokens are found by the
#: token-index fast path, which uses the full bound; a caller who needs the
#: slow path to accept them can raise the config field.
KALLSYMS_SLOW_PATH_TOKEN_LEN: int = 12

# LiME dump format
LIME_MAGIC: int = 0x4C694D45  # "LiME"
LIME_HEADER_SIZE: int = 32

# ELF magic
ELF_MAGIC: bytes = b"\x7fELF"

#: The five top-level sections schema 6.2.0 requires of an ISF document
#: (`vendor/isf_schema_6_2_0.json`, ``required``). Named once because two
#: places ask different questions of the same fact and must not drift:
#: `generators.isf_validator` requires *all* of them and reports each one
#: missing, while `core.isf_io` accepts a file carrying *any* of them as a
#: profile -- one missing section makes a document an invalid ISF, not a file
#: of some other kind.
ISF_TOP_LEVEL_SECTIONS: tuple[str, ...] = (
    "metadata",
    "base_types",
    "user_types",
    "enums",
    "symbols",
)

# Device Tree Blob
DTB_MAGIC: bytes = b"\xd0\x0d\xfe\xed"
DTB_VERSION: int = 17

# Kernel fingerprint strings (presence in BTF string section confirms kernel BTF)
KERNEL_BTF_FINGERPRINTS: tuple[bytes, ...] = (
    b"task_struct",
    b"mm_struct",
    b"file",
    b"inode",
    b"dentry",
    b"socket",
    b"module",
    b"net_device",
    b"sk_buff",
    b"super_block",
    b"cred",
)

# DTB / page table base symbols (Vol3 LinuxIntelStacker needs one of these)
DTB_SYMBOLS: tuple[str, ...] = (
    "init_top_pgt",  # x86_64 DTB (kernels >= 4.13)
    "init_level4_pgt",  # x86_64 DTB (kernels < 4.13)
    "swapper_pg_dir",  # x86-32 / ARM DTB
)

# Volatility 3 required symbols.
#
# Read this as "symbols a complete Linux profile should carry", which is
# already broader than "symbols Volatility reads today" -- `vmap_area_list`
# has sat in exactly that position since the tuple was written: no Volatility
# framework code references it (zero hits across both Vol3 checkouts, outside
# a bundled sample JSON), yet dwarf2json emits it and a profile that lacks it
# on a kernel that has it is measurably incomplete. Membership here is what
# makes a name visible to the preflight warning, to the System.map scan gate,
# and to every derivation over this tuple, so a name whose absence should be
# *noticed* belongs here even when no plugin dereferences it yet.
VOL3_REQUIRED_SYMBOLS: tuple[str, ...] = (
    "init_task",
    "init_pid_ns",
    "init_mm",
    *DTB_SYMBOLS,
    "init_files",  # KASLR shift calculation
    "modules",
    # linux.check_modules reads this and raises TypeError without it, so its
    # absence is a plugin failure attributable to the profile. It was typed in
    # generators/known_symbols.py but missing here, which meant it never reached
    # the preflight "Vol3-required symbols missing" warning and was invisible to
    # any target derivation over this tuple.
    "module_kset",
    "init_net",
    "socket_file_ops",
    # linux.sockstat reads this on the line after socket_file_ops, so a run that
    # recovered only the first one aborts one symbol later with the identical
    # "Unknown symbol" message -- measured, not predicted. Same omission
    # module_kset had: typed for emission but invisible to the preflight.
    "sockfs_dentry_operations",
    "mount_hashtable",
    "mountpoint_hashtable",
    "super_blocks",
    "log_buf",
    "log_buf_len",
    "log_first_idx",
    "log_next_idx",
    "clear_idx",
    "prb",
    "__per_cpu_offset",
    "linux_banner",
    "_text",
    "_etext",
    "_stext",
    "vmap_area_list",
    # The >= 6.9 spelling of the same fact: 6.9 replaced the single global
    # `vmap_area_list` with a per-node array, `static struct vmap_node
    # *vmap_nodes` in mm/vmalloc.c, so a modern kernel answers the "where is
    # the vmalloc bookkeeping" question with these two names and never with
    # `vmap_area_list`. `nr_vmap_nodes` (`static __read_mostly unsigned int`)
    # is not decoration -- it is the count needed to iterate the node array,
    # so `vmap_nodes` without it is an unusable answer, which is why
    # SYMBOL_ALTERNATIVE_GROUPS takes both together. Both are present in the
    # 6.12.48 x86_64 dump (`vmap_nodes` at 0xffffffff92d68230, `nr_vmap_nodes`
    # at 0xffffffff92e67bf8, both kallsyms type `d`) and both are already
    # emitted -- they were simply invisible to every derivation over this
    # tuple, the same omission `module_kset` and `sockfs_dentry_operations`
    # had above.
    "vmap_nodes",
    "nr_vmap_nodes",
    "page_offset_base",
    "vmemmap_base",
    "vmalloc_base",
    "tcp4_seq_afinfo",
    "tcp6_seq_afinfo",
    "udp4_seq_afinfo",
    "udp6_seq_afinfo",
    "sysctl_table_root",
    "idt_table",
    "net_namespace_list",
)

#: The subset of `VOL3_REQUIRED_SYMBOLS` that a ``__ksymtab`` carve could
#: actually answer -- the names the kernel ``EXPORT_SYMBOL``s.
#:
#: The export table holds exactly what ``EXPORT_SYMBOL``/``EXPORT_SYMBOL_GPL``
#: put there. Nothing else can ever come out of it, however long the carve
#: runs. So "some required symbol is still missing" is the wrong question to
#: ask before paying for a full-dump sweep; the right one is "is some *still
#: missing* required symbol one the export table could supply". The two
#: differ sharply in practice: on ``debian-12_6.1.0-28-arm64`` the unsatisfied
#: set is dominated by ``_text``, ``clear_idx`` and ``log_buf``, none of which
#: is exported by any kernel, and the carve spent 81.7 s (a 34.95 s run became
#: 121.80 s) before rejecting with "no ``__ksymtab`` array found before
#: strings blob" and adopting zero symbols. Eighty-two seconds for names that
#: could not have been in the table.
#:
#: Measured, not recalled. Ground-truth dwarf2json ISFs record every export as
#: a ``__ksymtab_<name>`` entry in their ``symbols`` map, so membership here is
#: a lookup, not a judgement. Checked across **18 profiles**: the 16
#: ``experiments/dumps/acquired/*.gt.isf.json``, the paired 6.14 x86_64 ISF,
#: and the 6.5 Ubuntu 22.04 ISF from the validation set -- 3.10 through 6.14,
#: x86_64 and aarch64, carrying 7,379 to 15,320 ``__ksymtab_*`` entries each.
#: Nine of the thirty-nine required names are exported anywhere:
#:
#: ==========================  ====================  ==========================
#: Name                        Exported / present    Where it is not exported
#: ==========================  ====================  ==========================
#: ``init_task``               18 / 18               --
#: ``init_pid_ns``             18 / 18               --
#: ``init_net``                18 / 18               --
#: ``net_namespace_list``      18 / 18               --
#: ``__per_cpu_offset``        18 / 18               --
#: ``page_offset_base``        14 / 14               x86_64-only symbol
#: ``vmalloc_base``            14 / 14               x86_64-only symbol
#: ``vmemmap_base``            14 / 18               the 4 aarch64 profiles
#: ``init_level4_pgt``          1 / 1                pre-4.13 x86_64 only
#: ==========================  ====================  ==========================
#:
#: The other thirty are exported on **zero** of the eighteen: ``init_mm``,
#: ``init_files``, ``modules``, ``module_kset``, ``socket_file_ops``,
#: ``sockfs_dentry_operations``, ``linux_banner``, ``_text``, ``_stext``,
#: ``_etext``, ``log_buf``, ``log_buf_len``, ``log_first_idx``,
#: ``log_next_idx``, ``clear_idx``, ``prb``, ``super_blocks``,
#: ``mount_hashtable``, ``mountpoint_hashtable``, the four
#: ``*_seq_afinfo`` tables, ``sysctl_table_root``, ``idt_table``,
#: ``vmap_area_list``, ``vmap_nodes``, ``nr_vmap_nodes``, ``init_top_pgt`` and
#: ``swapper_pg_dir``.
#:
#: Two entries earn their place by the version-tolerance rule -- a name
#: exported on *some* kernels belongs here even when it is not exported on
#: all, because the gate must not close on the kernel where the carve would
#: have worked. ``vmemmap_base`` is exported on all 14 x86_64 profiles and on
#: none of the 4 aarch64 ones, where the symbol exists but carries no
#: ``EXPORT_SYMBOL``. ``init_level4_pgt`` exists on exactly one profile in the
#: corpus (CentOS 7 / 3.10, the pre-4.13 spelling of ``init_top_pgt``) and is
#: exported there; one-of-one is thin evidence, and including it costs at most
#: a carve attempt on a pre-4.13 x86_64 dump -- precisely the ``abs64`` layout
#: the carve handles best.
#:
#: The gate this feeds is ``unsatisfied_required_symbols(...) &
#: KSYMTAB_SUPPLIABLE`` and it narrows *only* the BTF branch (pipeline step
#: 5.4d), which has a ~24 s happy-path budget to protect. The no-BTF branch
#: keeps the looser "anything unsatisfied" gate on purpose: that branch has
#: already committed to a full-dump scan, so a speculative carve there is
#: free, and the export table is the one symbol source that survives
#: ``CONFIG_KALLSYMS=n``.
#:
#: Not derived from `VOL3_REQUIRED_SYMBOLS` at import time and not a
#: `frozenset` comprehension over it: the point is that the two lists are
#: independent facts about the kernel, and a name added to the required tuple
#: must be *measured* against the corpus before it is claimed to be exported.
#: An intersection here is a deliberate assertion that every name below is
#: also required, which the unit tests check.
KSYMTAB_SUPPLIABLE: frozenset[str] = frozenset(
    {
        "init_task",
        "init_pid_ns",
        "init_net",
        "net_namespace_list",
        "__per_cpu_offset",
        "page_offset_base",
        "vmalloc_base",
        "vmemmap_base",
        "init_level4_pgt",
    }
)

#: The names the ``__tracepoints_ptrs`` carve supplies that a Volatility
#: contract reads: the table bounds, and only those.
#:
#: The carve names ~460 ``__tracepoint_<name>`` anchors per kernel, and no
#: Vol3 plugin dereferences a single one of them. The one consumer is the
#: ``linux.tracing.tracepoints.CheckTracepoints`` contract in
#: `core/vol3_contract.py`, which wants exactly these two bounds -- and
#: `pipeline_stages.kernel_tables._tracepoint_bounds` adds them only on a
#: fully named carve. So the demand question for a sweep that costs 283 s on
#: Debian 10 i686 and 196--237 s on CentOS 7 1160 is not "is any required
#: symbol missing" but "is a *still missing* required symbol one of these".
#:
#: Disjoint from `VOL3_REQUIRED_SYMBOLS` today: neither bound is in that
#: tuple, so the gate this feeds (`_tracepoints_gate_open`) is force-only --
#: ``--force-recovery tracepoints`` -- until a Vol3 contract requires the
#: bounds and they join the tuple. Kept as an independent fact, not derived
#: from the tuple, for the same reason `KSYMTAB_SUPPLIABLE` is: membership is
#: a measured property of the carve, and the unit tests pin it to the
#: ``CheckTracepoints`` contract rather than to the tuple.
TRACEPOINTS_SUPPLIABLE: frozenset[str] = frozenset(
    {
        "__start___tracepoints_ptrs",
        "__stop___tracepoints_ptrs",
    }
)

#: The release window in which each name above actually exists upstream, as
#: ``(introduced_in, removed_in)`` half-open ``[introduced, removed)`` pairs of
#: ``(major, minor)``; ``None`` on either side means open-ended. Only names
#: whose existence depends on the kernel release appear here -- everything
#: else is required at every release and needs no entry.
#:
#: Kept next to `VOL3_REQUIRED_SYMBOLS` so the tuple and the release facts that
#: qualify it read together: an entry here is not a second list of symbols, it
#: is a footnote on one of the names above, and `unsatisfied_required_symbols`
#: is what joins them.
#:
#: The measured evidence:
#:
#: * The four ``*_seq_afinfo`` tables went away in 4.18 when the per-protocol
#:   seq_file plumbing was folded into the generic ``seq_operations`` path.
#: * ``vmap_area_list`` was removed in 6.9 and replaced by the per-node
#:   ``vmap_nodes`` array. Confirmed four ways on the 6.12.48 x86_64 dump: it
#:   is absent from the raw kallsyms decode (159,050 names), absent from the
#:   dwarf2json ground-truth ISF for 6.14, and the in-tree corpus boundary is
#:   exact -- present in 6.1 and 6.8, absent in 6.11 and 6.19.
#: * ``vmap_nodes``/``nr_vmap_nodes`` are the other side of that same 6.9
#:   boundary, so their window opens exactly where ``vmap_area_list``'s closes.
#:
#: Before this table, the four ``*_seq_afinfo`` names and ``vmap_area_list``
#: were reported missing on every modern dump -- five permanent false
#: positives that also kept the System.map scan gate in `pipeline` from ever
#: short-circuiting, forcing a full-dump scan on every >= 6.9 x86_64 run.
#:
#: WARNING: an entry here is not free, and its second effect is not local.
#: `isf_validator._RELEASE_SCOPED` is ``frozenset(SYMBOL_RELEASE_RANGES)``, so
#: every key here is also removed from `isf_validator.CRITICAL_SYMBOLS` --
#: adding a name mutes the validator about it on every profile, release-blind
#: and unconditionally. A purely documentary entry such as ``"init_task":
#: ((2, 6), None)`` would be inert in the window check below and would still
#: silence the single most important symbol the validator watches. Only add a
#: name whose existence genuinely depends on the release.
SYMBOL_RELEASE_RANGES: Mapping[str, tuple[Release | None, Release | None]] = MappingProxyType(
    {
        # name: (introduced_in, removed_in); None = open-ended; half-open
        # [introduced, removed)
        "tcp4_seq_afinfo": (None, (4, 18)),
        "tcp6_seq_afinfo": (None, (4, 18)),
        "udp4_seq_afinfo": (None, (4, 18)),
        "udp6_seq_afinfo": (None, (4, 18)),
        "vmap_area_list": (None, (6, 9)),
        "vmap_nodes": ((6, 9), None),
        "nr_vmap_nodes": ((6, 9), None),
    }
)

# --- The core timekeeper (``linux.boottime``'s anchor) ---------------------
#: ``kernel/time/timekeeping.c``'s core timekeeper, up to 6.16.
TK_CORE_SYMBOL = "tk_core"
#: From 6.17 the array whose ``TIMEKEEPER_CORE`` element ``tk_core`` names.
TIMEKEEPER_DATA_SYMBOL = "timekeeper_data"
#: The 6.13+ named container; before that the container is anonymous.
TK_DATA_STRUCT = "tk_data"
#: The 6.17+ enum indexing ``timekeeper_data``, and its core constant.
TIMEKEEPER_IDS_ENUM = "timekeeper_ids"
TIMEKEEPER_CORE_CONSTANT = "TIMEKEEPER_CORE"
#: Either name answers the timekeeper question; see `SYMBOL_ALTERNATIVE_GROUPS`.
TIMEKEEPING_ALTERNATIVE_GROUP: tuple[frozenset[str], ...] = (
    frozenset({TK_CORE_SYMBOL}),
    frozenset({TIMEKEEPER_DATA_SYMBOL}),
)


#: Names that answer the same question on different kernel versions or
#: architectures, grouped into whole alternative *answers* rather than a flat
#: bag of interchangeable names. Each group is a tuple of answers, and each
#: answer is a frozenset of the names that must ALL be present for that
#: answer to count as given. This distinction matters because the two groups
#: below are not shaped alike: the DTB pair is two answers of one name each
#: (``init_top_pgt`` alone, or ``init_level4_pgt`` alone), so either single
#: name satisfies the other. The printk group is also two answers, but they
#: are not the same size -- ``prb`` alone on one side, and the three-name
#: ``log_first_idx``/``log_next_idx``/``clear_idx`` trio on the other, because
#: a legacy kernel carries all three as independently required symbols and
#: does not treat any two of them as sufficient for the third. Modelling this
#: as one flat set of four interchangeable names -- as an earlier version of
#: this code did -- silently accepted a partial trio (e.g. ``clear_idx`` alone)
#: as satisfying ``log_first_idx`` and ``log_next_idx``, which is wrong: only
#: a complete answer, ``prb`` or all three legacy names together, closes the
#: group.
#:
#: ``swapper_pg_dir`` is deliberately NOT folded into the
#: ``init_top_pgt``/``init_level4_pgt`` pair even though all three name a
#: top-level page table and Volatility accepts any one of them. The
#: conclusion stands; two premises an earlier version of this comment gave
#: for it do not, and are corrected here.
#:
#: A *group* and an *alias* answer different questions. A group asks "which
#: spelling answers the DTB question", and any complete answer closes it. An
#: alias states "the kernel defines this name as that one", so the target's
#: value is known the moment the source is. ``swapper_pg_dir`` on x86_64 is
#: the second, not the first: ``#define swapper_pg_dir init_top_pgt``
#: (``arch/x86/include/asm/pgtable_64.h``) makes the two names one object, so
#: `ArchDefinition.required_symbol_aliases` supplies the value there and
#: vmcoreinfo is the fallback rather than the primary route. On ARM64 it is
#: neither aliased nor excused -- it is a real, separately linked symbol, and
#: the only route to it is recovery.
#:
#: The motivating measurement: because a preprocessor alias emits no kallsyms
#: entry, this gate fired on 100% of x86_64 dumps -- the always-fires trap
#: this file argues against two paragraphs above, arrived at from the other
#: direction. Supplying the value removes the false positive without
#: weakening the requirement, which folding the name into the group would
#: have done.
#:
#: The requirement itself is unchanged and is why the name stays out of every
#: group. This project's verified page-table walker -- and everything gated on
#: it, including ``module_kset`` and future memory-content recoveries --
#: depends on ``swapper_pg_dir``'s *value* specifically, not on Volatility's
#: weaker "any one of the three" requirement. That dependency runs through
#: ``needed`` in `pipeline.py`, which keeps aliased names in the set the
#: pointer-following recovery is asked for; `_build_verified_walker` in
#: `data_symbols.py` never reads ``symbols["swapper_pg_dir"]`` itself.
#: Treating the name as interchangeable with ``init_top_pgt`` would satisfy
#: Volatility's test while telling this codebase's own consumers that a
#: question they need answered has been answered, so leave it out of every
#: group.
#:
#: The vmalloc group added third has the printk group's asymmetric shape, and
#: deliberately so: the modern answer is BOTH ``vmap_nodes`` and
#: ``nr_vmap_nodes`` (the array and the count needed to iterate it -- either
#: alone is not an answer), while the legacy answer is the single
#: ``vmap_area_list``. It exists even though `SYMBOL_RELEASE_RANGES` already
#: discriminates the two by release, because the range check fails closed:
#: on a dump whose release could not be parsed it cannot fire at all, and
#: without this group BOTH spellings would then be reported on every such
#: dump -- the always-fires trap this file argues against above. With the
#: group, an unparseable release costs at most one reported name, and only
#: when neither spelling was recovered.
#:
#: The timekeeper group added fourth is not a Volatility requirement at all --
#: neither name is in `VOL3_REQUIRED_SYMBOLS`, so `unsatisfied_required_symbols`
#: never consults it. It is registered here so the one definition of "answered"
#: also decides whether the timekeeping recovery runs
#: (`data_symbols.timekeeping_group_missing`): up to 6.16 the object is
#: ``tk_core``, and from 6.17 ``tk_core`` is a ``#define`` for
#: ``timekeeper_data[TIMEKEEPER_CORE]``, so either name answers.
SYMBOL_ALTERNATIVE_GROUPS: tuple[tuple[frozenset[str], ...], ...] = (
    (frozenset({"init_top_pgt"}), frozenset({"init_level4_pgt"})),
    (frozenset({"prb"}), frozenset({"log_first_idx", "log_next_idx", "clear_idx"})),
    (frozenset({"vmap_area_list"}), frozenset({"vmap_nodes", "nr_vmap_nodes"})),
    TIMEKEEPING_ALTERNATIVE_GROUP,
)


def group_is_answered(group: tuple[frozenset[str], ...], present: Container[str]) -> bool:
    """Whether some whole alternative answer in *group* is fully present.

    Public (no leading underscore) because `generators.isf_validator` needs it
    too, to converge its printk exclusion onto the same "a whole answer, not a
    partial one" rule this module already enforces for the scan-cost gate --
    see `_PRINTK_ALTERNATIVES` there. Kept in this module rather than
    duplicated so the two call sites cannot drift onto different definitions
    of "answered".
    """
    return any(all(member in present for member in answer) for answer in group)


def group_deficit(group: tuple[frozenset[str], ...], present: Container[str]) -> frozenset[str]:
    """Names still needed to complete the answer *group* is actually attempting.

    A flat difference across the whole group -- ``union(group) - present`` -- is
    wrong the moment a group's answers are different sizes, as
    `SYMBOL_ALTERNATIVE_GROUPS`'s printk entry is: it reports every name in
    *every* answer that is not present, including names that belong to an
    answer the profile was never attempting in the first place. A kernel that
    carries the legacy ``log_first_idx``/``log_next_idx``/``clear_idx`` trio
    has, by definition, no ring buffer, so flagging the *other* answer's
    ``prb`` as "missing" tells the reader to go recover a symbol that kernel
    predates -- advice that is not just unhelpful but actively wrong.

    Instead, this identifies which answer the profile is attempting -- the one
    with the largest overlap with *present* -- and returns only that answer's
    unmet members. Ties (including no overlap at all, i.e. nothing in the
    group has been attempted) prefer the shortest answer, so the advice
    returned is always the cheapest way to close the group. If some answer in
    *group* is already fully present, the group needs nothing further and this
    returns an empty set, mirroring `group_is_answered`.
    """
    if group_is_answered(group, present):
        return frozenset()
    best_answer = min(
        group,
        key=lambda answer: (-sum(1 for name in answer if name in present), len(answer)),
    )
    return frozenset(name for name in best_answer if name not in present)


def unsatisfied_required_symbols(
    present: Container[str],
    arch: ArchDefinition | None = None,
    *,
    kernel_version: str | None = None,
) -> list[str]:
    """VOL3_REQUIRED_SYMBOLS names still genuinely missing from *present*.

    A name absent from *present* is not automatically unsatisfied: if it
    belongs to a group in SYMBOL_ALTERNATIVE_GROUPS and some other complete
    answer in that group is fully present, the requirement is met by proxy (a
    different kernel version or architecture spells the same fact a
    different way) -- but a partial answer never counts, so a name is only
    excused when a whole alternative stands in for it. Only names with no
    such substitute are returned, sorted for stable, diffable output.

    *arch* is optional and defaults to None, meaning "architecture unknown,
    excuse nothing" -- every existing caller that does not pass *arch* keeps
    its exact prior behaviour. When *arch* is given, a name in
    `arch.inapplicable_required_symbols` is skipped entirely: it is not
    "unsatisfied", because the architecture has no such symbol to give, the
    way `idt_table` and `page_offset_base` do not exist on ARM64. As with the
    default on `ArchDefinition.inapplicable_required_symbols` itself, an
    omitted or unrecognising *arch* over-reports gaps rather than
    under-reporting them -- costing a wasted recovery attempt rather than
    silently accepting a profile that is missing a symbol Volatility needs.

    *kernel_version* is optional and defaults to None, meaning "release
    unknown, excuse nothing" -- every existing caller that does not pass it
    keeps its exact prior behaviour. When a parseable release is given, a name
    outside its `SYMBOL_RELEASE_RANGES` window is skipped entirely: it is not
    "unsatisfied", because the kernel that produced this dump has no such
    symbol to give, the way a 6.12 kernel has no ``vmap_area_list`` and a 4.19
    one has no ``vmap_nodes``. The check fails closed -- an unparseable or
    absent release over-reports rather than under-reports, the same asymmetry
    `inapplicable_required_symbols` documents, costing a wasted recovery
    attempt rather than silently accepting an incomplete profile.
    """
    excused = arch.inapplicable_required_symbols if arch is not None else frozenset()
    # Hoisted: the release does not vary across the loop, and parsing it once
    # keeps the per-name check to two tuple comparisons.
    # `parse_kernel_version` already returns `VERSION_UNAVAILABLE` for an
    # empty string, so the falsy case needs no ternary of its own -- one would
    # only re-encode the function's own documented contract.
    release = parse_kernel_version(kernel_version or "")
    unsatisfied = []
    for name in VOL3_REQUIRED_SYMBOLS:
        if name in present:
            continue
        if name in excused:
            continue
        if _is_outside_release_window(name, release):
            continue
        if _answered_by_alternative(name, present):
            continue
        unsatisfied.append(name)
    return sorted(unsatisfied)


def _answered_by_alternative(name: str, present: Container[str]) -> bool:
    """Whether a complete answer in *name*'s alternative group is in *present*.

    The by-proxy excuse `unsatisfied_required_symbols` applies: only the first
    `SYMBOL_ALTERNATIVE_GROUPS` group mentioning *name* is consulted, and a
    name in no group is never excused this way.
    """
    group = next((g for g in SYMBOL_ALTERNATIVE_GROUPS if any(name in a for a in g)), None)
    return group is not None and group_is_answered(group, present)


def names_outside_release_window(
    names: Iterable[str],
    kernel_version: str | None,
) -> frozenset[str]:
    """The subset of *names* the release *kernel_version* is known not to have.

    The same `SYMBOL_RELEASE_RANGES` test `unsatisfied_required_symbols`
    applies, offered to callers that gate on a different name set -- the
    pipeline's data-symbol demand gate. Fails closed in the same direction: an
    absent or unparseable release excuses nothing.
    """
    release = parse_kernel_version(kernel_version or "")
    return frozenset(n for n in names if _is_outside_release_window(n, release))


def _is_outside_release_window(name: str, release: Release) -> bool:
    """Whether *release* is known to predate or postdate *name*'s existence.

    Compares against `version_utils.VERSION_UNAVAILABLE` before any ordering
    comparison, exactly as `parse_kernel_version`'s docstring instructs. Not
    because ``(0, 0) >= (4, 18)`` happens to be False today -- it is, but that
    is an accident of tuple ordering that breaks the moment a ``(0, N)``
    boundary is added to `SYMBOL_RELEASE_RANGES` -- but because "release
    unknown" must excuse nothing by construction rather than by coincidence.
    """
    if release == VERSION_UNAVAILABLE:
        return False
    window = SYMBOL_RELEASE_RANGES.get(name)
    if window is None:
        return False
    introduced_in, removed_in = window
    if introduced_in is not None and release < introduced_in:
        return True
    return removed_in is not None and release >= removed_in


# ISF schema version
ISF_FORMAT_VERSION: str = "6.2.0"

#: Pakunoda's own name. It no longer occupies ``metadata.producer.name`` --
#: see `VOL3_PRODUCER_NAME` for why -- and now names the nested block under
#: `PAKUNODA_PROVENANCE_KEY` that carries Pakunoda's true provenance.
PRODUCER_NAME: str = "pakunoda"

#: The producer identity Volatility 3 requires, written into
#: ``metadata.producer.name``.
#:
#: This is a compatibility identity, not a claim of authorship. Several Vol3
#: plugins gate themselves on the producer block rather than on the types they
#: need: `linux.malware.hidden_modules` calls
#: ``symbol_space.verify_table_versions("dwarf2json", ...)`` and *raises*
#: ``SymbolSpaceError`` unless some loaded table declares
#: ``producer.name == "dwarf2json"`` with a parseable version >= 0.8.0
#: (``framework/symbols/__init__.py``), and ``linux.kmsg``/``linux.dmesg``
#: silently return nothing unless the same block declares > 0.4.1. The check
#: matches on the *name*, so a truthful ``"pakunoda"`` fails every one of them
#: no matter how complete the profile is.
#:
#: Pakunoda therefore declares the identity those gates were written to accept
#: and keeps its real provenance nested under `PAKUNODA_PROVENANCE_KEY`, where
#: every internal consumer reads it. Nothing in Pakunoda keys authorship off
#: this name -- ``generators.isf_validator`` deliberately reads the nested
#: block instead -- so the compatibility identity cannot leak into an
#: attribution decision.
VOL3_PRODUCER_NAME: str = "dwarf2json"

#: The version declared alongside `VOL3_PRODUCER_NAME`. Above both thresholds
#: Vol3 tests for (>= 0.8.0 for ``hidden_modules``, > 0.4.1 for ``kmsg``), and
#: parseable by ``verify_table_versions``' ``int(x) for x in
#: version.split(".")`` split.
VOL3_PRODUCER_VERSION: str = "0.9.0"

#: ``metadata.producer`` key beneath which Pakunoda nests its own name,
#: version and `PROFILE_MODE_KEY`. Nested rather than beside ``producer``
#: because ISF 6.2.0 closes ``metadata`` itself (``additionalProperties:
#: false`` in every ``oneOf`` branch of ``element_metadata``) while leaving
#: ``metadata.producer`` open, so this is the only schema-conformant place for
#: it.
PAKUNODA_PROVENANCE_KEY: str = "pakunoda"

#: Key inside the `PAKUNODA_PROVENANCE_KEY` block naming how the emitted
#: profile was obtained.
PROFILE_MODE_KEY: str = "profile_mode"

#: A donor profile from the harvested profile database was selected and emitted.
PROFILE_MODE_SELECTED: str = "selected"

#: Types were reconstructed from metadata found in the dump itself.
PROFILE_MODE_RECONSTRUCTED: str = "reconstructed"

# These three live here rather than in ``pipeline`` because the ISF *validator*
# has to read them, and it cannot import ``pipeline`` -- ``pipeline`` imports it.
# The distinction they carry is load-bearing there rather than merely
# descriptive: ``metadata.producer.name`` is now `VOL3_PRODUCER_NAME` on every
# path Pakunoda emits, and it was `PRODUCER_NAME` on every path before that, so
# "did we write these types" has never been answerable from the outer name and
# is less so now. On the donor path the types are overwhelmingly the donor's,
# and treating them as ours turns dwarf2json's own long-standing dangling
# references into errors against the pre-BTF leg -- measured at 14 errors on
# ``centos-7`` before this was separated out. Only
# ``PROFILE_MODE_RECONSTRUCTED`` means "every type here is ours".


def pakunoda_provenance(mode: str | None = None) -> dict[str, str]:
    """Pakunoda's own identity, for nesting under `PAKUNODA_PROVENANCE_KEY`.

    Separate from `producer_metadata` because the two stamping paths in
    ``pipeline`` need this block without the surrounding Vol3 compatibility
    identity: the donor path leaves the donor's genuine producer block in the
    outer slot and adds only this. The import is function-local to keep
    ``core`` free of a package-level cycle.
    """
    from pakunoda import __version__

    block = {"name": PRODUCER_NAME, "version": __version__}
    if mode is not None:
        block[PROFILE_MODE_KEY] = mode
    return block


def producer_metadata() -> dict[str, Any]:
    """Build the ``metadata.producer`` block every emission path shares.

    One definition, because this field exists to be audited: three sites
    used to spell the name and version out separately, and two of them
    carried a literal version string that a release would have silently
    left behind.

    The outer ``name``/``version`` are the Vol3 compatibility identity, not an
    authorship claim -- see `VOL3_PRODUCER_NAME`. ``datetime`` is emitted
    because dwarf2json emits it and the schema declares ``format: date-time``
    on it; it is written as a UTC ISO-8601 instant so it satisfies that format
    even though neither validator backend checks formats (both are configured
    to match Volatility, which checks none).
    """
    return {
        "name": VOL3_PRODUCER_NAME,
        "version": VOL3_PRODUCER_VERSION,
        "datetime": utc_timestamp(),
        PAKUNODA_PROVENANCE_KEY: pakunoda_provenance(),
    }


def utc_timestamp() -> str:
    """Now, as an ISO-8601 UTC instant ending in ``Z``.

    ``Z`` rather than ``+00:00`` because that is the spelling dwarf2json emits
    and the one every reader of these files already expects; both satisfy the
    schema's ``date-time`` format.
    """
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# Symbols that a Volatility plugin needs by name, mapped to the plugin that
# fails without them. Derivations over VOL3_REQUIRED_SYMBOLS are blind to a
# symbol missing from that tuple, so this is what lets such an omission be
# reported rather than silently shrinking a target count.
PLUGIN_REQUIRED_SYMBOLS: dict[str, str] = {
    "module_kset": "linux.check_modules",
    "socket_file_ops": "linux.sockstat",
    # All three of sockstat's unconditional symbols, because attributing only
    # the first is what made "socket_file_ops closes sockstat" look true: the
    # plugin fetches sockfs_dentry_operations on the next line and
    # net_namespace_list for every socket it then finds.
    "sockfs_dentry_operations": "linux.sockstat",
    "net_namespace_list": "linux.sockstat",
}

# Page sizes
PAGE_SIZE_4K: int = 4096
PAGE_SIZE_16K: int = 16384
PAGE_SIZE_64K: int = 65536

#: Banner locations passed to the kallsyms scanner per unique kernel version.
#:
#: A dump holds many copies of the banner string (the boot image, the live
#: image, the printk ring buffer, page-cached /proc/version). Scan results
#: arrive in ascending physical order, so keeping only the first anchored the
#: kallsyms search on the lowest copy -- typically the un-relocated boot image,
#: whose kallsyms_relative_base is still zero. Bounded because each hint
#: multiplies the graduated-radius search.
MAX_BANNER_HINTS_PER_VERSION: int = 4


#: BTF blob locations `KallsymsScanner` will anchor on.
#:
#: Every validated BTF candidate used to be forwarded -- up to
#: `max_scan_results_per_scanner`, i.e. 1024 -- and the graduated-radius search
#: is `len(_HINT_RADII) * len(hints)` region sweeps, so the hint count
#: multiplies straight into runtime. On a 2.1 GB Ubuntu 26.04 capture that was
#: the difference between anchoring on the handful of blobs that could be
#: vmlinux and sweeping around every eBPF program in the image.
#:
#: Applied by `KallsymsScanner.__init__`, deliberately **not** beside
#: `MAX_BANNER_HINTS_PER_VERSION` at the pipeline: three call sites build a BTF
#: hint list and only one of them would have been covered there. The two
#: constants are also not the same shape -- the banner bound is per kernel
#: version and this one is global -- so applying them alike would be wrong even
#: where it was reachable.
#:
#: The cap alone was not enough: truncation keeps whatever order the caller
#: built, and two of the three producers built theirs in confidence order,
#: where a small program BTF can outrank the vmlinux blob (R162).
#: `KallsymsScanner.__init__` therefore ranks kernel-sized blobs first and caps
#: after, which is why it takes `ScanResult`s rather than offsets -- the size
#: is on the result.
MAX_BTF_HINTS: int = 4


#: The exact byte suffix Volatility expects to find after the banner text.
#:
#: The kernel's `linux_banner` is a NUL-terminated string whose last character
#: is a newline, so the bytes in `.rodata` are ``"Linux version ...\n\x00"``.
#: `encode_banner_constant_data` restores that spelling whether or not the
#: caller's banner already carries it.
BANNER_CONSTANT_DATA_SUFFIX: bytes = b"\n\x00"


def encode_banner_constant_data(banner: bytes) -> str:
    """The ``constant_data`` value an ISF's ``linux_banner`` symbol must carry.

    Volatility's `LinuxIdentifier.get_identifier`
    (``automagic/symbol_cache.py:87-93``) base64-decodes this field and uses
    the result as a `MultiStringScanner` needle against the image's
    ``.rodata``, so the decoded bytes have to be a genuine substring of what
    the kernel wrote there -- which is the banner text plus
    `BANNER_CONSTANT_DATA_SUFFIX`.

    The arm64 fork is stricter than a substring, which is what makes the
    idempotence guard below load-bearing rather than merely tidy. Its
    `LinuxStacker.verify_translation_by_banner`
    (``volatility3-arm64/volatility3/framework/automagic/linux.py:118-151``)
    translates the ISF's own ``linux_banner`` address, reads exactly
    ``len(target_banner)`` bytes there, and demands byte-exact equality at
    ``:144``; ``target_banner`` is this field's decoded bytes verbatim, because
    the `MultiStringScanner` only reports which pre-registered needle it
    matched. The x86_64 checkout has no equivalent check. Both the suffixed and
    the suffix-less spellings pass it, each being a prefix anchored at the
    symbol's first byte; a double-suffixed value fails it.

    The `rstrip` is what makes this idempotent, and idempotence is the whole
    reason the encoder is shared rather than open-coded per emitter. Appending
    the suffix to an already-suffixed banner yields ``...\\n\\x00\\n\\x00``,
    which is *not* a substring of ``.rodata``: the profile still loads, the
    scanner still runs, and it simply never matches -- a silent end-to-end
    break with no error anywhere. That hazard is measured, not hypothetical.
    Byte-searching five real images -- ``victoria-v8.memdump.img``,
    ``dump.mem``, ``memory.vmem`` and the two aarch64 LiME captures -- finds
    ``banner`` and ``banner + b"\\n\\x00"`` in every one of them and
    ``banner + b"\\n\\x00\\n\\x00"`` in none. The suffix is
    architecture-independent for a structural reason: ``linux_banner`` is
    defined once, in the generic ``init/version.c``, as a ``const char[]``
    ending in ``"\\n"``, so the compiler's NUL terminator supplies the
    ``\\x00`` on every port -- and the spelling is observed in every corpus
    image, the aarch64 Ubuntu 24.04 and the i386 2.6.26 ones included.

    No caller reaches this function with a suffixed banner today, so the
    `rstrip` is defensive rather than load-bearing on any live path: the banner
    scanner's regex cannot produce a trailing newline or NUL, and the one
    caller that stamps a banner onto an already-built profile,
    `profile_selector.stamp_banner_constant_data`, open-codes its own encoding
    and appends no suffix at all. What the `rstrip` buys is that the function
    is already safe for that third emitter to adopt, and that no caller can
    produce ``\\n\\x00\\n\\x00`` however it spells its input.
    """
    trimmed = banner.rstrip(b"\x00\n")
    return base64.b64encode(trimmed + BANNER_CONSTANT_DATA_SUFFIX).decode("ascii")
