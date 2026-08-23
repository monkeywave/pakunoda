"""Magic numbers, size limits, and other constants."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Container

    from pakunoda.arch.base import ArchDefinition

# BTF (BPF Type Format) constants
BTF_MAGIC: int = 0xEB9F
BTF_VERSION: int = 1
BTF_HDR_MIN_SIZE: int = 24
BTF_HDR_MAX_SIZE: int = 280  # 24 + generous room for future extensions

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
KALLSYMS_MAX_TOKEN_LEN: int = 12  # kernel MAX_TOK_SIZE = 11 + null

# LiME dump format
LIME_MAGIC: int = 0x4C694D45  # "LiME"
LIME_HEADER_SIZE: int = 32

# ELF magic
ELF_MAGIC: bytes = b"\x7fELF"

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
    "init_top_pgt",       # x86_64 DTB (kernels >= 4.13)
    "init_level4_pgt",    # x86_64 DTB (kernels < 4.13)
    "swapper_pg_dir",     # x86-32 / ARM DTB
)

# Volatility 3 required symbols
VOL3_REQUIRED_SYMBOLS: tuple[str, ...] = (
    "init_task",
    "init_pid_ns",
    "init_mm",
    *DTB_SYMBOLS,
    "init_files",         # KASLR shift calculation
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
#: top-level page table and Volatility accepts any one of them. Unlike the
#: other two, ``swapper_pg_dir`` is frequently missing from kallsyms and has
#: to be recovered separately (typically from vmcoreinfo). This project's
#: verified page-table walker -- and everything gated on it, including
#: ``module_kset`` and future memory-content recoveries -- depends on
#: ``swapper_pg_dir`` specifically, not on Volatility's weaker "any one of
#: the three" requirement. Treating it as interchangeable with
#: ``init_top_pgt`` would let a vmcoreinfo-recoverable symbol silently stay
#: missing whenever kallsyms happens to supply ``init_top_pgt`` instead --
#: satisfying Volatility while starving the walker. Leave it out of every
#: group so the gate keeps firing until ``swapper_pg_dir`` itself is present.
SYMBOL_ALTERNATIVE_GROUPS: tuple[tuple[frozenset[str], ...], ...] = (
    (frozenset({"init_top_pgt"}), frozenset({"init_level4_pgt"})),
    (frozenset({"prb"}), frozenset({"log_first_idx", "log_next_idx", "clear_idx"})),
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
    present: Container[str], arch: ArchDefinition | None = None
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
    """
    excused = arch.inapplicable_required_symbols if arch is not None else frozenset()
    unsatisfied = []
    for name in VOL3_REQUIRED_SYMBOLS:
        if name in present:
            continue
        if name in excused:
            continue
        group = next((g for g in SYMBOL_ALTERNATIVE_GROUPS if any(name in a for a in g)), None)
        if group is not None and group_is_answered(group, present):
            continue
        unsatisfied.append(name)
    return sorted(unsatisfied)


# ISF schema version
ISF_FORMAT_VERSION: str = "6.2.0"

# The name Pakunoda writes into ``metadata.producer.name``.
PRODUCER_NAME: str = "pakunoda"

#: ``metadata.producer`` key naming how the emitted profile was obtained.
#: Provenance lives inside ``producer`` rather than beside it because ISF 6.2.0
#: closes ``metadata`` itself (``additionalProperties: false``) while leaving
#: ``metadata.producer`` open, so this is the only schema-conformant place for it.
PROFILE_MODE_KEY: str = "profile_mode"

#: A donor profile from the harvested profile database was selected and emitted.
PROFILE_MODE_SELECTED: str = "selected"

#: Types were reconstructed from metadata found in the dump itself.
PROFILE_MODE_RECONSTRUCTED: str = "reconstructed"

# These three live here rather than in ``pipeline`` because the ISF *validator*
# has to read them, and it cannot import ``pipeline`` -- ``pipeline`` imports it.
# The distinction they carry is load-bearing there rather than merely
# descriptive: Pakunoda stamps ``PRODUCER_NAME`` into the producer slot on BOTH
# paths, so "did we write this profile" cannot be answered from the name alone.
# On the donor path the types are overwhelmingly the donor's, and treating them
# as ours turns dwarf2json's own long-standing dangling references into errors
# against the pre-BTF leg -- measured at 14 errors on ``centos-7`` before this
# was separated out. Only ``PROFILE_MODE_RECONSTRUCTED`` means "every type here
# is ours".


def producer_metadata() -> dict[str, str]:
    """Build the ``metadata.producer`` block every emission path shares.

    One definition, because this field exists to be audited: three sites
    used to spell the name and version out separately, and two of them
    carried a literal version string that a release would have silently
    left behind.  The import is function-local to keep ``core`` free of a
    package-level cycle.
    """
    from pakunoda import __version__

    return {"name": PRODUCER_NAME, "version": __version__}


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
