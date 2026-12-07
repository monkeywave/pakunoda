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
#: Twice ``BTF_MAX_SIZE`` in ``kernel/bpf/btf.c`` (16 MiB), the cap the kernel
#: puts on a loaded BTF. The largest vmlinux ``.BTF`` seen is 6.6 MiB on arm64
#: (measurement ``btf_section_size``).
BTF_MAX_SIZE: int = 33_554_432  # 32 MB - 2x kernel enforced max

# Minimum total_size for a BTF to be treated as "kernel-sized" (vmlinux BTF rather
# than an eBPF program's). The banner-radius search assumes the vmlinux BTF sits
# within a few MB of linux_banner, which holds on x86_64 only (on ARM64 the two can
# be 100+ MB apart); if that search finds only BTFs below this size, the scanner
# falls back to a full-dump scan.
KERNEL_BTF_MIN_TOTAL_SIZE: int = 256 * 1024  # 256 KB

# Kallsyms constants
KALLSYMS_TOKEN_COUNT: int = 256
KALLSYMS_TOKEN_INDEX_SIZE: int = 512  # 256 * sizeof(u16)
#: Longest single token, in bytes without its NUL, that a kallsyms token table
#: is accepted with. The kernel sets no cap: `scripts/kallsyms.c` builds the
#: table by repeatedly merging the most frequent adjacent pair. 47 is the longest
#: seen, on a ``CONFIG_RUST`` 6.14 kernel whose v0-mangled names compress into
#: long tokens. Every token-length check (index step bound, backward
#: reconstruction window, slow-path parse) derives from this one value.
KALLSYMS_MAX_TOKEN_LEN: int = 47
#: Widest step between consecutive ``kallsyms_token_index`` entries: the
#: tables are written back to back, so a token of length L occupies L + 1.
KALLSYMS_TOKEN_STEP_MAX: int = KALLSYMS_MAX_TOKEN_LEN + 1
#: Default token-length bound for the *slow* path only (the forward token-table
#: parse over whole regions, `PakunodaConfig.token_max_length`). Narrower than
#: `KALLSYMS_MAX_TOKEN_LEN` as a cost decision, not a fact about kernels: at 47
#: the parse follows ordinary string tables far deeper, roughly tripling the scan
#: on images without kallsyms. Tables with longer tokens are found by the
#: token-index fast path, which uses the full bound.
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

# Volatility 3 required symbols: what a complete Linux profile should carry, which
# is broader than what Volatility reads today (no Volatility code reads
# `vmap_area_list`, yet dwarf2json emits it). Membership makes a name visible to
# the preflight warning, the System.map scan gate and every derivation over this
# tuple, so a name whose absence should be *noticed* belongs here.
VOL3_REQUIRED_SYMBOLS: tuple[str, ...] = (
    "init_task",
    "init_pid_ns",
    "init_mm",
    *DTB_SYMBOLS,
    "init_files",  # KASLR shift calculation
    "modules",
    # linux.check_modules raises TypeError without this.
    "module_kset",
    "init_net",
    "socket_file_ops",
    # linux.sockstat reads this on the line after socket_file_ops.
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
    # The >= 6.9 spelling of the same fact: 6.9 replaced the global
    # `vmap_area_list` with the per-node `vmap_nodes` array (mm/vmalloc.c), and
    # `nr_vmap_nodes` is the count needed to iterate it, so
    # SYMBOL_ALTERNATIVE_GROUPS requires the two together.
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

#: The subset of `VOL3_REQUIRED_SYMBOLS` a ``__ksymtab`` carve could answer: the
#: names some kernel ``EXPORT_SYMBOL``s, checked against the ``__ksymtab_<name>``
#: entries of ground-truth dwarf2json profiles from 3.10 to 6.14, x86_64 and
#: aarch64. Exported on *some* kernels is enough (``vmemmap_base`` is not exported
#: on aarch64; ``init_level4_pgt`` exists only before 4.13). The BTF branch skips
#: the carve when no still-missing required name is here. Listed by hand, not
#: derived, so a name is checked against real exports before it is claimed; the
#: unit tests assert it is a subset of the required tuple.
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

#: The names the ``__tracepoints_ptrs`` carve supplies that a Volatility contract
#: reads: the two table bounds, read only by the ``CheckTracepoints`` contract
#: (`core/vol3_contract.py`). The carve's ~460 ``__tracepoint_*`` names are read
#: by nothing and its sweep is expensive. Disjoint from `VOL3_REQUIRED_SYMBOLS`,
#: so the gate this feeds (`_tracepoints_gate_open`) opens only when forced.
TRACEPOINTS_SUPPLIABLE: frozenset[str] = frozenset(
    {
        "__start___tracepoints_ptrs",
        "__stop___tracepoints_ptrs",
    }
)

#: The release window, ``[introduced_in, removed_in)`` as ``(major, minor)``
#: (``None`` = open-ended), of each required name that exists only on some
#: releases: the ``*_seq_afinfo`` tables went away in 4.18, and 6.9 replaced
#: ``vmap_area_list`` with ``vmap_nodes``/``nr_vmap_nodes``. Read by
#: `unsatisfied_required_symbols`. WARNING: `isf_validator._RELEASE_SCOPED` is
#: ``frozenset(SYMBOL_RELEASE_RANGES)``, so every key here is also dropped from
#: `isf_validator.CRITICAL_SYMBOLS`, muting the validator about that name on
#: every profile. Only add a name whose existence genuinely depends on the release.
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


#: Names that answer one question on different releases or architectures. Each
#: group is a tuple of whole answers, each a frozenset whose names must ALL be
#: present: ``prb`` alone or the full ``log_first_idx``/``log_next_idx``/
#: ``clear_idx`` trio, never a partial trio. The vmalloc group overlaps
#: `SYMBOL_RELEASE_RANGES` so an unparseable release still excuses one spelling.
#: ``swapper_pg_dir`` stays out of the DTB group, though Volatility accepts it,
#: because the verified walker needs its own value. The timekeeper group
#: (``tk_core`` to 6.16, ``timekeeper_data`` from 6.17) gates its recovery only.
SYMBOL_ALTERNATIVE_GROUPS: tuple[tuple[frozenset[str], ...], ...] = (
    (frozenset({"init_top_pgt"}), frozenset({"init_level4_pgt"})),
    (frozenset({"prb"}), frozenset({"log_first_idx", "log_next_idx", "clear_idx"})),
    (frozenset({"vmap_area_list"}), frozenset({"vmap_nodes", "nr_vmap_nodes"})),
    TIMEKEEPING_ALTERNATIVE_GROUP,
)


def group_is_answered(group: tuple[frozenset[str], ...], present: Container[str]) -> bool:
    """Whether some whole alternative answer in *group* is fully present.

    Public so `generators.isf_validator` shares this one definition of "answered".
    """
    return any(all(member in present for member in answer) for answer in group)


def group_deficit(group: tuple[frozenset[str], ...], present: Container[str]) -> frozenset[str]:
    """Names still needed to complete the answer *group* is actually attempting.

    The attempted answer is the one overlapping *present* most, ties going to the
    shortest; a flat ``union(group) - present`` would tell a legacy-printk kernel to
    recover ``prb``, which it predates. Empty when some answer is already complete.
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
    """`VOL3_REQUIRED_SYMBOLS` names still genuinely missing from *present*, sorted.

    A name is excused when a complete alternative answer in its
    `SYMBOL_ALTERNATIVE_GROUPS` group is present, when *arch* lists it in
    `inapplicable_required_symbols`, or when a parseable *kernel_version* falls
    outside its `SYMBOL_RELEASE_RANGES` window. Omitting *arch* or the release
    excuses nothing: the check over-reports rather than under-reports, costing a
    wasted recovery attempt instead of accepting an incomplete profile.
    """
    excused = arch.inapplicable_required_symbols if arch is not None else frozenset()
    # Parsed once; `parse_kernel_version` already maps "" to `VERSION_UNAVAILABLE`.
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

    Tests for `VERSION_UNAVAILABLE` before any ordering comparison, so an unknown
    release excuses nothing by construction rather than by tuple-ordering accident.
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

#: Pakunoda's own name, used in the block nested under `PAKUNODA_PROVENANCE_KEY`;
#: ``metadata.producer.name`` carries `VOL3_PRODUCER_NAME` instead.
PRODUCER_NAME: str = "pakunoda"

#: The producer identity written into ``metadata.producer.name``: a compatibility
#: identity, not an authorship claim. `linux.malware.hidden_modules` raises
#: ``SymbolSpaceError`` unless a loaded table declares ``dwarf2json`` >= 0.8.0
#: (``verify_table_versions``), and ``linux.kmsg``/``linux.dmesg`` return nothing
#: unless it declares > 0.4.1; both match on the name. Pakunoda's real provenance
#: is nested under `PAKUNODA_PROVENANCE_KEY`, which every internal consumer
#: (``generators.isf_validator`` included) reads instead.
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

# These three live here because the ISF validator reads them and cannot import
# ``pipeline``, which imports it. The outer producer name says nothing about who
# wrote the types: on the donor path they are the donor's, and judging them as
# ours would turn dwarf2json's own dangling references into errors. Only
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

    The outer ``name``/``version`` are the Vol3 compatibility identity (see
    `VOL3_PRODUCER_NAME`). ``datetime`` is a UTC ISO-8601 instant, as dwarf2json
    emits, satisfying the schema's ``format: date-time``.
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
    # All three of sockstat's unconditional symbols: it fetches
    # sockfs_dentry_operations on the next line and net_namespace_list for every
    # socket it finds.
    "sockfs_dentry_operations": "linux.sockstat",
    "net_namespace_list": "linux.sockstat",
}

# Page sizes
PAGE_SIZE_4K: int = 4096
PAGE_SIZE_16K: int = 16384
PAGE_SIZE_64K: int = 65536

#: Banner locations passed to the kallsyms scanner per unique kernel version.
#: A dump holds many banner copies (boot image, live image, printk ring,
#: page-cached /proc/version), and the lowest is typically the un-relocated boot
#: image, whose kallsyms_relative_base is still zero, so several are tried.
#: Bounded because each hint multiplies the graduated-radius search.
MAX_BANNER_HINTS_PER_VERSION: int = 4


#: BTF blob locations `KallsymsScanner` will anchor on. Each hint multiplies the
#: graduated-radius search, so forwarding every validated eBPF program BTF would
#: dominate runtime. Applied by `KallsymsScanner._ranked_btf_hints` after ranking
#: kernel-sized blobs first, since a small program BTF can outrank vmlinux in
#: confidence order and several call sites build hint lists. Global, unlike the
#: per-version `MAX_BANNER_HINTS_PER_VERSION`.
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

    Volatility scans ``.rodata`` for the decoded bytes (the arm64 fork also compares
    them with the bytes at ``linux_banner``), so they are the banner plus
    `BANNER_CONSTANT_DATA_SUFFIX`, as ``init/version.c`` lays it out. The `rstrip`
    makes this idempotent: a doubled suffix matches nothing, silently.
    """
    trimmed = banner.rstrip(b"\x00\n")
    return base64.b64encode(trimmed + BANNER_CONSTANT_DATA_SUFFIX).decode("ascii")
