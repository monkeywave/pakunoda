"""Registry of Pakunoda's decision constants, rendered by ``gen_thresholds.py``.

Each `Threshold` names a constant by import path, so the rendered page always
shows the value the code runs with. The few values that are local literals
rather than module attributes carry ``literal`` and ``where``; the registry test
checks that the literal still appears on that line.

``reason`` is taken from the code's own docstring or comment. ``reason_kind``
says how far that reason goes:

* ``kernel`` -- the value restates a kernel-source fact;
* ``measured`` -- the value comes from a corpus measurement;
* ``code`` -- the code states a sound argument (probability, cost, structure);
* ``heuristic`` -- no derivation exists; ``breaks_if`` says what goes wrong.
"""

from __future__ import annotations

import ast
import importlib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

ReasonKind = Literal["kernel", "measured", "code", "heuristic"]
REASON_KINDS: tuple[ReasonKind, ...] = ("kernel", "measured", "code", "heuristic")
KERNEL_TAG = "v6.12"
PACKAGE_ROOT = Path(importlib.import_module("pakunoda").__file__ or "").resolve().parent

#: The keys ``measurements.json`` is planned to carry.
MEASUREMENT_KEYS = frozenset(
    {
        "task_struct_size",
        "stext_to_init_task",
        "init_task_to_init_mm",
        "etext_to_sys_call_table",
        "etext_to_socket_file_ops",
        "image_span",
        "banner_to_btf",
        "banner_to_kallsyms",
        "btf_section_size",
        "sys_call_table_slots",
        "text_symbol_count",
    }
)


@dataclass(frozen=True)
class KernelLink:
    """A kernel-source line, at `KERNEL_TAG`, that holds *identifier*."""

    identifier: str
    path: str
    line: int

    @property
    def url(self) -> str:
        return f"https://elixir.bootlin.com/linux/{KERNEL_TAG}/source/{self.path}#L{self.line}"


@dataclass(frozen=True)
class Threshold:
    """One decision constant and why it has its value."""

    key: str
    group: str
    module: str
    attr: str | None
    unit: str
    gates: str
    reason_kind: ReasonKind
    reason: str
    breaks_if: str | None = None
    test: str | None = None
    kernel_link: KernelLink | None = None
    measurement: str | None = None
    #: Read the measurement's per-architecture figure instead of the overall one.
    measurement_arch: str | None = None
    index: int | None = None
    literal: int | float | None = None
    where: str | None = None


@dataclass(frozen=True)
class Resolved:
    """A threshold's live value and the source line that defines it."""

    value: int | float
    path: str
    line: int


def _module_file(module: str) -> Path:
    return Path(importlib.import_module(module).__file__ or "").resolve()


def _assignment_line(body: list[ast.stmt], name: str) -> int | None:
    for node in body:
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        elif isinstance(node, ast.FunctionDef) and node.name == name:
            return node.lineno
        if any(isinstance(target, ast.Name) and target.id == name for target in targets):
            return node.lineno
    return None


def _class_member_line(cls: type, name: str) -> tuple[Path, int]:
    owner = next(klass for klass in cls.__mro__ if name in vars(klass))
    path = _module_file(owner.__module__)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    classdef = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef) and node.name == owner.__name__
    )
    line = _assignment_line(classdef.body, name)
    if line is None:
        raise LookupError(f"{owner.__name__}.{name} has no assignment or def")
    return path, line


def _attribute_location(module: str, attr: str) -> tuple[object, Path, int]:
    parent: object = importlib.import_module(module)
    *owners, name = attr.split(".")
    for owner in owners:
        parent = getattr(parent, owner)
    value = getattr(parent, name)
    if owners:
        cls = parent if isinstance(parent, type) else type(parent)
        path, line = _class_member_line(cls, name)
        return value, path, line
    path = _module_file(module)
    found = _assignment_line(ast.parse(path.read_text(encoding="utf-8")).body, name)
    if found is None:
        raise LookupError(f"{module}.{name} is not assigned at module level")
    return value, path, found


def resolve(entry: Threshold) -> Resolved:
    """Import *entry*'s value and find the line that defines it."""
    if entry.attr is None:
        if entry.literal is None or entry.where is None:
            raise ValueError(f"{entry.key}: a literal needs both literal and where")
        relative, line_text = entry.where.rsplit(":", 1)
        return Resolved(entry.literal, relative, int(line_text))
    value, path, line = _attribute_location(entry.module, entry.attr)
    if entry.index is not None:
        value = value[entry.index]  # type: ignore[index]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{entry.key}: {value!r} is not a number")
    return Resolved(value, path.relative_to(PACKAGE_ROOT).as_posix(), line)


def _k(identifier: str, path: str, line: int) -> KernelLink:
    return KernelLink(identifier, path, line)


# -- groups -------------------------------------------------------------------

BANNER = "Banner"
BTF = "BTF detection"
KALLSYMS = "kallsyms detection"
KASLR = "KASLR and image window"
INIT_TASK = "init_task"
LAYOUT = "Layout leg (no BTF)"
TABLES = "Function-pointer tables"
EXPORTS = "Export, CRC and bug tables"
SYSTEM_MAP = "System.map"
MODULES = "Module list"
SYSCALLS = "sys_call_table length"
PROC_NET = "/proc/net"
TIMEKEEPING = "Timekeeping"
MOUNTS = "Mount hash"
WALKS = "Walk limits"
OTHER = "Other"

GROUP_ORDER = (
    BANNER,
    BTF,
    KALLSYMS,
    KASLR,
    INIT_TASK,
    LAYOUT,
    TABLES,
    SYSCALLS,
    EXPORTS,
    SYSTEM_MAP,
    MODULES,
    PROC_NET,
    TIMEKEEPING,
    MOUNTS,
    WALKS,
    OTHER,
)

_BANNER_SCANNER = "pakunoda.scanners.linux_banner_scanner"
_KALLSYMS_SCANNER = "pakunoda.scanners.kallsyms_scanner"
_CONSTANTS = "pakunoda.core.constants"
_CONFIG = "pakunoda.config"
_INIT_TASK = "pakunoda.init_task"
_REGISTRY = "pakunoda.arch.registry"
_X86_64 = "pakunoda.arch.x86_64"
_X86_32 = "pakunoda.arch.x86_32"
_AARCH64 = "pakunoda.arch.aarch64"
_ORIENTATION = "pakunoda.arch.orientation"
_DERIVED = "pakunoda.recovery.layout.derived"
_POPULATION = "pakunoda.recovery.layout.population"
_ACCESSOR_ALIGN = "pakunoda.recovery.layout.accessor_align"
_FINGERPRINTS = "pakunoda.recovery.fingerprints"
_KSYMTAB = "pakunoda.recovery.ksymtab"
_KCRCTAB = "pakunoda.recovery.kcrctab"
_KERNEL_TABLES = "pakunoda.recovery.kernel_tables"
_SYSTEM_MAP = "pakunoda.recovery.system_map"
_RESIDUE = "pakunoda.recovery.system_map_residue"
_NAME_FREE = "pakunoda.recovery.sys_call_table_name_free"
_MODULE_LIST = "pakunoda.recovery.module_list"
_MOD_TREE = "pakunoda.recovery.mod_tree"
_KOBJECT = "pakunoda.recovery.kobject"
_MOUNT_HASH = "pakunoda.recovery.mount_hash_scan"
_SENTINELS = "pakunoda.recovery.list_sentinels"
_HARDWARE = "pakunoda.recovery.hardware_anchors"
_SOCKFS = "pakunoda.recovery.sockfs_ops"
_IOMEM = "pakunoda.symbol_synthesis.iomem"
_PHYSICAL_ALIGN = _k("PHYSICAL_ALIGN", "arch/x86/Kconfig", 2194)

# -- banner -------------------------------------------------------------------

_BANNER_ENTRIES = (
    Threshold(
        key="banner-hit-cap",
        group=BANNER,
        module=_BANNER_SCANNER,
        attr=None,
        literal=64,
        where="scanners/linux_banner_scanner.py:83",
        unit="count",
        gates='How many "Linux version " prefixes the banner scan examines.',
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: when printk-ring and page-cache copies precede the live banner "
            "in physical order, the live banner is never examined. Too large: only "
            "costs one regex match per extra decoy."
        ),
    ),
    Threshold(
        key="banner-tail-length",
        group=BANNER,
        module=_BANNER_SCANNER,
        attr=None,
        literal=496,
        where="scanners/linux_banner_scanner.py:27",
        unit="bytes",
        gates="Longest banner tail the banner pattern matches after the version number.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a long compiler or build string is cut, so the recorded banner "
            "no longer equals the kernel's and Volatility will not match it. Too large: "
            "harmless, the match stops at NUL or newline."
        ),
    ),
    Threshold(
        key="banner-read-bytes",
        group=BANNER,
        module=_BANNER_SCANNER,
        attr=None,
        literal=512,
        where="scanners/linux_banner_scanner.py:131",
        unit="bytes",
        gates="Bytes read at a prefix hit before the banner pattern is applied.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: shorter than the prefix plus the 496-byte tail, so long banners "
            "are cut and their termination is not seen. Too large: costs a bigger read "
            "per hit."
        ),
    ),
    Threshold(
        key="banner-long-length",
        group=BANNER,
        module=_BANNER_SCANNER,
        attr=None,
        literal=150,
        where="scanners/linux_banner_scanner.py:167",
        unit="bytes",
        gates="Match length at which a banner earns the `long_banner` evidence item.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: real banners lose the evidence item and rank below decoys. "
            "Too low: format strings and fragments gain it."
        ),
    ),
    Threshold(
        key="banner-full-length",
        group=BANNER,
        module=_BANNER_SCANNER,
        attr=None,
        literal=250,
        where="scanners/linux_banner_scanner.py:169",
        unit="bytes",
        gates="Match length at which a banner earns the `full_banner` evidence item.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: real banners lose the evidence item and rank below decoys. "
            "Too low: shorter copies rank level with the complete banner."
        ),
    ),
    Threshold(
        key="banner-confidence-base",
        group=BANNER,
        module=_BANNER_SCANNER,
        attr=None,
        literal=0.5,
        where="scanners/linux_banner_scanner.py:100",
        unit="ratio",
        gates="Starting confidence of a banner hit; each evidence item adds 0.1, capped at 0.99.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "The value only orders banners against each other and against other "
            "scanners' confidences; a different base shifts which consumers treat a "
            "banner as strong evidence."
        ),
    ),
    Threshold(
        key="banner-min-page-size",
        group=BANNER,
        module=_BANNER_SCANNER,
        attr="MIN_PAGE_SIZE",
        unit="bytes",
        gates="Granularity a banner copy's VA-to-PA delta must be a multiple of.",
        reason_kind="code",
        reason=(
            "The smallest page every supported architecture maps; an image delta is a multiple of "
            "it."
        ),
    ),
    Threshold(
        key="banner-isolation-radius",
        group=BANNER,
        module="pakunoda.pipeline_stages.discovery_wave",
        attr="_BANNER_ISOLATION_RADIUS",
        unit="bytes",
        gates=(
            "How far the selected banner may sit from every BTF and kallsyms anchor before it is "
            "called isolated."
        ),
        reason_kind="heuristic",
        reason=(
            "Not derived in the code. The largest banner-to-kallsyms distance seen is 6.6 MiB on "
            "x86_64."
        ),
        measurement="banner_to_kallsyms",
        breaks_if=(
            "Too small: a genuine banner far from its BTF (100+ MB apart on ARM64) is "
            "flagged isolated. Too large: a decoy copy far from the image is never flagged."
        ),
    ),
    Threshold(
        key="banner-hints-per-version",
        group=BANNER,
        module=_CONSTANTS,
        attr="MAX_BANNER_HINTS_PER_VERSION",
        unit="count",
        gates="Banner locations handed to the kallsyms scanner per kernel version.",
        reason_kind="code",
        reason=(
            "A dump holds several banner copies and the lowest is often the un-relocated "
            "boot image, so several are tried; each hint multiplies the graduated-radius "
            "search, so the count is bounded."
        ),
    ),
    Threshold(
        key="banner-release-span",
        group=BANNER,
        module="pakunoda.core.translate",
        attr="_RELEASE_SPAN",
        unit="bytes",
        gates=(
            "How far past `init_uts_ns` or `linux_proc_banner` the kernel release must appear for "
            "a banner copy's delta to agree."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: the release string falls outside the window and a correct "
            "delta finds no agreement. Too large: an unrelated release string nearby "
            "can confirm a wrong delta."
        ),
    ),
    Threshold(
        key="orientation-radius",
        test="tests/unit/arch/test_windows.py",
        group=BANNER,
        module="pakunoda.arch.base",
        attr="ORIENTATION_RADIUS",
        unit="bytes",
        gates="Radius read around each banner hit to decide the image's byte order.",
        reason_kind="code",
        reason=(
            "The banner, the vmlinux BTF and the kallsyms tables sit in `.rodata` within "
            "a few megabytes of one another, and each byte-order probe costs a sweep "
            "(about 20 s per gigabyte), so the neighbourhood is read, not the image."
        ),
        measurement="banner_to_kallsyms",
    ),
)

# -- BTF ----------------------------------------------------------------------

_BTF_RADII_BREAKS = (
    "Too small: the vmlinux BTF lies outside every radius and the scan falls back "
    "to a full-dump pass, which is slow. Too large: more eBPF program BTF blobs are "
    "parsed per banner."
)
_BTF_ENTRIES = (
    *(
        Threshold(
            key=f"btf-banner-radius-{step + 1}",
            group=BTF,
            module="pakunoda.scanners.btf_scanner",
            attr="_BANNER_RADII",
            index=step,
            unit="bytes",
            gates=f"Radius {step + 1} of the graduated BTF search around each banner.",
            reason_kind="heuristic",
            reason=(
                "Banner, BTF and kallsyms typically lie within single-digit MB of each other on "
                "x86_64; the largest banner-to-BTF distance seen is 8.7 MiB on x86_64."
            ),
            measurement="banner_to_btf" if step == 2 else None,
            breaks_if=_BTF_RADII_BREAKS,
            test="tests/unit/scanners/test_btf_scanner.py",
        )
        for step in range(3)
    ),
    Threshold(
        key="btf-blind-scan-ceiling",
        group=BTF,
        module="pakunoda.scanners.btf_scanner",
        attr="_BLIND_SCAN_MATCH_CEILING",
        unit="count",
        gates="Most magic matches the blind full-dump scan holds at once.",
        reason_kind="code",
        reason=(
            "A memory bound, not a bound on effort: the dump is scanned to the end "
            "anyway. It sits well clear of the few thousand matches a multi-GB image yields."
        ),
    ),
    Threshold(
        key="btf-windowed-scan-cap",
        group=BTF,
        module="pakunoda.scanners.btf_scanner",
        attr="_WINDOWED_SCAN_CAP",
        unit="count",
        gates="Match cap for the window-bounded BTF stages (narrowed regions, banner radii).",
        reason_kind="code",
        reason=(
            "These regions are bounded by construction, so the cap limits a small window rather "
            "than cutting off the dump."
        ),
    ),
    Threshold(
        key="btf-string-printable-ratio",
        group=BTF,
        module="pakunoda.scanners.btf_scanner",
        attr=None,
        literal=0.9,
        where="scanners/btf_scanner.py:637",
        unit="ratio",
        gates="Share of printable-or-NUL bytes a BTF string section sample needs.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a capture with a few damaged bytes in the string section is "
            "rejected. Too low: binary data that opens with NUL passes as a string section."
        ),
    ),
    Threshold(
        key="btf-min-size",
        group=BTF,
        module=_CONSTANTS,
        attr="BTF_MIN_SIZE",
        unit="bytes",
        gates="Smallest BTF blob the scanner accepts.",
        reason_kind="heuristic",
        reason="The code calls it the smallest plausible kernel BTF, without a derivation.",
        breaks_if=(
            "Too large: small module or program BTF that a caller wants is dropped. "
            "Too small: random magic matches pass the size check."
        ),
    ),
    Threshold(
        key="btf-max-size",
        test="tests/unit/parsers/btf/test_btf_header.py",
        group=BTF,
        module=_CONSTANTS,
        attr="BTF_MAX_SIZE",
        unit="bytes",
        gates="Largest BTF blob the scanner accepts.",
        reason_kind="kernel",
        reason=(
            "Twice `BTF_MAX_SIZE` in `kernel/bpf/btf.c` (16 MiB), the cap the kernel puts on a "
            "loaded BTF. The largest vmlinux `.BTF` seen is 6.6 MiB on arm64."
        ),
        kernel_link=_k("BTF_MAX_SIZE", "kernel/bpf/btf.c", 192),
        measurement="btf_section_size",
    ),
    Threshold(
        key="btf-header-max-size",
        test="tests/unit/test_r251_inspect_btf_characterization.py",
        group=BTF,
        module=_CONSTANTS,
        attr="BTF_HDR_MAX_SIZE",
        unit="bytes",
        gates="Largest `hdr_len` a BTF header may declare.",
        reason_kind="heuristic",
        reason="The 32-byte header plus generous room for future extensions.",
        breaks_if=(
            "Too small: a future header extension is rejected as corrupt. Too large: "
            "a garbage `hdr_len` is accepted and the sections are read from the wrong place."
        ),
    ),
    Threshold(
        key="kernel-btf-min-size",
        test="tests/unit/scanners/test_btf_scanner.py",
        group=BTF,
        module=_CONSTANTS,
        attr="KERNEL_BTF_MIN_TOTAL_SIZE",
        unit="bytes",
        gates="Size from which a BTF counts as the vmlinux BTF rather than an eBPF program's.",
        reason_kind="heuristic",
        reason=(
            "When the banner-radius search finds only BTFs below this size, the scanner "
            "falls back to a full-dump scan. No derivation of the value is given."
        ),
        breaks_if=(
            "Too large: a small vmlinux BTF counts as a program's and forces the slow "
            "full-dump fallback. Too small: a large program BTF stops the search before "
            "the vmlinux BTF is found."
        ),
    ),
    Threshold(
        key="config-min-btf-size",
        test="tests/unit/core/test_config.py",
        group=BTF,
        module=_CONFIG,
        attr="PakunodaConfig.min_btf_size_bytes",
        unit="bytes",
        gates="Configurable default for the smallest BTF blob accepted.",
        reason_kind="heuristic",
        reason="Mirrors `BTF_MIN_SIZE`.",
        breaks_if="As for `btf-min-size`.",
    ),
    Threshold(
        key="config-max-btf-size",
        test="tests/unit/core/test_config.py",
        group=BTF,
        module=_CONFIG,
        attr="PakunodaConfig.max_btf_size_bytes",
        unit="bytes",
        gates="Configurable default for the largest BTF blob accepted.",
        reason_kind="kernel",
        reason=(
            "Mirrors `BTF_MAX_SIZE`: twice the kernel's `BTF_MAX_SIZE` (16 MiB, "
            "`kernel/bpf/btf.c`)."
        ),
        kernel_link=_k("BTF_MAX_SIZE", "kernel/bpf/btf.c", 192),
    ),
    Threshold(
        key="btf-integrity-min-types",
        test="tests/unit/parsers/btf/test_btf_parser.py",
        group=BTF,
        module="pakunoda.parsers.btf.parser",
        attr="BTFParser._INTEGRITY_MIN_TYPES",
        unit="count",
        gates="Type count from which the named-type integrity gate applies.",
        reason_kind="heuristic",
        reason=(
            "A handful of types is too small a sample to judge; the value itself is not derived."
        ),
        breaks_if=(
            "Too large: a desynchronised small table escapes the gate. Too small: a "
            "genuine tiny table with few names is rejected."
        ),
    ),
    Threshold(
        key="btf-integrity-min-named",
        group=BTF,
        module="pakunoda.parsers.btf.parser",
        attr="BTFParser._INTEGRITY_MIN_NAMED",
        unit="count",
        gates="Fewest named types a judged BTF table must hold.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a valid but sparsely named table is rejected. Too low: a "
            "misparsed table of garbage types passes."
        ),
    ),
    Threshold(
        key="btf-integrity-min-type-bytes",
        group=BTF,
        module="pakunoda.parsers.btf.parser",
        attr="BTFParser._INTEGRITY_MIN_TYPE_BYTES",
        unit="bytes",
        gates="Type-section size from which a table is judged even if the walk bailed early.",
        reason_kind="code",
        reason=(
            "Without it a multi-megabyte blob that desynchronises at type 5 would "
            "escape every gate by being too small to judge."
        ),
    ),
    Threshold(
        key="btf-max-resolve-depth",
        test="tests/unit/generators/test_isf_generator.py",
        group=BTF,
        module="pakunoda.parsers.btf.parser",
        attr="MAX_RESOLVE_DEPTH",
        unit="count",
        gates="Deepest type-reference chain the BTF parser follows.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a long qualifier or typedef chain is cut and its type is "
            "emitted unresolved. Too large: a reference cycle in corrupt BTF costs "
            "more work before it stops."
        ),
    ),
    Threshold(
        key="arch-name-matches",
        test="tests/unit/arch/test_btf_names.py",
        group=BTF,
        module="pakunoda.arch.btf_names",
        attr="MINIMUM_ARCH_NAME_MATCHES",
        unit="count",
        gates="Matching BTF identifiers an architecture needs before it may claim the image.",
        reason_kind="code",
        reason=(
            "Strictly above a whole leaked UAPI block (five `s390_*` KVM members, seven "
            "`ccw_` helpers) and far below the hundreds a real kernel yields."
        ),
    ),
    Threshold(
        key="btf-header-min-size",
        test="tests/unit/scanners/test_btf_scanner.py",
        group=BTF,
        module=_CONSTANTS,
        attr="BTF_HDR_MIN_SIZE",
        unit="bytes",
        gates="Smallest `hdr_len` a BTF header may declare.",
        reason_kind="kernel",
        reason=(
            "`sizeof(struct btf_header)` before Linux 7.1 appended `layout_off` and `layout_len`."
        ),
        kernel_link=_k("btf_header", "include/uapi/linux/btf.h", 11),
    ),
    Threshold(
        key="btf-scan-alignment",
        group=BTF,
        module="pakunoda.scanners.btf_scanner",
        attr=None,
        literal=4,
        where="scanners/btf_scanner.py:447",
        unit="bytes",
        gates=(
            "Step at which the BTF magic is searched for; the narrowed and banner-radius regions "
            "use the same step."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too large: a BTF blob that starts on a 4-byte but not a wider boundary is never "
            "matched. Too small: more magic matches, each validated, for no gain."
        ),
    ),
    Threshold(
        key="btf-section-gap",
        test="tests/unit/parsers/btf/test_btf_header.py",
        group=BTF,
        module="pakunoda.parsers.btf.header",
        attr=None,
        literal=3,
        where="parsers/btf/header.py:126",
        unit="bytes",
        gates="Largest gap allowed between two consecutive BTF sections.",
        reason_kind="code",
        reason=(
            "The string section's length is byte-granular, so an encoder that appends a section "
            "after it pads to a multiple of 4; a random offset still lands in this window with "
            "probability 2^-30."
        ),
    ),
    Threshold(
        key="btf-string-sample",
        group=BTF,
        module="pakunoda.scanners.btf_scanner",
        attr=None,
        literal=4096,
        where="scanners/btf_scanner.py:625",
        unit="bytes",
        gates=(
            "Bytes of the string section read for the printable-ratio check and the kernel "
            "fingerprint count."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: kernel type names that sit later in the string section are not counted, "
            "so the vmlinux BTF earns fewer fingerprints and less confidence. Too large: a bigger "
            "read per magic match."
        ),
    ),
    Threshold(
        key="btf-strong-fingerprints",
        group=BTF,
        module="pakunoda.scanners.btf_scanner",
        attr=None,
        literal=5,
        where="scanners/btf_scanner.py:677",
        unit="count",
        gates="Kernel type names a BTF candidate needs to earn `strong_kernel_fingerprint`.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: the vmlinux BTF misses the evidence item when few names fall in the "
            "sample. Too low: an eBPF program BTF that names a few kernel types earns it."
        ),
    ),
    Threshold(
        key="btf-confidence-base",
        test="tests/unit/scanners/test_btf_scanner.py",
        group=BTF,
        module="pakunoda.scanners.btf_scanner",
        attr=None,
        literal=0.3,
        where="scanners/btf_scanner.py:683",
        unit="ratio",
        gates=(
            "Starting confidence of a BTF candidate (magic and header); a valid string section "
            "adds 0.2 and 1, 3, 5 and 8 fingerprints add 0.1 each."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "The value only orders BTF candidates against each other and against other scanners' "
            "confidences; a different base shifts which consumers treat a candidate as strong "
            "evidence."
        ),
    ),
    Threshold(
        key="btf-confidence-cap",
        group=BTF,
        module="pakunoda.scanners.btf_scanner",
        attr=None,
        literal=0.99,
        where="scanners/btf_scanner.py:694",
        unit="ratio",
        gates="Highest confidence a BTF candidate can reach.",
        reason_kind="heuristic",
        reason=(
            "No derivation in the code. The increments sum to 0.9, so the cap never binds today."
        ),
        breaks_if=(
            "Too low (below 0.9): the strongest candidates tie. Too high (1.0): a candidate "
            "could read as certain once increments are added."
        ),
    ),
)

# -- kallsyms -----------------------------------------------------------------

_HINT_BREAKS = (
    "Too small: on ARM64 the canonical `.rodata` copy can lie far from the banner "
    "copies and is missed at every radius. Too large: each step multiplies the work "
    "per hint."
)
_TOKEN_BOUND_BREAKS = (
    "Too narrow: a real `token_index` is rejected and byte order or the table is not "
    "found. Too wide: random arrays pass as a `token_index`."
)
_KALLSYMS_ENTRIES = (
    *(
        Threshold(
            key=f"kallsyms-hint-radius-{step + 1}",
            group=KALLSYMS,
            module=_KALLSYMS_SCANNER,
            attr="_HINT_RADII",
            index=step,
            unit="bytes",
            gates=(
                f"Radius {step + 1} of the graduated kallsyms search "
                "around each banner or BTF hint."
            ),
            reason_kind="heuristic",
            reason=(
                "Banner, BTF and kallsyms typically lie within single-digit MB of each other, but "
                "on ARM64 the canonical copy may be far from banner copies, so the radius widens. "
                "The largest banner-to-kallsyms distance seen is 6.6 MiB on x86_64."
            ),
            measurement="banner_to_kallsyms" if step == 2 else None,
            breaks_if=_HINT_BREAKS,
        )
        for step in range(3)
    ),
    Threshold(
        key="kallsyms-btf-hints",
        test="tests/unit/scanners/test_kallsyms_self_relative_table.py",
        group=KALLSYMS,
        module=_CONSTANTS,
        attr="MAX_BTF_HINTS",
        unit="count",
        gates="BTF blob locations the kallsyms scanner anchors on.",
        reason_kind="code",
        reason=(
            "Each hint multiplies the graduated-radius search, so forwarding every eBPF program "
            "BTF would dominate runtime."
        ),
    ),
    Threshold(
        key="kallsyms-max-token-len",
        test="tests/unit/scanners/test_kallsyms_long_tokens.py",
        group=KALLSYMS,
        module=_CONSTANTS,
        attr="KALLSYMS_MAX_TOKEN_LEN",
        unit="bytes",
        gates="Longest single token a kallsyms token table may hold.",
        reason_kind="measured",
        reason=(
            "The kernel sets no cap; 47 is the longest seen, on a `CONFIG_RUST` 6.14 "
            "kernel whose mangled names compress into long tokens."
        ),
    ),
    Threshold(
        key="kallsyms-slow-path-token-len",
        test="tests/unit/scanners/test_kallsyms_long_tokens.py",
        group=KALLSYMS,
        module=_CONSTANTS,
        attr="KALLSYMS_SLOW_PATH_TOKEN_LEN",
        unit="bytes",
        gates="Token-length bound for the slow forward token-table parse only.",
        reason_kind="code",
        reason=(
            "A cost decision: at 47 the parse follows ordinary string tables far deeper, "
            "roughly tripling the scan; longer-token tables are found by the fast path."
        ),
    ),
    *(
        Threshold(
            key=key,
            group=KALLSYMS,
            module=_ORIENTATION,
            attr=attr,
            unit="bytes",
            gates=gates,
            reason_kind="heuristic",
            reason="No derivation in the code.",
            breaks_if=_TOKEN_BOUND_BREAKS,
            test="tests/unit/arch/test_orientation.py" if attr == "_LAST_TOKEN_MAX" else None,
        )
        for key, attr, gates in (
            (
                "token-index-first-min",
                "_FIRST_TOKEN_MIN",
                "Lowest first-token offset a real `token_index` starts with.",
            ),
            (
                "token-index-first-max",
                "_FIRST_TOKEN_MAX",
                "Highest first-token offset a real `token_index` starts with.",
            ),
            (
                "token-index-last-min",
                "_LAST_TOKEN_MIN",
                "Lowest offset the last `token_index` entry may hold.",
            ),
            (
                "token-index-last-max",
                "_LAST_TOKEN_MAX",
                "Highest offset the last `token_index` entry may hold.",
            ),
        )
    ),
    Threshold(
        key="kallsyms-marker-block",
        test="tests/unit/scanners/test_kallsyms_markers_validation.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MARKER_BLOCK",
        unit="count",
        gates="Symbols per `kallsyms_markers` entry.",
        reason_kind="kernel",
        reason=(
            "`write_src` in `scripts/kallsyms.c` records the offset into `kallsyms_names` once "
            "every 256 symbols, so `markers_cnt` is `ceil(num_syms / 256)`."
        ),
        kernel_link=_k("markers_cnt", "scripts/kallsyms.c", 376),
    ),
    *(
        Threshold(
            key=key,
            group=KALLSYMS,
            module=_KALLSYMS_SCANNER,
            attr=attr,
            unit="bytes",
            gates=gates,
            reason_kind="heuristic",
            reason="No derivation in the code.",
            breaks_if=breaks,
            test="tests/unit/scanners/test_kallsyms_markers.py",
        )
        for key, attr, gates, breaks in (
            (
                "kallsyms-marker-min-step",
                "_MIN_MARKER_DIFF",
                "Smallest step between consecutive markers (compressed bytes per 256 symbols).",
                (
                    "Too high: a table of short names is rejected. Too low: small arrays of "
                    "integers pass as markers."
                ),
            ),
            (
                "kallsyms-marker-max-step",
                "_MAX_MARKER_DIFF",
                "Largest step between consecutive markers.",
                (
                    "Too low: a table of long (Rust) names is rejected. Too high: unrelated arrays"
                    " pass as markers."
                ),
            ),
            (
                "kallsyms-marker-max-value",
                "_MAX_MARKER_VALUE",
                "Largest offset a marker may hold.",
                (
                    "Too low: a very large `kallsyms_names` is rejected. Too high: garbage words "
                    "pass as markers."
                ),
            ),
        )
    ),
    Threshold(
        key="kallsyms-markers-window",
        test="tests/unit/scanners/test_kallsyms_markers.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MARKERS_WINDOW",
        unit="bytes",
        gates="How far below `kallsyms_token_table` the first markers walk reads.",
        reason_kind="measured",
        reason=(
            "Enough for the more than 90 % of kernels whose markers sit next to the token table, "
            "and cheap."
        ),
    ),
    Threshold(
        key="kallsyms-markers-window-wide",
        test="tests/unit/scanners/test_kallsyms_markers.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MARKERS_WINDOW_WIDE",
        unit="bytes",
        gates="The retry window for the markers walk.",
        reason_kind="code",
        reason=(
            "On 6.2 and 6.3 `kallsyms_seqs_of_names` sits between markers and token table "
            "(about 3 bytes per symbol); this bound covers 650,000 symbols."
        ),
    ),
    Threshold(
        key="kallsyms-min-num-syms-scan",
        test="tests/unit/scanners/test_kallsyms_forward_address_table.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MIN_NUM_SYMS_SCAN",
        unit="count",
        gates="Fewest symbols a forward-scan `num_syms` candidate may claim.",
        reason_kind="heuristic",
        reason="Real kernels have at least this many symbols; no derivation is given.",
        breaks_if=(
            "Too high: a small embedded kernel is never found by the forward scan. "
            "Too low: small integers pass as `num_syms`."
        ),
    ),
    Threshold(
        key="kallsyms-max-relative-offset",
        test="tests/unit/scanners/test_kallsyms_backward_address_table.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MAX_RELATIVE_OFFSET",
        unit="bytes",
        gates="Largest magnitude a relative `kallsyms_offsets` entry may have.",
        reason_kind="heuristic",
        reason="Not derived in the code. The widest `_end - _text` seen is 60.2 MiB on x86_64.",
        measurement="image_span",
        breaks_if=(
            "Too small: a large image's far symbols fail the check and the table is "
            "rejected. Too large: arbitrary 32-bit arrays pass as offsets."
        ),
    ),
    Threshold(
        key="kallsyms-seqs-sample",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_SEQS_SAMPLE",
        unit="count",
        gates="Entries of `kallsyms_seqs_of_names` read for the accept/reject gate.",
        reason_kind="code",
        reason=(
            "The wrong container is rejected on the first entry, so the sample only bounds the "
            "cost of confirming a right one."
        ),
    ),
    Threshold(
        key="kallsyms-zero-shift-probe",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_ZERO_SHIFT_PROBE",
        unit="bytes",
        gates="Offset added to a candidate link base before asking what slide it implies.",
        reason_kind="code",
        reason=(
            "16 MiB clears the 64 KiB `_TEXT_OFFSET` gap on AArch64 and is a multiple of "
            "every modelled KASLR alignment, so it perturbs the reading by exactly itself."
        ),
    ),
    Threshold(
        key="kallsyms-min-image-span",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MIN_IMAGE_SPAN",
        unit="bytes",
        gates="Smallest span between the lowest and highest address a kallsyms table names.",
        reason_kind="heuristic",
        reason=(
            "Below the floor the candidate is too small to be a kernel; the value is not derived."
        ),
        breaks_if=(
            "Too high: a tiny kernel is rejected. Too low: a fragment of a table passes "
            "as a kernel."
        ),
    ),
    Threshold(
        key="kallsyms-max-image-span",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MAX_IMAGE_SPAN",
        unit="bytes",
        gates="Largest span between the lowest and highest address a kallsyms table names.",
        reason_kind="heuristic",
        reason=(
            "Above the ceiling the offsets do not describe one image; the value is not derived. "
            "The widest `_end - _text` seen is 60.2 MiB on x86_64."
        ),
        measurement="image_span",
        breaks_if=(
            "Too low: a large image is rejected. Too high: offsets mixing image and "
            "module addresses pass."
        ),
    ),
    Threshold(
        key="kallsyms-token-index-sweep-cap",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_TOKEN_INDEX_SWEEP_CAP",
        unit="count",
        gates="Raw `token_index` sweep matches kept per region.",
        reason_kind="measured",
        reason=(
            "Sized above the worst whole-image match count seen (a non-Linux image), so it does "
            "not truncate a real sweep."
        ),
    ),
    Threshold(
        key="kallsyms-percpu-sample",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_PERCPU_DETECT_SAMPLE",
        unit="count",
        gates="Entries inspected to decide whether offsets use the ABSOLUTE_PERCPU encoding.",
        reason_kind="code",
        reason=(
            "One negative entry is proof, and text-only tables are negative from index 0, so a "
            "head window suffices."
        ),
    ),
    Threshold(
        key="kallsyms-token-table-gap",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MAX_TOKEN_TABLE_GAP",
        unit="bytes",
        gates="Widest padding tried between a token table's end and its index.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a build with wider alignment padding is not found on the fast "
            "path. Too large: more spurious table/index pairings are tried."
        ),
    ),
    Threshold(
        key="kallsyms-token-step-agreement",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MIN_TOKEN_STEP_AGREEMENT",
        unit="ratio",
        gates="Share of `token_index` steps a reconstructed token table must explain.",
        reason_kind="heuristic",
        reason=(
            "Real tables explain all 255 steps; the slack is for capture damage, and its size is "
            "not derived."
        ),
        breaks_if=(
            "Too high: a table with a few damaged bytes is rejected. Too low: a wrong "
            "reconstruction is accepted."
        ),
    ),
    Threshold(
        key="kallsyms-slow-path-overlap",
        test="tests/unit/scanners/test_kallsyms_candidate_spans.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_SLOW_PATH_OVERLAP_BYTES",
        unit="bytes",
        gates="Over-read between slow-path chunks.",
        reason_kind="code",
        reason="A token table plus its 512-byte `token_index` is never split at a chunk boundary.",
    ),
    Threshold(
        key="kallsyms-min-kernel-num-symbols",
        test="tests/unit/scanners/test_kallsyms_forward_address_table.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MIN_KERNEL_NUM_SYMBOLS",
        unit="count",
        gates="Symbol count a table needs before it may end the search early.",
        reason_kind="measured",
        reason=(
            "Production kernels export 80k-300k symbols; well below 10k is almost certainly a "
            "partial decode or fragment."
        ),
    ),
    Threshold(
        key="kallsyms-implausible-base-candidates",
        test="tests/unit/scanners/test_kallsyms_relative_base_prefilter.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES",
        unit="count",
        gates="Implausible `num_syms` candidates the backward sweep tries.",
        reason_kind="measured",
        reason=(
            "On a 7.0 self-relative table the right candidate was found at rank 12; 256 leaves "
            "about 20x headroom."
        ),
    ),
    Threshold(
        key="kallsyms-max-name-len",
        test="tests/unit/scanners/test_kallsyms_name_decode.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MAX_KALLSYMS_NAME_LEN",
        unit="bytes",
        gates="Longest `kallsyms_names` entry accepted.",
        reason_kind="kernel",
        reason=(
            "`KSYM_NAME_LEN` is 512 from 6.1 (128 before). Zero margin: raise it alongside the "
            "kernel."
        ),
        kernel_link=_k("KSYM_NAME_LEN", "include/linux/kallsyms.h", 18),
    ),
    Threshold(
        key="kallsyms-max-uleb128-shift",
        test="tests/unit/scanners/test_kallsyms_name_decode.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MAX_ULEB128_SHIFT",
        unit="bits",
        gates="Largest shift at which a name-length continuation byte is consumed.",
        reason_kind="code",
        reason=(
            "A real entry needs at most two length bytes; the bound stops a run of 0xFF bytes from"
            " growing a bignum."
        ),
    ),
    Threshold(
        key="kallsyms-early-exit-confidence",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=0.6,
        where="scanners/kallsyms_scanner.py:1369",
        unit="ratio",
        gates="Confidence a kernel-sized table needs to end the search early.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too low: a weak candidate inside a banner radius suppresses the wider "
            "search. Too high: every run pays for the full fallback search."
        ),
    ),
    Threshold(
        key="kallsyms-names-min-known-first",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=2,
        where="scanners/kallsyms_scanner.py:3148",
        unit="count",
        gates="Known symbol names a names start must decode in the first scan range.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a correct names start with few recognisable names is skipped. "
            "Too low: a misaligned start that decodes noise is accepted."
        ),
    ),
    Threshold(
        key="kallsyms-names-min-known-retry",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=3,
        where="scanners/kallsyms_scanner.py:3148",
        unit="count",
        gates="Known symbol names a names start must decode on the unconstrained retry.",
        reason_kind="heuristic",
        reason="The code asks for stricter validation on the retry; the value is not derived.",
        breaks_if=(
            "Too high: a correct table found only by the retry is skipped. Too low: "
            "the wider retry accepts noise."
        ),
    ),
    Threshold(
        key="kallsyms-decode-fraction",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=0.9,
        where="scanners/kallsyms_scanner.py:3154",
        unit="ratio",
        gates="Share of `num_syms` a table must decode before it is used.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a table with damaged pages is discarded. Too low: a wrong "
            "`num_syms` with a partial decode is accepted."
        ),
    ),
    Threshold(
        key="config-num-syms-min",
        test="tests/unit/core/test_config.py",
        group=KALLSYMS,
        module=_CONFIG,
        attr="PakunodaConfig.kallsyms_num_syms_min",
        unit="count",
        gates="Lower bound of the plausible `kallsyms_num_syms` range.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: small kernels are rejected. Too low: small integers pass as `num_syms`."
        ),
    ),
    Threshold(
        key="config-num-syms-max",
        test="tests/unit/core/test_config.py",
        group=KALLSYMS,
        module=_CONFIG,
        attr="PakunodaConfig.kallsyms_num_syms_max",
        unit="count",
        gates="Upper bound of the plausible `kallsyms_num_syms` range.",
        reason_kind="heuristic",
        reason=(
            "Not derived in the code. The most text symbols seen in a System.map is 128,752 on "
            "x86_64."
        ),
        measurement="text_symbol_count",
        breaks_if=(
            "Too low: a very large kernel is rejected. Too high: large garbage words pass as "
            "`num_syms`."
        ),
    ),
    Threshold(
        key="config-max-scan-results",
        test="tests/unit/scanners/test_btf_scanner.py",
        group=KALLSYMS,
        module=_CONFIG,
        attr="PakunodaConfig.max_scan_results_per_scanner",
        unit="count",
        gates="Cap on candidate offsets one scanner returns.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: the real candidate is cut off behind decoys. Too large: more candidates "
            "are validated."
        ),
    ),
    Threshold(
        key="kallsyms-token-step-max",
        test="tests/unit/scanners/test_kallsyms_long_tokens.py",
        group=KALLSYMS,
        module=_CONSTANTS,
        attr="KALLSYMS_TOKEN_STEP_MAX",
        unit="bytes",
        gates="Widest step between consecutive `kallsyms_token_index` entries.",
        reason_kind="code",
        reason=(
            "The token table is written back to back, so a token of length L occupies L + 1 "
            "bytes; the step is `KALLSYMS_MAX_TOKEN_LEN + 1`."
        ),
    ),
    Threshold(
        key="token-index-sweep-entries",
        test="tests/unit/arch/test_orientation.py",
        group=KALLSYMS,
        module=_ORIENTATION,
        attr="_MAX_SWEEP_ENTRIES",
        unit="count",
        gates=(
            "`u16` entries past `values[0]` the whole-image `token_index` sweep pattern constrains."
        ),
        reason_kind="code",
        reason=(
            "Entry k is bounded by k times the widest token step, so `0xFF // step` is the last "
            "entry whose high byte is pinned to zero; past it a low-byte class would reject real "
            "tables."
        ),
    ),
    Threshold(
        key="kallsyms-candidate-tile",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_CANDIDATE_TILE_BYTES",
        unit="bytes",
        gates="Granularity of the slow path's candidate pre-filter.",
        reason_kind="code",
        reason=(
            "Any value at or above the widest token table works; 4 KiB is the smallest that is "
            "also a page, so tile boundaries align with the zero-page runs the filter skips."
        ),
    ),
    Threshold(
        key="kallsyms-slow-path-chunk",
        test="tests/unit/scanners/test_kallsyms_scanner.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_SLOW_PATH_CHUNK_BYTES",
        unit="bytes",
        gates="Chunk the slow forward token-table parse reads at once.",
        reason_kind="heuristic",
        reason=(
            "The code only requires the advance (chunk minus the 8 KiB overlap) to be positive; "
            "the size itself is not derived."
        ),
        breaks_if=(
            "Too small: the fixed overlap is re-read for a larger share of each chunk. Too large: "
            "more memory per read and a coarser deadline check."
        ),
    ),
    *(
        Threshold(
            key=key,
            test="tests/unit/scanners/test_kallsyms_relative_base_prefilter.py",
            group=KALLSYMS,
            module=_KALLSYMS_SCANNER,
            attr="_NAMES_START_CANDIDATES",
            index=step,
            unit="bytes",
            gates=gates,
            reason_kind="kernel",
            reason=reason,
            kernel_link=_k("ALGN", "scripts/kallsyms.c", line),
        )
        for step, key, gates, reason, line in (
            (
                0,
                "kallsyms-names-start-wide",
                "Offset from `kallsyms_num_syms` at which `kallsyms_names` is tried first.",
                "`scripts/kallsyms.c` emits `.balign 8` before each label on 64-bit builds.",
                362,
            ),
            (
                1,
                "kallsyms-names-start-narrow",
                "Offset from `kallsyms_num_syms` at which `kallsyms_names` is tried second.",
                (
                    "The count is a `u32`; `scripts/kallsyms.c` emits `.balign 4` on 32-bit "
                    "builds, and Linux 7.0 x86_64 also places the names at +4."
                ),
                365,
            ),
        )
    ),
    Threshold(
        key="kallsyms-confidence-base",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=0.5,
        where="scanners/kallsyms_scanner.py:1652",
        unit="ratio",
        gates=(
            "Starting confidence of a decoded kallsyms table; each Volatility-required symbol "
            "found adds 0.05, up to 0.4, and the result is capped at 0.95."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code. Base plus the 0.4 bonus cap reaches only 0.9.",
        breaks_if=(
            "The value only orders tables against each other and against other scanners' "
            "confidences; a different base shifts which consumers treat a table as strong "
            "evidence."
        ),
    ),
    Threshold(
        key="kallsyms-marker-gap",
        test="tests/unit/scanners/test_kallsyms_scanner.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=64,
        where="scanners/kallsyms_scanner.py:2146",
        unit="bytes",
        gates=(
            "Exclusive bound on the gap between the end of `kallsyms_markers` and the token table."
        ),
        reason_kind="heuristic",
        reason=(
            "The code says markers sit adjacent to the token table on over 90 % of kernels; the "
            "bound is not derived."
        ),
        breaks_if=(
            "Too small: padding wider than the window sends a real table to the slower "
            "anywhere-search. Too large: more gap positions, each a backward walk, per candidate."
        ),
    ),
    Threshold(
        key="kallsyms-marker-min-run",
        test="tests/unit/scanners/test_kallsyms_scanner.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=50,
        where="scanners/kallsyms_scanner.py:2151",
        unit="count",
        gates=(
            "Fewest entries a `kallsyms_markers` run needs to count (adjacent phase; the "
            "anywhere phase uses the same value)."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a kernel with under 50 x 256 symbols has no qualifying run. Too low: short "
            "increasing runs in unrelated data pass as markers."
        ),
    ),
    Threshold(
        key="kallsyms-num-syms-floor",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=1000,
        where="scanners/kallsyms_scanner.py:2457",
        unit="count",
        gates="Floor on the `kallsyms_num_syms` value read near the markers-estimated names start.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a small kernel's real count is rejected. Too low: small integers near the "
            "estimate pass as the count when markers are few."
        ),
    ),
    Threshold(
        key="kallsyms-prefix-decode",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=1000,
        where="scanners/kallsyms_scanner.py:2597",
        unit="count",
        gates="Names expanded from a candidate names start to score it.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: too few known names are decoded to tell a correct start from a misaligned "
            "one. Too large: each candidate costs more decoding."
        ),
    ),
    Threshold(
        key="kallsyms-num-syms-margin-divisor",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=10,
        where="scanners/kallsyms_scanner.py:2992",
        unit="count",
        gates=(
            "Divisor of the markers-estimated symbol count that sets the narrow `num_syms` range "
            "(plus or minus 10 %)."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too large (narrower range): a count outside it falls through to the full configured "
            "range, which is slower. Too small: the narrow range admits more false counts."
        ),
    ),
    Threshold(
        key="kallsyms-num-syms-margin-floor",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=512,
        where="scanners/kallsyms_scanner.py:2992",
        unit="count",
        gates="Smallest half-width of the narrow `num_syms` range.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a small kernel's range misses the true count. Too large: the narrow "
            "range stops being narrow."
        ),
    ),
    Threshold(
        key="kallsyms-mid-sample",
        test="tests/unit/scanners/test_kallsyms_backward_address_table.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=32,
        where="scanners/kallsyms_scanner.py:4418",
        unit="count",
        gates="Entries in the mid-array sample used to check an address table's format.",
        reason_kind="heuristic",
        reason=(
            "The sample is centred because on x86_64 `ABSOLUTE_PERCPU` the head holds per-CPU "
            "offsets; its size is not derived."
        ),
        breaks_if=(
            "Too small: a few odd entries decide the format. Too large: more reads per check, "
            "and the window can reach the per-CPU head on small tables."
        ),
    ),
    Threshold(
        key="kallsyms-in-kernel-quarters",
        test="tests/unit/scanners/test_kallsyms_relative_base_prefilter.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=3,
        where="scanners/kallsyms_scanner.py:4441",
        unit="count",
        gates=(
            "Quarters of the mid-array sample that must resolve into kernel VA space for an "
            "inferred `relative_base` (3 of 4)."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a correct base on a table with some out-of-range entries is refused. Too "
            "low: a wrong base that lands part of the sample in kernel space is kept."
        ),
    ),
    Threshold(
        key="kallsyms-format-quarters",
        test="tests/unit/scanners/test_kallsyms_backward_address_table.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr=None,
        literal=3,
        where="scanners/kallsyms_scanner.py:4468",
        unit="count",
        gates=(
            "Quarters of a sampled window that must satisfy an address-format predicate for the "
            "format to be accepted (3 of 4)."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a table with damaged pages fails its real format. Too low: a neighbouring "
            "format passes on part of the sample."
        ),
    ),
)

# -- KASLR and image window ---------------------------------------------------

_KASLR_ENTRIES = (
    Threshold(
        key="kaslr-alignment-x86-64",
        test="tests/unit/arch/test_arch.py",
        group=KASLR,
        module=_REGISTRY,
        attr="X86_64.kaslr_alignment",
        unit="bytes",
        gates="Granularity an x86_64 KASLR slide must be a multiple of.",
        reason_kind="kernel",
        reason="The default `CONFIG_PHYSICAL_ALIGN` on x86 is 0x200000.",
        kernel_link=_PHYSICAL_ALIGN,
    ),
    Threshold(
        key="kaslr-alignment-x86-32",
        test="tests/unit/arch/test_x86_32.py",
        group=KASLR,
        module=_REGISTRY,
        attr="X86_32.kaslr_alignment",
        unit="bytes",
        gates="Granularity an i386 KASLR slide must be a multiple of.",
        reason_kind="kernel",
        reason=(
            "The x86 default of `PHYSICAL_ALIGN` in `arch/x86/Kconfig`. The two link bases are "
            "0x00F00000 apart, so 2 MiB picks the right one; a finer slide is rejected."
        ),
        kernel_link=_PHYSICAL_ALIGN,
    ),
    Threshold(
        key="kaslr-alignment-arm64",
        test="tests/unit/arch/test_arch.py",
        group=KASLR,
        module=_REGISTRY,
        attr="AARCH64.kaslr_alignment",
        unit="bytes",
        gates="Granularity an arm64 KASLR slide must be a multiple of.",
        reason_kind="kernel",
        reason=(
            "arm64 randomises the kernel VA at `SEGMENT_ALIGN`, 64 KiB for 4 KiB and 16 KiB pages."
        ),
        kernel_link=_k("SEGMENT_ALIGN", "arch/arm64/include/asm/memory.h", 163),
    ),
    Threshold(
        key="x86-64-text-window-low",
        test="tests/unit/arch/test_arch.py",
        group=KASLR,
        module=_REGISTRY,
        attr="X86_64.kernel_text_vaddr_range",
        index=0,
        unit="VA",
        gates="Floor of the x86_64 kernel text window.",
        reason_kind="kernel",
        reason="Kernel text is linked at `__START_KERNEL_map`.",
        kernel_link=_k("__START_KERNEL_map", "arch/x86/include/asm/page_64_types.h", 50),
    ),
    Threshold(
        key="x86-64-text-window-high",
        test="tests/unit/arch/test_arch.py",
        group=KASLR,
        module=_REGISTRY,
        attr="X86_64.kernel_text_vaddr_range",
        index=1,
        unit="VA",
        gates="Exclusive end of the x86_64 kernel text window.",
        reason_kind="kernel",
        reason="`__START_KERNEL_map` plus the 1 GiB `KERNEL_IMAGE_SIZE` of a KASLR build.",
        kernel_link=_k("KERNEL_IMAGE_SIZE", "arch/x86/include/asm/page_64_types.h", 96),
    ),
    Threshold(
        key="x86-64-modules-low",
        group=KASLR,
        module=_X86_64,
        attr="_X86_64_MODULES_VA_RANGE",
        index=0,
        unit="VA",
        gates="Floor of the x86_64 module region.",
        reason_kind="kernel",
        reason=(
            "`MODULES_VADDR = __START_KERNEL_map + KERNEL_IMAGE_SIZE`; the floor uses the "
            "512 MiB non-KASLR size so it admits both."
        ),
        kernel_link=_k("KERNEL_IMAGE_SIZE", "arch/x86/include/asm/page_64_types.h", 98),
    ),
    Threshold(
        key="x86-64-modules-high",
        group=KASLR,
        module=_X86_64,
        attr="_X86_64_MODULES_VA_RANGE",
        index=1,
        unit="VA",
        gates="Inclusive end of the x86_64 module region.",
        reason_kind="kernel",
        reason="`MODULES_END` is 0xffffffffff000000.",
        kernel_link=_k("MODULES_END", "arch/x86/include/asm/pgtable_64_types.h", 197),
    ),
    Threshold(
        key="x86-64-max-text-span",
        group=KASLR,
        module=_X86_64,
        attr="_X86_64_MAX_KERNEL_TEXT_SPAN",
        unit="bytes",
        gates="Largest `_etext - _stext` the page-table text extent accepts on x86_64.",
        reason_kind="measured",
        reason=(
            "Twice the largest x86_64 `.text` seen (16-32 MiB), so a walk that ran into modules "
            "stays visibly out of range."
        ),
    ),
    Threshold(
        key="arm64-max-text-span",
        group=KASLR,
        module=_AARCH64,
        attr="_AARCH64_MAX_KERNEL_TEXT_SPAN",
        unit="bytes",
        gates="Largest `_etext - _stext` the page-table text extent accepts on arm64.",
        reason_kind="measured",
        reason="Twice the largest kernel `.text` seen, as on x86_64.",
    ),
    Threshold(
        key="arm64-image-reach",
        test="tests/unit/arch/test_arch.py",
        group=KASLR,
        module=_AARCH64,
        attr="_AARCH64_IMAGE_REACH",
        unit="bytes",
        gates="How far above `KIMAGE_VADDR` the arm64 kernel image is taken to reach.",
        reason_kind="measured",
        reason=(
            "The largest image seen ends 59.4 MiB above its base (6.8.5-301.fc40.aarch64) and the "
            "lowest real module allocation sits about 385 MiB above. Too low stops image addresses"
            " translating; too high lets a vmalloc address take the image delta."
        ),
        measurement="image_span",
        measurement_arch="arm64",
    ),
    Threshold(
        key="x86-32-image-reach",
        group=KASLR,
        module=_X86_32,
        attr="_X86_32_KERNEL_IMAGE_REACH",
        unit="bytes",
        gates="How far above a published i386 image base the image is taken to reach.",
        reason_kind="measured",
        reason=(
            "About 1.9x the largest `_end - _text` seen (17.2 MiB, 6.1.0-50-686-pae) and far below"
            " module space."
        ),
        measurement="image_span",
        measurement_arch="x86_32",
    ),
    Threshold(
        key="x86-32-kaslr-reach",
        group=KASLR,
        module=_X86_32,
        attr="_X86_32_KASLR_REACH",
        unit="bytes",
        gates="Extra reach above the i386 link base to cover KASLR slides.",
        reason_kind="measured",
        reason=(
            "The largest slide seen is 128 MiB; 160 MiB adds two 16 MiB slots and, with "
            "the image reach, still ends below the lowest vmalloc base seen."
        ),
    ),
    Threshold(
        key="x86-32-lowmem-ceiling",
        group=KASLR,
        module=_X86_32,
        attr="_X86_32_LOWMEM_CEILING",
        unit="VA",
        gates="Exclusive end of the published i386 linear-map window.",
        reason_kind="measured",
        reason=(
            "The lowest `high_memory` seen across the corpus; the real value is a machine constant."
        ),
    ),
    Threshold(
        key="kaslr-promotion-overlap",
        test="tests/unit/test_pipeline_link_frame_promotion.py",
        group=KASLR,
        module="pakunoda.pipeline_stages.kaslr",
        attr="_MIN_PROMOTION_OVERLAP",
        unit="count",
        gates=(
            "Symbols a vmcoreinfo note must share with kallsyms before its `KERNELOFFSET` is "
            "promoted."
        ),
        reason_kind="code",
        reason=(
            "With one shared symbol the agreement check cannot fail; two is the smallest set in "
            "which deltas can disagree."
        ),
    ),
    Threshold(
        key="x86-64-default-stext",
        test="tests/unit/arch/test_arch.py",
        group=KASLR,
        module=_REGISTRY,
        attr="X86_64.default_stext",
        unit="VA",
        gates="`_stext` of an x86_64 kernel without KASLR; the slide is read against it.",
        reason_kind="kernel",
        reason=(
            "`__START_KERNEL_map` plus the default `CONFIG_PHYSICAL_START` of 0x1000000, which the "
            "code says all major distributions keep."
        ),
        kernel_link=_k("PHYSICAL_START", "arch/x86/Kconfig", 2096),
    ),
    Threshold(
        key="arm64-default-stext",
        test="tests/unit/arch/test_arch.py",
        group=KASLR,
        module=_REGISTRY,
        attr="AARCH64.default_stext",
        unit="VA",
        gates="`_stext` of an arm64 kernel without KASLR, for `VA_BITS=48` after 6.6.",
        reason_kind="kernel",
        reason=(
            "`KIMAGE_VADDR` (`MODULES_END`, with the 2 GiB `MODULES_VSIZE`) plus the 64 KiB "
            "`_text`-to-`_stext` offset. The code calls it the most common layout; other widths "
            "and releases link elsewhere."
        ),
        kernel_link=_k("KIMAGE_VADDR", "arch/arm64/include/asm/memory.h", 46),
    ),
    Threshold(
        key="arm64-text-offset",
        test="tests/unit/arch/test_kimage_candidates.py",
        group=KASLR,
        module=_REGISTRY,
        attr="AARCH64._TEXT_OFFSET",
        unit="bytes",
        gates="Offset subtracted from `_stext` to recover `_text` when `_text` is absent.",
        reason_kind="kernel",
        reason=(
            "`.head.text` opens at `_text` and `.text`, where `_stext` sits, is aligned to "
            "`SEGMENT_ALIGN` (64 KiB)."
        ),
        kernel_link=_k("_stext", "arch/arm64/kernel/vmlinux.lds.S", 174),
    ),
    Threshold(
        key="x86-32-legacy-link-base",
        test="tests/unit/arch/test_x86_32.py",
        group=KASLR,
        module=_X86_32,
        attr="_X86_32_LEGACY_LINK_BASE",
        unit="VA",
        gates="Older of the two i386 `_text` link bases the scanner tries.",
        reason_kind="measured",
        reason=(
            "`PAGE_OFFSET` plus the old 1 MiB `CONFIG_PHYSICAL_START` default; 2.6.26 links "
            "`_text` there. The current kernel source no longer shows that default."
        ),
    ),
    Threshold(
        key="x86-32-modern-link-base",
        test="tests/unit/arch/test_x86_32.py",
        group=KASLR,
        module=_X86_32,
        attr="_X86_32_MODERN_LINK_BASE",
        unit="VA",
        gates="Current i386 `_text` link base, the only one offered from 4.19 on.",
        reason_kind="kernel",
        reason="`PAGE_OFFSET` (0xC0000000) plus the 16 MiB default `CONFIG_PHYSICAL_START`.",
        kernel_link=_k("PHYSICAL_START", "arch/x86/Kconfig", 2096),
    ),
    Threshold(
        key="percpu-frame-min-evidence",
        test="tests/unit/core/test_percpu_frame.py",
        group=KASLR,
        module="pakunoda.core.percpu_frame",
        attr="MIN_EVIDENCE",
        unit="count",
        gates="Independent pieces of evidence a per-CPU section base needs before it is used.",
        reason_kind="heuristic",
        reason=(
            "Two, so a single witness (one name collision between a BTF variable and an unrelated "
            "kernel symbol) can never set the frame on its own."
        ),
        breaks_if=(
            "Too small (1): one name collision sets the per-CPU frame. Too large: a kernel with "
            "few per-CPU witnesses gets no frame and the section is refused."
        ),
    ),
    Threshold(
        key="datasec-min-agreeing-anchors",
        test="tests/unit/core/test_datasec_globals.py",
        group=KASLR,
        module="pakunoda.core.datasec_globals",
        attr="MIN_AGREEING_ANCHORS",
        unit="count",
        gates=(
            "Distinct kallsyms anchors that must propose the same base before a BTF DATASEC "
            "section's variables are placed; any disagreement refuses the section."
        ),
        reason_kind="heuristic",
        reason=(
            "One anchor is always consistent with itself; two independent anchors agreeing to the "
            "byte is the smallest coincidence that means something (module comment)."
        ),
        breaks_if=(
            "Too small (1): one name collision places every variable of the section. Too large: a "
            "section with few named globals in kallsyms is refused."
        ),
    ),
    Threshold(
        key="aarch64-image-header-size-offset",
        group=KASLR,
        module="pakunoda.arch.aarch64",
        attr="_IMAGE_HEADER_SIZE_OFFSET",
        unit="bytes",
        gates="Offset of `image_size` (`_end - _text`) in the arm64 Image header.",
        reason_kind="kernel",
        reason="Fixed by `struct arm64_image_header`, the boot protocol's Image header.",
        kernel_link=KernelLink("image_size", "arch/arm64/include/asm/image.h", 48),
    ),
    Threshold(
        key="aarch64-image-header-magic-offset",
        group=KASLR,
        module="pakunoda.arch.aarch64",
        attr="_IMAGE_HEADER_MAGIC_OFFSET",
        unit="bytes",
        gates="Offset of the `ARM\\x64` magic word in the arm64 Image header.",
        reason_kind="kernel",
        reason="Fixed by `struct arm64_image_header`, the boot protocol's Image header.",
        kernel_link=KernelLink("magic", "arch/arm64/include/asm/image.h", 53),
    ),
)

# -- init_task ----------------------------------------------------------------

_INIT_TASK_ENTRIES = (
    Threshold(
        key="stext-to-init-task",
        test="tests/unit/test_pipeline_validate_init_task.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="MAX_STEXT_TO_INIT_TASK",
        unit="bytes",
        gates="Largest plausible distance from `_stext` to `init_task`.",
        reason_kind="measured",
        reason=(
            "2.5 times the largest gap measured across the ground-truth profiles (51.2 MiB, "
            "arm64 6.8); it separates the running kernel from a second, never-booted copy of "
            "the image."
        ),
        measurement="stext_to_init_task",
    ),
    Threshold(
        key="max-task-struct-size",
        test="tests/unit/test_init_task_self_reference.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="MAX_TASK_STRUCT_SIZE",
        unit="bytes",
        gates=(
            "Upper bound on `task_struct` size when matching self-pointers and windows to a base."
        ),
        reason_kind="measured",
        reason=(
            "The largest `task_struct` in the corpus is 14,016 bytes (x86_64 6.14), so the size "
            "headroom is 2 %; the positions it bounds precede `thread`, which `sched.h` requires "
            "to be last on x86, and sit kilobytes below it."
        ),
        measurement="task_struct_size",
    ),
    Threshold(
        key="validator-backward-span",
        test="tests/unit/test_gap_safe_clipping.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="VALIDATOR_BACKWARD_SPAN",
        unit="bytes",
        gates="How far before a `task_struct` base a validated candidate may lie.",
        reason_kind="code",
        reason=(
            "The validator only looks this far back from `comm`, so as an admissibility bound it "
            "can never reject a true candidate."
        ),
    ),
    Threshold(
        key="min-validator-backward-span",
        test="tests/unit/test_init_task_donor_layout.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="MIN_VALIDATOR_BACKWARD_SPAN",
        unit="bytes",
        gates="Smallest backward window from `comm` the validator will read.",
        reason_kind="heuristic",
        reason="Shared notion of too short to hold a `pid`; the value is not derived.",
        breaks_if=(
            "Too large: a donor stating a small `task_struct` cannot narrow the window. "
            "Too small: a window that cannot hold `pid` is read and never matches."
        ),
    ),
    Threshold(
        key="comm-to-pid-min",
        test="tests/unit/test_init_task_donor_layout.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="COMM_TO_PID_DISTANCE_RANGE",
        index=0,
        unit="bytes",
        gates="Low end of the typical `offsetof(comm) - offsetof(pid)` (logged, not a gate).",
        reason_kind="measured",
        reason="Across the ground-truth corpus; the low end comes from i386.",
    ),
    Threshold(
        key="comm-to-pid-max",
        test="tests/unit/test_init_task_donor_layout.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="COMM_TO_PID_DISTANCE_RANGE",
        index=1,
        unit="bytes",
        gates="High end of the typical `offsetof(comm) - offsetof(pid)` (logged, not a gate).",
        reason_kind="measured",
        reason="Across the ground-truth corpus.",
    ),
    Threshold(
        key="sweep-backward-span",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="_SWEEP_BACKWARD_SPAN",
        unit="bytes",
        gates="How far below the validated candidate the self-pointer sweep reaches.",
        reason_kind="measured",
        reason=(
            "Covers `offsetof(task_struct, pid)`; the largest offset seen leaves about 1.5x "
            "headroom."
        ),
    ),
    Threshold(
        key="sweep-forward-span",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="_SWEEP_FORWARD_SPAN",
        unit="bytes",
        gates="How far past `comm` the self-pointer sweep runs.",
        reason_kind="heuristic",
        reason=(
            "Covers the late-struct `list_head` fields Stage A votes on; inherited, not calibrated."
        ),
        breaks_if=(
            "Too small: the late `list_head` fields fall outside and Stage A has fewer "
            "votes. Too large: the next object's self-pointers vote too."
        ),
    ),
    Threshold(
        key="max-sweep-window",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="_MAX_SWEEP_WINDOW",
        unit="bytes",
        gates="Sanity ceiling on the whole sweep window for callers other than the main path.",
        reason_kind="heuristic",
        reason="Inherited slack, not a derivation.",
        breaks_if=(
            "Too small: a legitimate caller's window is refused. Too large: a bad "
            "caller reads a wide span before it is refused."
        ),
    ),
    Threshold(
        key="self-base-search-backward",
        test="tests/unit/test_init_task_self_reference.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_SEARCH_BACKWARD",
        unit="bytes",
        gates="How far below a `swapper/0` hit the struct base is searched.",
        reason_kind="measured",
        reason="`comm` sits 1.2-3.2 KB into `task_struct` on the corpus kernels.",
    ),
    Threshold(
        key="self-base-search-forward",
        test="tests/unit/test_init_task_self_reference.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_SEARCH_FORWARD",
        unit="bytes",
        gates="Nearest a candidate base may sit to the `comm` hit.",
        reason_kind="code",
        reason="`comm` is never inside the first cache line of `task_struct`.",
    ),
    Threshold(
        key="self-base-size-bound",
        test="tests/unit/test_init_task_self_reference.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_SIZE_BOUND",
        unit="bytes",
        gates="Distance within which a pointer to a candidate base counts as inside the struct.",
        reason_kind="code",
        reason="`MAX_TASK_STRUCT_SIZE` rounded up to 16 KiB.",
        measurement="task_struct_size",
    ),
    Threshold(
        key="self-base-external-span",
        test="tests/unit/test_init_task_self_reference.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_EXTERNAL_SPAN",
        unit="bytes",
        gates=(
            "Half-width of the window scanned for pointers to a candidate base from outside the "
            "struct."
        ),
        reason_kind="heuristic",
        reason="Children of PID 0 hold `real_parent == &init_task`; the width is not derived.",
        breaks_if=(
            "Too small: no child of PID 0 is in reach and the running copy finds no "
            "external reference. Too large: costs a wider read per candidate."
        ),
    ),
    Threshold(
        key="self-base-min-span",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="_SELF_BASE_MIN_SPAN",
        unit="bytes",
        gates="Smallest external window kept when a read crosses a physical-range boundary.",
        reason_kind="heuristic",
        reason="Below this the struct itself may not fit; the value is not derived.",
        breaks_if=(
            "Too large: the window is not narrowed and the read fails at the boundary. Too small: "
            "the struct may not fit."
        ),
    ),
    Threshold(
        key="self-base-min-self-pointers",
        test="tests/unit/test_init_task_self_reference.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_MIN_SELF_POINTERS",
        unit="count",
        gates="Self-pointers a base needs when nothing else places it.",
        reason_kind="measured",
        reason=(
            "`real_parent`, `parent` and `group_leader` all hold `&init_task`; the true base "
            "scores 3 and others at most 2."
        ),
    ),
    Threshold(
        key="self-base-min-readback-pointers",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_MIN_READBACK_POINTERS",
        unit="count",
        gates="Self-pointers a base needs when a symbol or the page tables already place it.",
        reason_kind="code",
        reason=(
            "That evidence pins the base, so the count only has to show a task head (two empty "
            "`list_head`s)."
        ),
    ),
    Threshold(
        key="self-base-min-external-refs",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_MIN_EXTERNAL_REFS",
        unit="count",
        gates="References from outside the struct a verdict needs.",
        reason_kind="code",
        reason="A copy nobody points at is a never-booted image, not the running one.",
    ),
    Threshold(
        key="init-task-comm-hits",
        test="tests/unit/test_probes_init_task_decision.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="DEFAULT_MAX_HITS",
        unit="count",
        gates="`comm` hits scored by default.",
        reason_kind="heuristic",
        reason="An image can hold several kernel copies; the count is not derived.",
        breaks_if=(
            "Too small: the running copy is behind the cap and never scored. Too large: more "
            "candidates are scored."
        ),
    ),
    Threshold(
        key="bare-swapper-hits",
        test="tests/unit/test_probes_init_task_decision.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="MAX_BARE_COMM_HITS",
        unit="count",
        gates="Bare `swapper` comm hits kept (`swapper/0` hits are never capped).",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: on a 2.6-era kernel, whose idle task is bare `swapper`, the real "
            "hit is dropped behind decoys. Too large: more candidates are scored."
        ),
    ),
    Threshold(
        key="init-task-base-alignment",
        test="tests/unit/test_r251_init_task_characterization.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr=None,
        literal=64,
        where="init_task.py:2237",
        unit="bytes",
        gates=(
            "Alignment an `init_task` base must have; the field vote and the heuristic strategy "
            "apply the same test."
        ),
        reason_kind="kernel",
        reason=(
            "`init_task` is declared `__aligned(L1_CACHE_BYTES)`, 64 bytes on x86_64 and most "
            "arm64 builds. An i386 build with a 32-byte cache line can place it off this grid."
        ),
        kernel_link=_k("init_task", "init/init_task.c", 65),
    ),
    Threshold(
        key="init-task-delta-min-votes",
        test="tests/unit/test_pipeline_validate_init_task.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr=None,
        literal=2,
        where="init_task.py:1461",
        unit="count",
        gates=(
            "Self-pointing list heads that must agree on one page-multiple image delta "
            "before a comm hit yields a delta; fewer moves on to the next hit."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code; the docstring states the rule only.",
        breaks_if=(
            "Too small: one stale or coincidental self-pointing pair would fix the delta on "
            "its own. Too large: a kernel with few empty list heads in the sweep window "
            "yields no delta from the real copy."
        ),
    ),
    Threshold(
        key="init-task-heuristic-floor",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr=None,
        literal=200,
        where="init_task.py:2361",
        unit="bytes",
        gates="Smallest distance below a PID hit the heuristic base search tries.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too large: on a kernel whose `pid` sits near the top of `task_struct` the true base "
            "is never scored. Too small: more bases are scored and a wrong one can win."
        ),
    ),
    Threshold(
        key="init-task-heuristic-reach",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr=None,
        literal=3200,
        where="init_task.py:2361",
        unit="bytes",
        gates=(
            "Exclusive upper end of the distances below a PID hit the heuristic base search tries."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: on a kernel whose `pid` sits deeper in `task_struct` the true base is "
            "never scored. Too large: more bases are scored and a wrong one can win."
        ),
    ),
    Threshold(
        key="swapper-comm-pattern-hits",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr=None,
        literal=256,
        where="init_task.py:1575",
        unit="count",
        gates="Hits kept per `swapper` comm pattern when hit groups are gathered.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: page-cache and log copies of the string fill the cap before the live "
            "`init_task.comm`. Too large: more hits are scored."
        ),
    ),
)

# -- layout leg ---------------------------------------------------------------

_LAYOUT_ENTRIES = (
    Threshold(
        key="task-comm-len",
        test="tests/unit/generators/test_vmcoreinfo_types.py",
        group=LAYOUT,
        module="pakunoda.core.layout_claims",
        attr="TASK_COMM_LEN",
        unit="bytes",
        gates="Size of `task_struct.comm` every solver reads and claims.",
        reason_kind="kernel",
        reason="`TASK_COMM_LEN`, fixed since 2.6.",
        kernel_link=_k("TASK_COMM_LEN", "include/linux/sched.h", 306),
    ),
    Threshold(
        key="layout-window-cap",
        test="tests/unit/recovery/layout/test_sizes.py",
        group=LAYOUT,
        module="pakunoda.core.layout_claims",
        attr="WINDOW_CAP",
        unit="bytes",
        gates=(
            "Widest window scanned past an anchored instance's base when kallsyms has no closer "
            "neighbour."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        measurement="task_struct_size",
        breaks_if=(
            "Too small: members near the end of a large `task_struct` fall outside the "
            "window and are not placed. Too large: the window runs into the next object "
            "and its words can vote."
        ),
    ),
    Threshold(
        key="text-only-data-share",
        test="tests/unit/test_pipeline_layout_leg.py",
        group=LAYOUT,
        module="pakunoda.pipeline_stages.layout_leg",
        attr="TEXT_ONLY_DATA_SHARE",
        unit="ratio",
        gates="Share of data-type letters below which a kallsyms table counts as text-only.",
        reason_kind="measured",
        reason=(
            "`KALLSYMS_ALL=n` tables carry at most one data letter and full tables about half; 1 %"
            " sits two orders below any full table."
        ),
    ),
    Threshold(
        key="derived-chunk-bytes",
        test="tests/unit/recovery/layout/test_derived.py",
        group=LAYOUT,
        module=_DERIVED,
        attr="CHUNK_BYTES",
        unit="bytes",
        gates="Most bytes one image read is asked for, which also caps one decoded function body.",
        reason_kind="code",
        reason=(
            "Tier A's own read bound; a span is read in chunks of this size and stops at the "
            "first short or failed read."
        ),
    ),
    Threshold(
        key="derived-data-scan-cap",
        group=LAYOUT,
        module=_DERIVED,
        attr="DATA_SCAN_CAP",
        unit="bytes",
        gates="How far past `_etext` the data scan for the `init_mm.pgd` word reaches.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: `init_mm` lies beyond the scan and is not derived. Too large: more decoy "
            "pgd words are voted on."
        ),
    ),
    Threshold(
        key="derived-end-code-words",
        group=LAYOUT,
        module=_DERIVED,
        attr="END_CODE_WORDS",
        unit="words",
        gates="Words from the pgd hit that must hold `_etext` (`init_mm.end_code`).",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a build with `end_code` further from `pgd` fails. Too large: a stray "
            "`_etext` word confirms a wrong hit."
        ),
    ),
    Threshold(
        key="derived-max-pgd-words",
        group=LAYOUT,
        module=_DERIVED,
        attr="MAX_PGD_WORDS",
        unit="words",
        gates="Most words an `init_mm` base may sit below `pgd`.",
        reason_kind="heuristic",
        reason="`pgd` is never the first member; the bound is not derived.",
        breaks_if=(
            "Too small: a build with more members before `pgd` is missed. Too large: more "
            "candidate bases compete."
        ),
    ),
    Threshold(
        key="derived-min-votes",
        group=LAYOUT,
        module=_DERIVED,
        attr="MIN_VOTES",
        unit="count",
        gates=(
            "Code references the winning `init_mm` base needs (the runner-up may hold at most "
            "half)."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a kernel with few referencing functions is refused. Too low: a coincidental"
            " base wins."
        ),
    ),
    Threshold(
        key="derived-fdt-reach",
        group=LAYOUT,
        module=_DERIVED,
        attr="FDT_REACH",
        unit="bytes",
        gates="How far `fdtab` may lie past `files_struct`'s start.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: `init_files` is not derived on a build with a larger header. Too large: "
            "unrelated pointers match."
        ),
    ),
    Threshold(
        key="derived-fd-array-reach",
        group=LAYOUT,
        module=_DERIVED,
        attr="FD_ARRAY_REACH",
        unit="bytes",
        gates="How far past `fdt` the `fd` pointer may land (`fdt < fd < fdt + FD_ARRAY_REACH`).",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if="Too small: `init_files` is not derived. Too large: unrelated pointers match.",
    ),
    Threshold(
        key="layout-max-raw-bytes",
        test="tests/unit/recovery/layout/test_reads.py",
        group=LAYOUT,
        module="pakunoda.recovery.layout.reads",
        attr="MAX_RAW_BYTES",
        unit="bytes",
        gates="Most bytes one layout read serves.",
        reason_kind="code",
        reason=(
            "Covers the largest struct or inter-symbol window (`task_struct` is under 16 KiB; the "
            "largest seen is 14,016 bytes on x86_64) and turns a runaway length into a refusal."
        ),
        measurement="task_struct_size",
    ),
    Threshold(
        key="dtb-probe-words",
        test="tests/unit/recovery/layout/test_reads.py",
        group=LAYOUT,
        module="pakunoda.recovery.layout.reads",
        attr="DTB_PROBE_WORDS",
        unit="words",
        gates="Words of `init_mm` the DTB derivation examines.",
        reason_kind="measured",
        reason=(
            "`mm_struct.pgd` sits within the first 128 bytes on every ground-truth build (2.6.26 "
            "to 6.8)."
        ),
    ),
    Threshold(
        key="population-min-tasks",
        test="tests/unit/recovery/layout/test_population.py",
        group=LAYOUT,
        module=_POPULATION,
        attr="MIN_TASKS",
        unit="count",
        gates="Tasks a ring must hold before its invariants mean anything.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a small system's ring is never used. Too low: a short wrong ring satisfies "
            "the invariants by chance."
        ),
    ),
    Threshold(
        key="population-max-tasks",
        test="tests/unit/recovery/layout/test_population.py",
        group=LAYOUT,
        module=_POPULATION,
        attr="MAX_TASKS",
        unit="count",
        gates="Tasks the ring walk follows before it is no task list.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a busy host's real ring is refused. Too large: a non-closing walk runs "
            "longer."
        ),
    ),
    Threshold(
        key="population-epsilon",
        group=LAYOUT,
        module=_POPULATION,
        attr="EPSILON",
        unit="ratio",
        gates="Share of the ring allowed to fail an invariant (tasks caught mid-exit).",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a live capture with exiting tasks is refused. Too large: a wrong offset "
            "survives on most tasks."
        ),
    ),
    Threshold(
        key="pid-max-limit",
        test="tests/unit/recovery/layout/test_population.py",
        group=LAYOUT,
        module=_POPULATION,
        attr="PID_MAX_LIMIT",
        unit="count",
        gates="Ceiling no live PID reaches.",
        reason_kind="kernel",
        reason=(
            "The kernel's `PID_MAX_LIMIT` (`include/linux/threads.h`) on 64-bit builds; 32-bit "
            "builds cap lower."
        ),
        kernel_link=_k("PID_MAX_LIMIT", "include/linux/threads.h", 34),
    ),
    Threshold(
        key="population-cred-window",
        group=LAYOUT,
        module=_POPULATION,
        attr="CRED_WINDOW",
        unit="bytes",
        gates="`struct cred` bytes examined for the eight uid/gid words.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: the uid/gid octet lies outside on a build with a larger header. Too large:"
            " other words imitate the octet."
        ),
    ),
    Threshold(
        key="population-cred-fraction",
        group=LAYOUT,
        module=_POPULATION,
        attr="CRED_CONSISTENT_FRACTION",
        unit="ratio",
        gates="Share of creds on which the uid/gid octet must be self-consistent.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: setuid processes with mixed ids push a correct offset below it. Too low: a "
            "wrong offset passes."
        ),
    ),
    Threshold(
        key="population-slot-window",
        group=LAYOUT,
        module=_POPULATION,
        attr="SLOT_WINDOW_PAST_ANCHORS",
        unit="bytes",
        gates="How far past the last anchored member a candidate slot may lie.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: late members are not placed. Too large: more candidate slots compete and "
            "coincidences grow."
        ),
    ),
    Threshold(
        key="pf-kthread",
        test="tests/unit/recovery/layout/test_population.py",
        group=LAYOUT,
        module=_POPULATION,
        attr="PF_KTHREAD",
        unit="bit mask",
        gates="`task_struct.flags` bit that must be set exactly on the tasks whose `mm` is NULL.",
        reason_kind="kernel",
        reason="The kernel's `PF_KTHREAD` (`include/linux/sched.h`), set on every kernel thread.",
        kernel_link=_k("PF_KTHREAD", "include/linux/sched.h", 1682),
    ),
    Threshold(
        key="pf-wq-worker",
        test="tests/unit/recovery/layout/test_population.py",
        group=LAYOUT,
        module=_POPULATION,
        attr="PF_WQ_WORKER",
        unit="bit mask",
        gates="`task_struct.flags` bit a `kworker/` carries and only a kernel thread may carry.",
        reason_kind="kernel",
        reason="The kernel's `PF_WQ_WORKER` (`include/linux/sched.h`), set on workqueue workers.",
        kernel_link=_k("PF_WQ_WORKER", "include/linux/sched.h", 1665),
    ),
    Threshold(
        key="pf-suspend-task",
        test="tests/unit/recovery/layout/test_population.py",
        group=LAYOUT,
        module=_POPULATION,
        attr="PF_SUSPEND_TASK",
        unit="bit mask",
        gates=(
            "Top `task_struct.flags` bit, set on at most one task, so a candidate word must keep "
            "it clear."
        ),
        reason_kind="kernel",
        reason=(
            "The kernel's `PF_SUSPEND_TASK` (`include/linux/sched.h`), set only on the task that "
            "called `freeze_processes()`."
        ),
        kernel_link=_k("PF_SUSPEND_TASK", "include/linux/sched.h", 1693),
    ),
    Threshold(
        key="accessor-min-score",
        test="tests/unit/recovery/layout/test_accessor_align.py",
        group=LAYOUT,
        module=_ACCESSOR_ALIGN,
        attr="MIN_SCORE",
        unit="ratio",
        gates="Fraction of a model variant's labels an accessor alignment must match.",
        reason_kind="heuristic",
        reason=(
            "The code calls it provisional, not yet re-pinned from a leave-one-kernel-out "
            "evaluation."
        ),
        breaks_if=(
            "Too high: functions that changed shape are refused and members go unplaced. Too low: "
            "a wrong alignment names offsets."
        ),
    ),
    Threshold(
        key="accessor-min-tau",
        test="tests/unit/recovery/layout/test_accessor_align.py",
        group=LAYOUT,
        module=_ACCESSOR_ALIGN,
        attr="MIN_TAU",
        unit="ratio",
        gates="Instruction-order rank correlation an accessor alignment must reach.",
        reason_kind="heuristic",
        reason=(
            "The code calls it provisional, not yet re-pinned from a leave-one-kernel-out "
            "evaluation."
        ),
        breaks_if=(
            "Too high: reordered compiler output is refused. Too low: an out-of-order match names "
            "offsets."
        ),
    ),
    Threshold(
        key="accessor-min-pairs",
        group=LAYOUT,
        module=_ACCESSOR_ALIGN,
        attr="MIN_PAIRS",
        unit="count",
        gates="Matched pairs an accepted accessor alignment needs.",
        reason_kind="code",
        reason="The rank correlation is undefined below two pairs.",
    ),
    Threshold(
        key="accessor-corroborating-anchors",
        group=LAYOUT,
        module="pakunoda.recovery.layout.accessors",
        attr="MIN_CORROBORATING_ANCHORS",
        unit="count",
        gates=(
            "Anchor-pinned members a lone function must reproduce for its refusal to report "
            "corroboration (information only)."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if="Only changes what a refusal message reports; no claim depends on it.",
    ),
    Threshold(
        key="data-ref-sweep-bytes",
        test="tests/unit/arch/test_decode_aarch64_sweep.py",
        group=LAYOUT,
        module="pakunoda.arch.data_refs",
        attr="MAX_SWEEP_BYTES",
        unit="bytes",
        gates="How far a whole-body data-reference sweep reads into a function.",
        reason_kind="code",
        reason=(
            "One page, so a caller that does not know the body length can read a single fixed span."
        ),
    ),
    Threshold(
        key="decoder-function-bytes-x86-64",
        test="tests/unit/arch/test_decode_x86_64.py",
        group=LAYOUT,
        module="pakunoda.arch.decode_x86_64",
        attr="MAX_FUNCTION_BYTES",
        unit="bytes",
        gates="How far the x86_64 decoder looks into a function body.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: an access late in a long function is not seen. Too large: decoding runs on"
            " into the next function."
        ),
    ),
    Threshold(
        key="decoder-function-bytes-arm64",
        test="tests/unit/arch/test_decode_aarch64.py",
        group=LAYOUT,
        module="pakunoda.arch.decode_aarch64",
        attr="MAX_FUNCTION_BYTES",
        unit="bytes",
        gates="How far the arm64 decoder looks into a function body.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: an access late in a long function is not seen. Too large: decoding runs on"
            " into the next function."
        ),
    ),
)

# -- function-pointer tables --------------------------------------------------

_TABLE_ENTRIES = (
    Threshold(
        key="table-search-span",
        test="tests/unit/recovery/synthetic_sys_call_table.py",
        group=TABLES,
        module=_FINGERPRINTS,
        attr="TABLE_SEARCH_SPAN",
        unit="bytes",
        gates="How far past `_etext` the function-pointer-table anchor search reaches.",
        reason_kind="measured",
        reason=(
            "The tables live in `.rodata` after `.text`; 32 MiB is far more than the largest "
            "distance seen (3.3 MiB, 6.8.5-301.fc40.aarch64)."
        ),
        measurement="etext_to_socket_file_ops",
    ),
    Threshold(
        key="table-anchor-hits",
        test="tests/unit/recovery/test_fingerprints.py",
        group=TABLES,
        module=_FINGERPRINTS,
        attr="_MAX_ANCHOR_HITS",
        unit="count",
        gates=(
            "Anchor hits past which the table search is inconclusive and the next anchor is tried."
        ),
        reason_kind="heuristic",
        reason=(
            "Past it the anchor is not the rare value the method assumes; the count is not derived."
        ),
        breaks_if=(
            "Too small: a common anchor is abandoned before the real table. Too large: more "
            "candidates are scored."
        ),
    ),
    Threshold(
        key="table-min-agreeing",
        test="tests/unit/recovery/test_fingerprints.py",
        group=TABLES,
        module=_FINGERPRINTS,
        attr="TableSignature.min_agreeing",
        unit="count",
        gates="Members (anchor included) a table candidate must match by default.",
        reason_kind="heuristic",
        reason=(
            "Six asks for five corroborating members beyond the anchor; the count is not derived."
        ),
        breaks_if=(
            "Too high: a build missing some handlers is refused. Too low: a coincidental pointer "
            "run is accepted."
        ),
    ),
    Threshold(
        key="sockfs-dentry-min-agreeing",
        test="tests/unit/recovery/test_fingerprints.py",
        group=TABLES,
        module=_FINGERPRINTS,
        attr=None,
        literal=8,
        where="recovery/fingerprints.py:316",
        unit="members",
        gates=(
            "Of the thirteen fingerprinted `sockfs_dentry_operations` members, how many must hold "
            "the expected value (the `sockfs_dname` anchor or NULL)."
        ),
        reason_kind="heuristic",
        reason=(
            "Twelve of the members are expected NULL, which is weak evidence, and `d_init` / "
            "`d_real` exist only from 4.6, so not all thirteen are required; eight is not derived."
        ),
        breaks_if=(
            "Too small: another `dentry_operations` with mostly NULL slots and a matching anchor "
            "could pass. Too large: a kernel without the 4.6 members, or with one member set, is "
            "refused."
        ),
    ),
    Threshold(
        key="sockfs-magic",
        test="tests/unit/recovery/test_sockfs_ops.py",
        group=TABLES,
        module=_SOCKFS,
        attr="SOCKFS_MAGIC",
        unit="value",
        gates="`super_block.s_magic` value that identifies the sockfs superblock.",
        reason_kind="kernel",
        reason=(
            "`SOCKFS_MAGIC` is user-visible ABI (`statfs` on a socket reports it), so it cannot "
            "change."
        ),
        kernel_link=KernelLink("SOCKFS_MAGIC", "include/uapi/linux/magic.h", 89),
    ),
    Threshold(
        key="sockfs-min-socket-files",
        test="tests/unit/recovery/test_sockfs_ops.py",
        group=TABLES,
        module=_SOCKFS,
        attr="MIN_SOCKET_FILES",
        unit="count",
        gates="Socket files that must agree before their shared `f_op` is trusted.",
        reason_kind="code",
        reason=(
            "One file is an observation, two are a vote; a host with a running daemon has dozens."
        ),
    ),
    Threshold(
        key="sockfs-max-fds-per-task",
        test="tests/unit/recovery/test_r249_coverage_gaps.py",
        group=TABLES,
        module=_SOCKFS,
        attr="MAX_FDS_PER_TASK",
        unit="count",
        gates="Descriptor slots read from one task's table.",
        reason_kind="heuristic",
        reason=(
            "`max_fds` grows by doubling from 64; past this the table is not trusted. The value is"
            " not derived."
        ),
        breaks_if=(
            "Too small: a server with many descriptors loses its sockets. Too large: a corrupt "
            "table is read further."
        ),
    ),
    Threshold(
        key="sockfs-max-fd-slots",
        test="tests/unit/recovery/test_r249_coverage_gaps.py",
        group=TABLES,
        module=_SOCKFS,
        attr="MAX_FD_SLOTS",
        unit="count",
        gates="Descriptor slots read in total.",
        reason_kind="code",
        reason=(
            "A corrupt `max_fds` cannot turn the walk into a sweep of the dump; the vote is over "
            "what was seen."
        ),
    ),
    Threshold(
        key="idt-min-valid-gates",
        group=TABLES,
        module=_HARDWARE,
        attr="_X86_MIN_VALID_GATES",
        unit="count",
        gates="Well-formed gates a page needs to be accepted as the x86 IDT.",
        reason_kind="heuristic",
        reason=(
            "A real kernel fills all 256 vectors, so 32 is a wide margin; the value is not derived."
        ),
        breaks_if=(
            "Too high: an IDT with damaged gates is missed. Too low: a page that merely opens like"
            " a gate table passes."
        ),
    ),
    Threshold(
        key="arm64-vector-min-slots",
        group=TABLES,
        module=_HARDWARE,
        attr="_AARCH64_MIN_MATCHING_SLOTS",
        unit="slots",
        gates="Vector-table slots that must share a prologue and a clustered branch.",
        reason_kind="heuristic",
        reason="The table has 16 slots and some may differ; the value is not derived.",
        breaks_if=(
            "Too high: a kernel with more divergent slots is missed. Too low: unrelated code "
            "passes as the vector table."
        ),
    ),
    Threshold(
        key="arm64-vector-cluster-window",
        group=TABLES,
        module=_HARDWARE,
        attr="_AARCH64_CLUSTER_WINDOW",
        unit="bytes",
        gates="How tightly vector branch targets must cluster.",
        reason_kind="heuristic",
        reason=(
            "1 MiB spans the entry trampolines while rejecting scattered noise; the value is not "
            "derived."
        ),
        breaks_if=(
            "Too small: entry code spread wider is rejected. Too large: scattered branches count "
            "as a cluster."
        ),
    ),
    Threshold(
        key="idt-descr-confirmed-handlers",
        group=TABLES,
        module="pakunoda.recovery.idt_descr",
        attr="_MIN_CONFIRMED_HANDLERS",
        unit="count",
        gates="Recipe vectors that must confirm by name when any are checkable.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a kernel naming few handlers is refused. Too low: one coincidental name "
            "confirms a wrong table."
        ),
    ),
    Threshold(
        key="sched-class-max-tasks",
        test="tests/unit/recovery/test_sched_classes.py",
        group=TABLES,
        module="pakunoda.recovery.sched_classes",
        attr="MAX_TASKS",
        unit="count",
        gates="Tasks the scheduling-class ring walk visits before giving up on it closing.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a busy host's ring is refused. Too large: a non-closing walk runs longer."
        ),
    ),
    Threshold(
        key="sched-class-min-harvested",
        test="tests/unit/recovery/test_sched_classes.py",
        group=TABLES,
        module="pakunoda.recovery.sched_classes",
        attr="MIN_HARVESTED_TASKS",
        unit="count",
        gates="Tasks the two partial walks of a broken ring must harvest together.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a broken ring on a small system is refused. Too low: a handful of tasks "
            "decides the class."
        ),
    ),
    Threshold(
        key="sched-class-majority",
        group=TABLES,
        module="pakunoda.recovery.sched_classes",
        attr="_MAJORITY_FRACTION",
        unit="ratio",
        gates="Share of a label's tasks its most common class pointer must hold.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a mixed-policy host (RT and fair tasks) is refused. Too low: a minority "
            "pointer is trusted."
        ),
    ),
)

# -- sys_call_table -----------------------------------------------------------

_SYSCALL_ENTRIES = (
    Threshold(
        key="sys-call-table-min-agreeing",
        group=SYSCALLS,
        module=_FINGERPRINTS,
        attr="ArraySignature.min_agreeing",
        unit="slots",
        gates=(
            "Of the twelve fingerprinted `sys_call_table` slots, how many must hold the expected "
            "handler."
        ),
        reason_kind="heuristic",
        reason=(
            "A kernel built without a syscall does not export its handler, so not all twelve are "
            "required; eight is not derived."
        ),
        breaks_if=(
            "Too high: a kernel built without some syscalls is refused. Too low: another pointer "
            "table passes."
        ),
    ),
    Threshold(
        key="sys-call-table-padding-words",
        test="tests/unit/test_data_symbols_r249.py",
        group=SYSCALLS,
        module="pakunoda.recovery.sys_call_table_end",
        attr="MAX_PADDING_WORDS",
        unit="words",
        gates="How many words past the table end the next object is looked for.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: alignment padding hides the next object and the length is not read. Too "
            "large: a later object is taken as the end."
        ),
    ),
    Threshold(
        key="sys-call-table-min-stub-run",
        test="tests/unit/recovery/test_sys_call_table_compat_rows.py",
        group=SYSCALLS,
        module=_NAME_FREE,
        attr="MIN_STUB_RUN",
        unit="slots",
        gates="Shortest run of one stub value the name-free prefilter keeps.",
        reason_kind="code",
        reason="Below the longest pinned block of the x86_64 and arm64 native rows.",
    ),
    Threshold(
        key="sys-call-table-distinct-fraction",
        group=SYSCALLS,
        module=_NAME_FREE,
        attr="MIN_DISTINCT_FRACTION",
        unit="ratio",
        gates="Share of assigned slots that must be distinct handlers.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a table with aliased handlers is refused. Too low: a repetitive pointer "
            "array passes."
        ),
    ),
    Threshold(
        key="sys-call-table-max-slots",
        group=SYSCALLS,
        module=_NAME_FREE,
        attr="MAX_TABLE_SLOTS",
        unit="slots",
        gates="Most slots a candidate table may span before its length is read off.",
        reason_kind="heuristic",
        reason="Not derived in the code. The largest table seen spans at most 549 slots on x86_64.",
        measurement="sys_call_table_slots",
        breaks_if=(
            "Too small: a future table with more syscalls is cut. Too large: a scan runs on past "
            "the table end."
        ),
    ),
    Threshold(
        key="sys-call-table-stub-read",
        group=SYSCALLS,
        module=_NAME_FREE,
        attr="STUB_READ_BYTES",
        unit="bytes",
        gates="Bytes read for a stub body and its one callee.",
        reason_kind="heuristic",
        reason="A stub is a few words; the value is not derived.",
        breaks_if=(
            "Too small: a stub with a longer prologue is not recognised. Too large: more decoding "
            "per slot."
        ),
    ),
)

# -- export, CRC and bug tables -----------------------------------------------

_EXPORT_ENTRIES = (
    *(
        Threshold(
            key=f"ksymtab-strings-hint-radius-{step + 1}",
            group=EXPORTS,
            module=_KSYMTAB,
            attr="_STRINGS_HINT_RADII",
            index=step,
            unit="bytes",
            gates=f"Radius {step + 1} of the banner-local search for `__ksymtab_strings`.",
            reason_kind="code",
            reason=(
                "The banner and `__ksymtab_strings` both live in `.rodata`, which FG_KASLR does "
                "not randomise; 8 MB matches `ORIENTATION_RADIUS`, 64 MB the widest kallsyms hint "
                "radius, and a miss only widens the search to the whole image."
            ),
        )
        for step in range(2)
    ),
    Threshold(
        key="ksymtab-scan-step",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_SCAN_STEP",
        unit="bytes",
        gates="Step between candidate `__ksymtab` table starts.",
        reason_kind="kernel",
        reason=(
            "An `s32` field is 4-aligned; the `abs64` sweep tightens to pointer alignment on top "
            "of it."
        ),
    ),
    Threshold(
        key="ksymtab-blob-growth",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_BLOB_GROWTH",
        unit="factor",
        gates=(
            "Factor the window read around a strings-blob hit grows by until both run ends are "
            "proven."
        ),
        reason_kind="code",
        reason="Geometric growth keeps the number of reads logarithmic in the blob size.",
    ),
    Threshold(
        key="ksymtab-min-tokens",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MIN_TOKENS",
        unit="count",
        gates="Distinct tokens a blob needs to be considered as the export string table.",
        reason_kind="heuristic",
        reason="Smaller blobs are more likely coincidental ASCII runs; the value is not derived.",
        breaks_if=(
            "Too high: a small kernel's export table is skipped. Too low: ASCII runs compete as "
            "candidates."
        ),
    ),
    Threshold(
        key="ksymtab-min-anchors",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MIN_ANCHORS",
        unit="count",
        gates="Anchor names a strings blob must carry to be eligible.",
        reason_kind="code",
        reason=(
            "A real table may carry only two or three anchors (config-dependent), while userspace "
            "blobs can reach four, so a higher floor buys no safety."
        ),
    ),
    Threshold(
        key="ksymtab-min-run",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MIN_RUN",
        unit="count",
        gates="Consecutive valid entries a candidate `__ksymtab` must decode.",
        reason_kind="code",
        reason=(
            "Eight self-consistent PREL32 hits onto token boundaries is far past what random bytes"
            " produce."
        ),
    ),
    Threshold(
        key="ksymtab-min-named-exports",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MIN_NAMED_EXPORTS",
        unit="count",
        gates="Distinct export names a located run must spell before its naming is published.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a short real table is not named. Too low: a few coincidental names are "
            "published."
        ),
    ),
    Threshold(
        key="ksymtab-delta-probes",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MAX_DELTA_PROBES",
        unit="count",
        gates="Probes the `abs64` delta search may spend.",
        reason_kind="code",
        reason=(
            "Bounds work independently of dump size; a table shorter than the stride is a miss, "
            "never a fabrication."
        ),
    ),
    Threshold(
        key="ksymtab-delta-hypotheses",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MAX_DELTA_HYPOTHESES",
        unit="count",
        gates="Distinct deltas the sample may hand the sweep.",
        reason_kind="code",
        reason=(
            "An image has one delta; four keeps one decoy family from crowding out the real one, "
            "and a wrong delta only costs time."
        ),
    ),
    Threshold(
        key="ksymtab-table-search-back",
        test="tests/unit/recovery/test_ksymtab_image_local_retry.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_TABLE_SEARCH_BACK",
        unit="bytes",
        gates="How far before the strings blob the `__ksymtab` table is searched.",
        reason_kind="heuristic",
        reason=(
            "`__ksymtab` sits a few megabytes ahead of `__ksymtab_strings`; the bound is not "
            "derived."
        ),
        breaks_if=(
            "Too small: the table lies out of reach and the carve declines. Too large: more decoy "
            "runs are swept."
        ),
    ),
    Threshold(
        key="ksymtab-blob-probe-radius",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_BLOB_PROBE_RADIUS",
        unit="bytes",
        gates="Half-width of the first window read to expand a strings-blob anchor hit.",
        reason_kind="code",
        reason=(
            "Most hits are short userspace runs, so starting small is cheap; geometric growth "
            "keeps reads logarithmic."
        ),
    ),
    Threshold(
        key="ksymtab-blob-edge-margin",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_BLOB_EDGE_MARGIN",
        unit="bytes",
        gates=(
            "Unmatched bytes that must separate a run from a window edge before the edge is the "
            "blob's boundary."
        ),
        reason_kind="code",
        reason="A gap longer than any C identifier proves the run really ends.",
    ),
    Threshold(
        key="ksymtab-kernel-blob-tokens",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_KERNEL_BLOB_TOKENS",
        unit="count",
        gates="Tokens a banner-local blob must spell before the search adopts it.",
        reason_kind="code",
        reason=(
            "Real export tables spell thousands of tokens and userspace blobs a few hundred; too "
            "high only costs time."
        ),
    ),
    Threshold(
        key="ksymtab-table-candidates",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MAX_TABLE_CANDIDATES",
        unit="count",
        gates="Ranked strings-blob candidates searched for a table.",
        reason_kind="code",
        reason=(
            "Density alone picks the `.BTF` string section on a BTF kernel; each candidate costs "
            "one table search, so four bounds the work."
        ),
    ),
    Threshold(
        key="ksymtab-max-name-resets",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MAX_NAME_RESETS",
        unit="count",
        gates="Lexicographic resets the extended export table may contain.",
        reason_kind="kernel",
        reason=(
            "`include/asm-generic/vmlinux.lds.h` emits `__ksymtab` from `SORT(___ksymtab+*)` and "
            "`__ksymtab_gpl` from `SORT(___ksymtab_gpl+*)`; each is sorted and they are "
            "contiguous, so one read across both drops exactly once."
        ),
        kernel_link=_k("___ksymtab", "include/asm-generic/vmlinux.lds.h", 485),
    ),
    Threshold(
        key="kcrctab-nonzero-fraction",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_MIN_NONZERO_FRACTION",
        unit="ratio",
        gates="Share of `__kcrctab` entries that must be non-zero.",
        reason_kind="code",
        reason=(
            "A zero CRC has probability 2^-32 per export; a table that is 1 % zeros is not a CRC "
            "table."
        ),
    ),
    Threshold(
        key="kcrctab-duplicate-fraction",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_MAX_DUPLICATE_FRACTION",
        unit="ratio",
        gates="Share of `__kcrctab` entries that may repeat another's value.",
        reason_kind="code",
        reason="Genuine collisions among ~10k 32-bit CRCs number in the tens at most.",
    ),
    Threshold(
        key="kcrctab-relative-reach",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_RELATIVE_REACH",
        unit="bytes",
        gates="Magnitude below which an `s32` reads as a self-relative displacement.",
        reason_kind="code",
        reason=(
            "A kernel image is far smaller than 256 MiB, while a uniform CRC lands inside it one "
            "time in eight."
        ),
    ),
    Threshold(
        key="kcrctab-encoding-agreement",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_ENCODING_AGREEMENT_FRACTION",
        unit="ratio",
        gates="Share of entries whose magnitude must agree with the claimed encoding.",
        reason_kind="code",
        reason=(
            "Catches the encoding claim being wrong in either direction, given the one-in-eight "
            "base rate above."
        ),
    ),
    Threshold(
        key="kcrctab-adjacency-slack",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_ADJACENCY_SLACK",
        unit="bytes",
        gates="Tolerance on where the strings blob begins relative to the table's computed end.",
        reason_kind="heuristic",
        reason="The blob's carved start can sit a few bytes early; the value is not derived.",
        breaks_if=(
            "Too small: a real table is refused because a CRC byte joined the first name. Too "
            "large: a non-adjacent table is accepted."
        ),
    ),
    Threshold(
        key="kcrctab-max-table-bytes",
        test="tests/unit/recovery/test_kcrctab.py",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_MAX_TABLE_BYTES",
        unit="bytes",
        gates="Most bytes read for a CRC table.",
        reason_kind="measured",
        reason="The largest table seen is under 100 KB.",
    ),
    Threshold(
        key="kcrctab-vouch-sample",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_VOUCH_SAMPLE",
        unit="count",
        gates=(
            "`__ksymtab_<name>` entries read back to vouch for the image delta the CRC carve uses."
        ),
        reason_kind="code",
        reason=(
            "A wrong delta fails on the first entry; the sample exists for a delta right almost "
            "everywhere, which does not occur, so the number is a cost bound."
        ),
    ),
    Threshold(
        key="crc-index-digest-hex-len",
        group=EXPORTS,
        module="pakunoda.donor_crc_index",
        attr="_DIGEST_HEX_LEN",
        unit="hex digits",
        gates="Length of the per-struct offsets digest a CRC-index row keeps.",
        reason_kind="code",
        reason=(
            "Twelve hex digits are 48 bits, far past what a few hundred distinct layouts per "
            "struct can collide on."
        ),
    ),
    Threshold(
        key="bug-table-min-run",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MIN_RUN",
        unit="count",
        gates="Consecutive valid entries a verbose bug table must decode.",
        reason_kind="code",
        reason=(
            "Eight entries each resolving to a NUL-preceded kernel source path is far past what "
            "random bytes produce."
        ),
    ),
    Threshold(
        key="bug-table-min-run-nonverbose",
        test="tests/unit/recovery/test_kernel_tables.py",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MIN_RUN_NONVERBOSE",
        unit="count",
        gates="Consecutive valid entries a non-verbose bug table must decode.",
        reason_kind="code",
        reason=(
            "The per-entry gate is weaker without a source path, so a longer run keeps a false "
            "match as improbable."
        ),
    ),
    Threshold(
        key="bug-table-max-line",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MAX_LINE",
        unit="count",
        gates="Largest plausible `__LINE__` in a bug entry.",
        reason_kind="code",
        reason=(
            "The largest kernel sources run to a few tens of thousands of lines; 60000 rejects 8/9"
            " of random u16 values."
        ),
    ),
    Threshold(
        key="bug-table-max-flags",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MAX_FLAGS",
        unit="flags",
        gates="Largest plausible `bug_entry.flags`.",
        reason_kind="code",
        reason=(
            "`BUGFLAG_TAINT` shifts a taint index into the high byte; real flags top out near "
            "0x12FF, and 0x1FFF still rejects 7/8 of random values."
        ),
    ),
    Threshold(
        key="bug-table-min-path-len",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MIN_PATH_LEN",
        unit="bytes",
        gates="Shortest plausible source path in a bug entry.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: short paths are refused. Too low: one- or two-byte strings pass as paths."
        ),
    ),
    Threshold(
        key="bug-table-max-path-len",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MAX_PATH_LEN",
        unit="bytes",
        gates="Longest plausible source path in a bug entry.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: deep source paths are refused. Too large: long text strings pass as paths."
        ),
    ),
    Threshold(
        key="bug-table-max-seeds",
        test="tests/unit/recovery/test_kernel_tables.py",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MAX_SEEDS",
        unit="count",
        gates="Carved seeds per layout before the sweep stops.",
        reason_kind="code",
        reason="A real table holds a few thousand entries; far more means the gates match noise.",
    ),
    Threshold(
        key="tracepoints-min-run",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MIN_RUN_TRACEPOINTS",
        unit="count",
        gates="Consecutive valid elements a `__tracepoints_ptrs` candidate must decode.",
        reason_kind="code",
        reason=(
            "The per-entry gate is weaker (no source-path read), and a real table holds hundreds "
            "to thousands."
        ),
    ),
    Threshold(
        key="tracepoints-max-name-len",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MAX_NAME_LEN",
        unit="bytes",
        gates="Longest plausible tracepoint name.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: long tracepoint names are refused. Too large: arbitrary strings pass as "
            "names."
        ),
    ),
    Threshold(
        key="tracepoints-min-named",
        test="tests/unit/recovery/test_kernel_tables.py",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MIN_NAMED_TRACEPOINTS",
        unit="count",
        gates=(
            "Fewest `__tracepoints_ptrs` elements that must resolve to a named tracepoint; fewer "
            "means the image delta is likely wrong and naming is refused wholesale (a majority of "
            "the run must also name)."
        ),
        reason_kind="heuristic",
        reason="It aliases `_MIN_RUN`; it has no derivation of its own.",
        breaks_if=(
            "Too small: a wrong delta that names a few pointers by chance passes. Too large: a "
            "kernel with few named tracepoints is refused."
        ),
    ),
    Threshold(
        key="kernel-tables-scan-step",
        test="tests/unit/recovery/test_kernel_tables.py",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_SCAN_STEP",
        unit="bytes",
        gates=(
            "Stride of candidate entry starts in the `__bug_table` and PREL32 `__tracepoints_ptrs` "
            "sweeps."
        ),
        reason_kind="kernel",
        reason=(
            "A `bug_entry` begins with a 4-byte-aligned field on every layout, and a PREL32 "
            "element is one `s32`."
        ),
    ),
    Threshold(
        key="tracepoints-prel32-entry-size",
        test="tests/unit/recovery/test_kernel_tables.py",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="TP_PREL32_ENTRY_SIZE",
        unit="bytes",
        gates=(
            "Size of one PREL32 `__tracepoints_ptrs` element; `__stop___tracepoints_ptrs` is "
            "derived from it."
        ),
        reason_kind="kernel",
        reason=(
            "Under `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS` each element is a single `s32` "
            "displacement."
        ),
    ),
)

# -- System.map ---------------------------------------------------------------

_SYSTEM_MAP_ENTRIES = (
    Threshold(
        key="system-map-region-radius",
        test="tests/unit/recovery/test_system_map.py",
        group=SYSTEM_MAP,
        module=_SYSTEM_MAP,
        attr="_REGION_RADIUS",
        unit="bytes",
        gates="Half-width of the window read around a System.map anchor hit.",
        reason_kind="code",
        reason="More than twice a map's ~7 MB dense region on each side.",
    ),
    Threshold(
        key="system-map-min-shared-names",
        test="tests/unit/recovery/test_system_map.py",
        group=SYSTEM_MAP,
        module=_SYSTEM_MAP,
        attr="_MIN_SHARED_NAMES",
        unit="count",
        gates="Names a page-cached map must share with kallsyms before agreement means anything.",
        reason_kind="heuristic",
        reason="No derivation of the value is given.",
        breaks_if=(
            "Too high: a map is refused against a small oracle. Too low: a few coincidental "
            "agreements validate a foreign map."
        ),
    ),
    Threshold(
        key="system-map-min-agreement",
        test="tests/unit/recovery/test_system_map.py",
        group=SYSTEM_MAP,
        module=_SYSTEM_MAP,
        attr="_MIN_AGREEMENT",
        unit="ratio",
        gates="Agreement on shared names below which a map belongs to another build.",
        reason_kind="measured",
        reason="Genuine maps across the validation corpus all agree above 99.8 %.",
    ),
    Threshold(
        key="system-map-anchor-hits",
        test="tests/unit/recovery/test_system_map.py",
        group=SYSTEM_MAP,
        module=_SYSTEM_MAP,
        attr="_MAX_ANCHOR_HITS",
        unit="count",
        gates="Anchor hits examined across every pattern combined.",
        reason_kind="heuristic",
        reason=(
            "A page cache can hold several stale maps, but the search has to end; the value is not"
            " derived."
        ),
        breaks_if="Too small: the right map is behind stale ones. Too large: more maps are scored.",
    ),
    Threshold(
        key="residue-min-text-lines",
        group=SYSTEM_MAP,
        module=_RESIDUE,
        attr="MIN_TEXT_LINES",
        unit="count",
        gates="Text lines with a kallsyms counterpart needed to judge a System.map page by text.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: sparse pages are never judged. Too low: a few lines validate a foreign page."
        ),
    ),
    Threshold(
        key="residue-min-text-agreement",
        group=SYSTEM_MAP,
        module=_RESIDUE,
        attr="MIN_TEXT_AGREEMENT",
        unit="ratio",
        gates="Share of those lines that must agree, in one frame, to validate a page.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a page with one stale line is refused. Too low: a sibling build's page "
            "validates."
        ),
    ),
    Threshold(
        key="residue-min-anchor-hits",
        group=SYSTEM_MAP,
        module=_RESIDUE,
        attr="MIN_ANCHOR_HITS",
        unit="count",
        gates="Data lines matching an independent anchor that validate a page on their own.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: data-only pages are never validated. Too low: one coincidence validates a "
            "page."
        ),
    ),
    Threshold(
        key="residue-prefilter-hits",
        group=SYSTEM_MAP,
        module=_RESIDUE,
        attr="PREFILTER_MIN_HITS",
        unit="count",
        gates="Newline-prefixed kernel-VA prefixes a page needs before it is parsed.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: partially cached pages are never parsed. Too low: more unrelated pages are "
            "parsed."
        ),
    ),
)

# -- modules ------------------------------------------------------------------

_MODULE_ENTRIES = (
    Threshold(
        key="modules-empty-nominations",
        test="tests/unit/recovery/test_code_anchored_modules.py",
        group=MODULES,
        module="pakunoda.recovery.code_anchored",
        attr="MODULES_EMPTY_MIN_NOMINATIONS",
        unit="count",
        gates="Distinct functions that must nominate an empty `modules` head.",
        reason_kind="code",
        reason=(
            "An empty `list_head` is indistinguishable from every other, so code is the only "
            "evidence, and one body is not enough."
        ),
    ),
    Threshold(
        key="modules-callees-per-entrypoint",
        test="tests/unit/recovery/test_symbol_get_chain.py",
        group=MODULES,
        module="pakunoda.recovery.code_anchored",
        attr="MAX_CALLEES_PER_ENTRYPOINT",
        unit="count",
        gates="Distinct callees of one entry point followed.",
        reason_kind="heuristic",
        reason="`__symbol_get` calls about half a dozen; the value is not derived.",
        breaks_if=(
            "Too small: the callee that references `modules` is dropped. Too large: more bodies "
            "are decoded."
        ),
    ),
    Threshold(
        key="module-ring-walk",
        test="tests/unit/test_data_symbols_module_ring.py",
        group=MODULES,
        module="pakunoda.symbol_synthesis.module_ring",
        attr="_MAX_MODULE_RING",
        unit="count",
        gates="Termination bound for the `modules` ring walk.",
        reason_kind="code",
        reason=(
            "Real module counts are in the low hundreds; this only stops a walk over corrupt data."
        ),
    ),
    Threshold(
        key="modules-legacy-radius",
        group=MODULES,
        module="pakunoda.symbol_synthesis.module_ring",
        attr="_MODULES_LEGACY_RADIUS",
        unit="bytes",
        gates="First-stage radius around `init_task` for the `modules` search.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: `modules` relies on the data window alone. Too large: more decoy heads are"
            " tested."
        ),
    ),
    Threshold(
        key="module-max-state",
        test="tests/unit/test_data_symbols_simplify_helpers.py",
        group=MODULES,
        module=_MODULE_LIST,
        attr="_MAX_MODULE_STATE",
        unit="count",
        gates="Largest valid `enum module_state` value in a carved module.",
        reason_kind="kernel",
        reason=(
            "`enum module_state` in `include/linux/module.h`: LIVE=0, COMING=1, GOING=2, "
            "UNFORMED=3."
        ),
        kernel_link=_k("MODULE_STATE_UNFORMED", "include/linux/module.h", 322),
    ),
    Threshold(
        key="module-list-ring-entries",
        test="tests/unit/recovery/test_module_list.py",
        group=MODULES,
        module=_MODULE_LIST,
        attr="_MAX_RING_ENTRIES",
        unit="count",
        gates="Termination bound for the carved module ring walk.",
        reason_kind="code",
        reason=(
            "Real module counts are in the low hundreds; this only stops a walk over corrupt data."
        ),
    ),
    Threshold(
        key="module-list-candidates",
        test="tests/unit/recovery/test_module_list.py",
        group=MODULES,
        module=_MODULE_LIST,
        attr="_MAX_CANDIDATES",
        unit="count",
        gates="Ceiling on carved module candidates.",
        reason_kind="code",
        reason=(
            "A real dump holds a few hundred modules; thousands of survivors mean the gates match "
            "noise."
        ),
    ),
    Threshold(
        key="module-list-head-candidates",
        group=MODULES,
        module=_MODULE_LIST,
        attr="_MAX_HEAD_CANDIDATES",
        unit="count",
        gates="Distinct head nominations actually walked.",
        reason_kind="code",
        reason=(
            "Every genuine ring nominates exactly one head, so more nominations than this is noise."
        ),
    ),
    Threshold(
        key="mod-tree-callee-depth",
        group=MODULES,
        module=_MOD_TREE,
        attr="_CALLEE_DEPTH",
        unit="count",
        gates="Calls deep the `mod_tree` route follows from the exported caller.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a build that inlines differently hides the reference. Too large: more "
            "bodies are decoded."
        ),
    ),
    Threshold(
        key="mod-tree-max-bodies",
        group=MODULES,
        module=_MOD_TREE,
        attr="_MAX_BODIES",
        unit="count",
        gates="Bodies the `mod_tree` callee walk decodes at most.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: the referencing body is not reached. Too large: more decoding per run."
        ),
    ),
    Threshold(
        key="mod-tree-max-climb",
        group=MODULES,
        module=_MOD_TREE,
        attr="_MAX_CLIMB",
        unit="count",
        gates="Parent links a climb to the tree root follows.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a deep tree's root is not reached. Too large: a cyclic chain is followed "
            "longer."
        ),
    ),
    Threshold(
        key="mod-tree-max-nodes",
        group=MODULES,
        module=_MOD_TREE,
        attr="_MAX_TREE_NODES",
        unit="count",
        gates="Nodes the closure walk of the module tree is prepared to believe.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a large module set is refused. Too large: a corrupt tree is walked longer."
        ),
    ),
    Threshold(
        key="kobject-scan-span",
        test="tests/unit/recovery/test_kobject.py",
        group=MODULES,
        module=_KOBJECT,
        attr="_SCAN_SPAN",
        unit="bytes",
        gates="How far above `init_task` the `module_kset` slot scan reaches without `__bss_stop`.",
        reason_kind="heuristic",
        reason=(
            "The preferred bound is `__bss_stop - init_task`; widening this constant would admit "
            "more impostors."
        ),
        breaks_if=(
            "Too small: `module_kset` lies beyond the scan. Too large: more impostor slots are "
            "admitted."
        ),
    ),
    Threshold(
        key="kobject-trusted-span",
        test="tests/unit/recovery/test_kobject.py",
        group=MODULES,
        module=_KOBJECT,
        attr="_MAX_TRUSTED_SPAN",
        unit="bytes",
        gates="Ceiling on a `__bss_stop` span before it is trusted as the window bound.",
        reason_kind="measured",
        reason=(
            "About ten times the largest distance seen; it guards against a misparsed `__bss_stop`."
        ),
    ),
    Threshold(
        key="kobject-ring-walk",
        test="tests/unit/recovery/test_kobject.py",
        group=MODULES,
        module=_KOBJECT,
        attr="_MAX_RING_KOBJECTS",
        unit="count",
        gates="Ceiling on the kset ring walk.",
        reason_kind="code",
        reason=(
            "Real rings hold a few hundred kobjects at most; a crash-consistent ring may not close."
        ),
    ),
)

# -- /proc/net ----------------------------------------------------------------

_PROC_NET_ENTRIES = (
    Threshold(
        key="proc-net-children",
        test="tests/unit/recovery/test_proc_net.py",
        group=PROC_NET,
        module="pakunoda.recovery.proc_net",
        attr="_MAX_PROC_NET_CHILDREN",
        unit="count",
        gates="Upper bound on `/proc/net` children walked.",
        reason_kind="code",
        reason=(
            "Well above any real `init_net`; it only stops a corrupt tree from becoming an "
            "unbounded walk."
        ),
    ),
    Threshold(
        key="proc-net-name-len",
        group=PROC_NET,
        module="pakunoda.recovery.proc_net",
        attr="_MAX_NAME_LEN",
        unit="bytes",
        gates="Longest `/proc/net` entry name read.",
        reason_kind="code",
        reason="Real names are short; the bound keeps a bad pointer from reading a page.",
    ),
    Threshold(
        key="list-poison2-offset",
        test="tests/unit/recovery/test_list_sentinels_poison_reader.py",
        group=WALKS,
        module=_SENTINELS,
        attr="_LIST_POISON2_OFFSET",
        unit="value",
        gates=(
            "Offset of `LIST_POISON2` above `POISON_POINTER_DELTA`; a `prev` holding it marks a "
            "deleted node."
        ),
        reason_kind="kernel",
        reason="`list_del` writes `LIST_POISON2 = 0x122 + POISON_POINTER_DELTA` into `prev`.",
        kernel_link=KernelLink("LIST_POISON2", "include/linux/poison.h", 24),
    ),
    Threshold(
        key="poison-delta-tag",
        test="tests/unit/recovery/test_list_sentinels_poison_reader.py",
        group=WALKS,
        module=_SENTINELS,
        attr="_POISON_DELTA_TAG",
        unit="value",
        gates=(
            "Top 16 bits (`_POISON_DELTA_TAG_SHIFT` = 48) a 64-bit `POISON_POINTER_DELTA` carries."
        ),
        reason_kind="kernel",
        reason=(
            "x86_64 defaults `CONFIG_ILLEGAL_POINTER_VALUE` to `0xdead000000000000`; x86_32 to 0."
        ),
        kernel_link=KernelLink("ILLEGAL_POINTER_VALUE", "arch/x86/Kconfig", 1646),
    ),
    Threshold(
        key="net-namespace-ring",
        test="tests/unit/recovery/test_list_sentinels.py",
        group=PROC_NET,
        module=_SENTINELS,
        attr="_MAX_RING_NODES",
        unit="count",
        gates="Ceiling on the network-namespace ring walk.",
        reason_kind="code",
        reason=(
            "Far past a typical host and far short of a plausible loop in a ring that does not "
            "close."
        ),
    ),
)

# -- timekeeping --------------------------------------------------------------

_TIMEKEEPING_ENTRIES = (
    Threshold(
        key="timekeeping-route-one-quorum",
        group=TIMEKEEPING,
        module="pakunoda.recovery.timekeeping",
        attr="_ROUTE_ONE_QUORUM",
        unit="count",
        gates="Distinct getters that must vote for one base before route 1 may publish.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too high: a kernel with few inlined getters never publishes. Too low: one getter "
            "decides the base alone."
        ),
    ),
    Threshold(
        key="clocksource-name-max",
        group=TIMEKEEPING,
        module="pakunoda.recovery.timekeeping",
        attr="_CLOCKSOURCE_NAME_MAX",
        unit="bytes",
        gates="Longest clocksource name read.",
        reason_kind="code",
        reason="`arch_sys_counter` is 16 characters; the bound only limits the read.",
    ),
    Threshold(
        key="timekeeping-flatten-depth",
        group=TIMEKEEPING,
        module="pakunoda.recovery.timekeeping",
        attr="_MAX_FLATTEN_DEPTH",
        unit="count",
        gates="Recursion bound for the timekeeper leaf flattener.",
        reason_kind="heuristic",
        reason="BTF is untrusted input; the depth is not derived.",
        breaks_if=(
            "Too small: a deeply nested timekeeper loses leaves. Too large: malicious BTF recurses"
            " longer."
        ),
    ),
    Threshold(
        key="module-symbols-max-modules",
        group=PROC_NET,
        module="pakunoda.recovery.module_symbols",
        attr="DEFAULT_MAX_MODULES",
        unit="count",
        gates="Most modules the module-symbol walk visits.",
        reason_kind="heuristic",
        reason=(
            "A distro kernel loads about 100-200 modules; the bound only stops corrupt memory "
            "turning into an unbounded walk."
        ),
        breaks_if=(
            "Too small: a host with more modules loses the later ones' symbols. Too large: a "
            "corrupt ring is walked longer."
        ),
    ),
    Threshold(
        key="module-symbols-max-symbols",
        group=PROC_NET,
        module="pakunoda.recovery.module_symbols",
        attr="DEFAULT_MAX_SYMBOLS",
        unit="count",
        gates="Most symbols read from module symbol tables in total.",
        reason_kind="heuristic",
        reason=(
            "ipv6 carries a few thousand core symbols; the bound only stops corrupt memory turning "
            "into an unbounded walk."
        ),
        breaks_if=(
            "Too small: symbols of later modules are not read. Too large: a corrupt table is read "
            "longer."
        ),
    ),
    Threshold(
        key="module-symbols-max-name-len",
        group=PROC_NET,
        module="pakunoda.recovery.module_symbols",
        attr="_MAX_SYMBOL_NAME_LEN",
        unit="bytes",
        gates="Longest symbol name read from a module string table.",
        reason_kind="kernel",
        reason="`KSYM_NAME_LEN` is 512 from 6.1 on.",
        kernel_link=KernelLink("KSYM_NAME_LEN", "include/linux/kallsyms.h", 18),
    ),
    Threshold(
        key="module-symbols-max-strtab-offset",
        group=PROC_NET,
        module="pakunoda.recovery.module_symbols",
        attr="_MAX_STRTAB_OFFSET",
        unit="bytes",
        gates="Largest module string-table offset accepted (64 MiB).",
        reason_kind="heuristic",
        reason=(
            "A strtab offset beyond this is not a real module string table; the value is not "
            "derived."
        ),
        breaks_if=(
            "Too small: a module with a huge string table is refused. Too large: a garbage offset "
            "is followed."
        ),
    ),
    Threshold(
        key="timekeeping-raw-interval-unshifted-size",
        group=TIMEKEEPING,
        module="pakunoda.recovery.timekeeping",
        attr="_RAW_INTERVAL_UNSHIFTED_SIZE",
        unit="bytes",
        gates=(
            "Width `raw_interval` must have for identity i (the unshifted u64 form) to be tested."
        ),
        reason_kind="kernel",
        reason=(
            "Before v4.13 `raw_interval` was a u32 holding the shifted product, so a narrower "
            "field leaves identity i out."
        ),
    ),
    Threshold(
        key="x86-64-cacheline-alignment-floor",
        group=TIMEKEEPING,
        module=_REGISTRY,
        attr="X86_64.cacheline_alignment_floor",
        unit="bytes",
        gates=(
            "A divisor of every `____cacheline_aligned` object's address on x86_64 (timekeeping "
            "identity b)."
        ),
        reason_kind="kernel",
        reason="`CONFIG_X86_L1_CACHE_SHIFT` is 6 or 7 on x86_64; 128 is a multiple of 64.",
        kernel_link=KernelLink("X86_L1_CACHE_SHIFT", "arch/x86/Kconfig.cpu", 318),
    ),
    Threshold(
        key="aarch64-cacheline-alignment-floor",
        group=TIMEKEEPING,
        module=_REGISTRY,
        attr="AARCH64.cacheline_alignment_floor",
        unit="bytes",
        gates=(
            "A divisor of every `____cacheline_aligned` object's address on aarch64 (timekeeping "
            "identity b)."
        ),
        reason_kind="kernel",
        reason="`L1_CACHE_SHIFT` is 6 since v4.15 and was 7 before; 128 is a multiple of 64.",
        kernel_link=KernelLink("L1_CACHE_SHIFT", "arch/arm64/include/asm/cache.h", 8),
    ),
)

# -- mount hash ---------------------------------------------------------------

_MOUNT_ENTRIES = tuple(
    Threshold(
        key=key,
        group=MOUNTS,
        module=_MOUNT_HASH,
        attr=attr,
        unit=unit,
        gates=gates,
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=breaks,
        test=test,
    )
    for key, attr, unit, gates, breaks, test in (
        (
            "mount-hash-neighbourhood",
            "NEIGHBOURHOOD",
            "bytes",
            "Largest distance between any two members of one hash-table cluster.",
            "Too small: the table pair is split. Too large: unrelated pointers join the cluster.",
            "tests/unit/recovery/test_mount_hash_loose.py",
        ),
        (
            "mount-hash-max-buckets",
            "MAX_BUCKETS",
            "count",
            "Buckets read per table by the classifier.",
            "Too small: too few nodes to vote. Too large: more reads per candidate.",
            None,
        ),
        (
            "mount-hash-max-nodes",
            "MAX_NODES",
            "count",
            "Nodes examined at most by the classifier.",
            "Too small: too few votes. Too large: more reads per candidate.",
            "tests/unit/recovery/test_mount_hash.py",
        ),
        (
            "mount-hash-min-votes",
            "MIN_VOTES",
            "count",
            "Exclusive votes a table needs before it is given a kind.",
            (
                "Too high: a quiet host's tables stay unclassified. Too low: one coincidence "
                "classifies a table."
            ),
            None,
        ),
        (
            "mount-hash-max-m-count",
            "MAX_M_COUNT",
            "count",
            "Largest plausible `mountpoint.m_count`.",
            "Too small: a busy mountpoint fails the check. Too large: pointers pass as counts.",
            None,
        ),
        (
            "mount-hash-min-coverage",
            "MIN_COVERAGE_PERCENT",
            "percent",
            "Percentage of hashed nodes whose bucket a table must contain.",
            (
                "Too high: a capture with a few smeared nodes is refused. Too low: a wrong table "
                "passes."
            ),
            None,
        ),
        (
            "mount-hash-min-covered-nodes",
            "MIN_COVERED_NODES",
            "count",
            "Floor on the nodes the coverage check counts.",
            (
                "Too high: a host with few mounts is refused. Too low: one or two nodes decide "
                "coverage."
            ),
            None,
        ),
        (
            "mount-hash-max-reverse-slots",
            "MAX_REVERSE_SLOTS",
            "slots",
            "Most slots the reverse check reads whole (8 MiB of buckets).",
            (
                "Too small: a large-memory host's table is refused. Too large: a corrupt size "
                "triggers a big read."
            ),
            "tests/unit/recovery/test_mount_hash_membership.py",
        ),
    )
)

# -- walk limits --------------------------------------------------------------

_WALK_ENTRIES = (
    Threshold(
        key="super-block-ring",
        test="tests/unit/recovery/test_list_sentinels_r249.py",
        group=WALKS,
        module=_SENTINELS,
        attr="_MAX_SUPER_BLOCKS",
        unit="count",
        gates="Ceiling on the superblock ring walk.",
        reason_kind="code",
        reason=(
            "A container host mounts dozens to hundreds; 4096 is an order past that and still a "
            "sub-second walk."
        ),
    ),
    Threshold(
        key="smeared-links-floor",
        group=WALKS,
        module=_SENTINELS,
        attr="_MAX_SMEARED_LINKS_FLOOR",
        unit="count",
        gates="Back-pointer mismatches a ring may show and still count as one ring (floor).",
        reason_kind="code",
        reason=(
            "One in-flight list operation is what a live-capture smear produces; two leaves a "
            "margin for a second."
        ),
    ),
    Threshold(
        key="smeared-links-fraction",
        group=WALKS,
        module=_SENTINELS,
        attr="_MAX_SMEARED_LINKS_FRACTION",
        unit="ratio",
        gates="Back-pointer mismatches tolerated as a share of the ring.",
        reason_kind="heuristic",
        reason="Scales the two-smear margin on a busy host; 5 % is not derived.",
        breaks_if=(
            "Too small: a busy live capture's ring is refused. Too large: a different ring passes "
            "as this one."
        ),
    ),
    Threshold(
        key="prog-idr-walk-depth",
        group=WALKS,
        module="pakunoda.recovery.prog_idr",
        attr="_EXPORT_WALK_DEPTH",
        unit="count",
        gates="Call depth of the walk from the exported roots to `bpf_prog_free_id`.",
        reason_kind="code",
        reason="The path to `bpf_prog_free_id` is three calls deep.",
    ),
    Threshold(
        key="prog-idr-walk-budget",
        group=WALKS,
        module="pakunoda.recovery.prog_idr",
        attr="_EXPORT_WALK_BUDGET",
        unit="count",
        gates="Bodies the `prog_idr` export walk may decode.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: the referencing body is not reached. Too large: more decoding per run."
        ),
    ),
    Threshold(
        key="prog-idr-max-progs",
        group=WALKS,
        module="pakunoda.recovery.prog_idr",
        attr="_MAX_PROGS",
        unit="count",
        gates="Programs an IDR walk is prepared to believe.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a host with many BPF programs is refused. Too large: a corrupt tree is "
            "walked longer."
        ),
    ),
    Threshold(
        key="etext-call-depth",
        group=WALKS,
        module="pakunoda.recovery.etext",
        attr="MAX_CALL_DEPTH",
        unit="count",
        gates="Call levels searched below a caller for the `_etext` reference.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a build that does not inline `core_kernel_text` hides it. Too large: more "
            "bodies are decoded."
        ),
    ),
    Threshold(
        key="etext-callee-bodies",
        group=WALKS,
        module="pakunoda.recovery.etext",
        attr="MAX_CALLEE_BODIES",
        unit="count",
        gates="Callee bodies the `_etext` search decodes at most.",
        reason_kind="code",
        reason=(
            "`symbol_put_addr` calls `core_kernel_text` first and the walk is depth first, so it "
            "is met within the budget."
        ),
    ),
    Threshold(
        key="window-chunk",
        group=WALKS,
        module="pakunoda.recovery._scan",
        attr="WINDOW_CHUNK",
        unit="bytes",
        gates=(
            "Bytes per step of a virtual-address window sweep (the `idt_descr` and other "
            "data-window scans)."
        ),
        reason_kind="code",
        reason=(
            "A read-size bound only: each chunk overlaps the next by the candidate length, so a "
            "candidate straddling a seam is whole in the earlier chunk and the result does not "
            "depend on the chunk size."
        ),
    ),
    Threshold(
        key="tty-drivers-max-ring",
        test="tests/unit/recovery/test_tty_drivers.py",
        group=WALKS,
        module="pakunoda.recovery.tty_drivers",
        attr="_MAX_TTY_DRIVERS",
        unit="count",
        gates="Most nodes the `tty_drivers` ring walk visits before it gives up.",
        reason_kind="heuristic",
        reason=(
            "A machine registers tens of tty drivers; 4096 is far past that and still bounds a "
            "ring that never closes."
        ),
        breaks_if=(
            "Too small: a host with more drivers is refused. Too large: a broken ring is walked "
            "longer."
        ),
    ),
    Threshold(
        key="ftrace-mod-maps-max-ring",
        test="tests/unit/recovery/test_ftrace_mod_maps.py",
        group=WALKS,
        module="pakunoda.recovery.ftrace_mod_maps",
        attr="_MAX_MOD_MAPS",
        unit="count",
        gates="Most nodes the `ftrace_mod_maps` ring walk visits before it gives up.",
        reason_kind="heuristic",
        reason=(
            "One entry per loaded module, and a machine loads hundreds at most; the bound only "
            "stops a ring that never closes."
        ),
        breaks_if=(
            "Too small: a host with more module maps is refused. Too large: a broken ring is "
            "walked longer."
        ),
    ),
    Threshold(
        key="ftrace-ops-max-chain-steps",
        test="tests/unit/recovery/test_ftrace_ops.py",
        group=WALKS,
        module="pakunoda.recovery.ftrace_ops",
        attr="_MAX_CHAIN_STEPS",
        unit="count",
        gates="`next` hops the head-to-sentinel walk takes before giving up.",
        reason_kind="heuristic",
        reason="No derivation in the code; registered `ftrace_ops` are few.",
        breaks_if=(
            "Too small: a system with many registered tracers is refused. Too large: a broken "
            "chain is followed longer."
        ),
    ),
    Threshold(
        key="prog-idr-free-mark-low-bit",
        test="tests/unit/recovery/test_prog_idr.py",
        group=WALKS,
        module="pakunoda.recovery.prog_idr",
        attr=None,
        literal=20,
        where="recovery/prog_idr.py:63",
        unit="bit",
        gates="Lowest bit of `xa_flags` the `IDR_FREE` mark may sit at (the range is bits 20..31).",
        reason_kind="heuristic",
        reason=(
            "The mark is `1 << __GFP_BITS_SHIFT`, which moves between versions (bit 27 on 6.1, "
            "bit 26 on 6.8); the range leaves room for it to move again."
        ),
        breaks_if=(
            "Too narrow: a kernel whose GFP bit count moves outside the range is refused. Too "
            "wide: a random flags word passes more easily."
        ),
    ),
    Threshold(
        key="xarray-node-min",
        test="tests/unit/recovery/test_xarray.py",
        group=WALKS,
        module="pakunoda.recovery.xarray",
        attr="_NODE_MIN",
        unit="value",
        gates=(
            "Internal xarray entries at or below this are markers (retry, zero, sibling), not node "
            "pointers."
        ),
        reason_kind="kernel",
        reason="The kernel's `xa_is_node` treats internal entries above 4096 as nodes.",
        kernel_link=KernelLink("xa_is_node", "include/linux/xarray.h", 1262),
    ),
    Threshold(
        key="mount-hash-scan-chunk",
        group=WALKS,
        module="pakunoda.recovery.mount_hash_scan",
        attr="_CHUNK",
        unit="bytes",
        gates="Bytes of anchors per window read in the mount-hash cluster scan.",
        reason_kind="code",
        reason=(
            "A read-size bound only; each read adds a `NEIGHBOURHOOD` margin so no anchor is cut "
            "at a seam."
        ),
    ),
    Threshold(
        key="mount-namespace-max-super-blocks",
        test="tests/unit/recovery/test_mount_namespace.py",
        group=WALKS,
        module="pakunoda.recovery.mount_namespace",
        attr="MAX_SUPER_BLOCKS",
        unit="count",
        gates="Superblocks the mount-namespace walk visits.",
        reason_kind="heuristic",
        reason=(
            "A ceiling that stops a corrupt list turning into an unbounded walk; the value is not "
            "derived."
        ),
        breaks_if=(
            "Too small: a host with more entries loses the rest. Too large: a broken list is "
            "walked longer."
        ),
    ),
    Threshold(
        key="mount-namespace-max-mounts-per-list",
        test="tests/unit/recovery/test_mount_namespace.py",
        group=WALKS,
        module="pakunoda.recovery.mount_namespace",
        attr="MAX_MOUNTS_PER_LIST",
        unit="count",
        gates="Mounts read from one superblock's mount list.",
        reason_kind="heuristic",
        reason=(
            "A ceiling that stops a corrupt list turning into an unbounded walk; the value is not "
            "derived."
        ),
        breaks_if=(
            "Too small: a host with more entries loses the rest. Too large: a broken list is "
            "walked longer."
        ),
    ),
    Threshold(
        key="mount-namespace-max-mounts",
        test="tests/unit/recovery/test_mount_namespace.py",
        group=WALKS,
        module="pakunoda.recovery.mount_namespace",
        attr="MAX_MOUNTS",
        unit="count",
        gates="Mounts read in all.",
        reason_kind="heuristic",
        reason=(
            "A ceiling that stops a corrupt list turning into an unbounded walk; the value is not "
            "derived."
        ),
        breaks_if=(
            "Too small: a host with more entries loses the rest. Too large: a broken list is "
            "walked longer."
        ),
    ),
    Threshold(
        key="donor-probe-max-task-walk",
        group=WALKS,
        module="pakunoda.profile_probe",
        attr="MAX_TASK_WALK",
        unit="count",
        gates=(
            "Ceiling on the `init_task.tasks` walk the donor probe makes before it vouches for a "
            "donor."
        ),
        reason_kind="heuristic",
        reason=(
            "The code calls it larger than any plausible process count; it is below the kernel's "
            "default `pid_max` of 32768, so it is not derived."
        ),
        breaks_if=(
            "Too small: an image with more tasks on the ring than the cap refuses a correct donor. "
            "Too large: a corrupt ring is walked longer."
        ),
    ),
    Threshold(
        key="donor-max-load-attempts",
        test="tests/unit/test_donor_fetch_walk.py",
        group=WALKS,
        module="pakunoda.profile_selector",
        attr="MAX_DONOR_LOAD_ATTEMPTS",
        unit="count",
        gates="Donor files one run opens before it stops looking and reports a broken cache.",
        reason_kind="heuristic",
        reason=(
            "Rank degrades with each attempt and real damage is sparse; the value is not derived."
        ),
        breaks_if=(
            "Too small: a cache with a few unreadable files stops before a readable donor. Too "
            "large: an empty payload directory is walked candidate by candidate."
        ),
    ),
)

# -- other --------------------------------------------------------------------

_OTHER_ENTRIES = (
    Threshold(
        key="etext-hint-slack",
        group=OTHER,
        module="pakunoda.recovery.etext",
        attr="TEXT_END_HINT_SLACK",
        unit="bytes",
        gates="How far below the page-table text end `_etext` may lie.",
        reason_kind="code",
        reason=(
            "The extent is `PFN_ALIGN(_etext)` on x86_64 and `_etext` on arm64, so a page would "
            "do; 2 MiB admits a large-page leaf."
        ),
    ),
    Threshold(
        key="utsname-sweep-hits",
        test="tests/unit/recovery/test_scan.py",
        group=OTHER,
        module="pakunoda.recovery.utsname",
        attr="_MAX_SWEEP_HITS",
        unit="count",
        gates="Hits either `init_uts_ns` sweep will hold.",
        reason_kind="code",
        reason=(
            "Three orders of magnitude above the corpus; when a sweep binds it, no address is "
            "published."
        ),
    ),
    Threshold(
        key="utsname-image-span",
        group=OTHER,
        module="pakunoda.recovery.utsname",
        attr="_IMAGE_SPAN_ABOVE",
        unit="bytes",
        gates="How far past the `.rodata` anchor the `init_uts_ns` window reaches.",
        reason_kind="measured",
        reason=(
            "Clears the largest distance seen across the corpus while keeping slab copies mostly "
            "outside."
        ),
    ),
    Threshold(
        key="init-mm-scan-radius",
        test="tests/unit/test_data_symbols_init_mm.py",
        group=OTHER,
        module="pakunoda.symbol_synthesis.init_mm_scan",
        attr="_INIT_MM_SCAN_RADIUS",
        unit="bytes",
        gates="How far either side of `init_task` the `init_mm` scan looks.",
        reason_kind="measured",
        reason=(
            "The next power of two above the largest `init_task`-to-`init_mm` distance seen (4.4 "
            "MiB, x86_64 5.14.0-611.45.1.el9_7)."
        ),
        measurement="init_task_to_init_mm",
    ),
    Threshold(
        key="init-mm-scan-fallback-radius",
        test="tests/unit/test_data_symbols_init_mm.py",
        group=OTHER,
        module="pakunoda.symbol_synthesis.init_mm_scan",
        attr=None,
        literal=4,
        where="symbol_synthesis/init_mm_scan.py:148",
        unit="MiB",
        gates=(
            "The narrower radius the `init_mm` scan retries when the wide window leaves the dump's "
            "range."
        ),
        reason_kind="code",
        reason=(
            "A read that leaves the physical range raises rather than truncating; a narrower "
            "window is a smaller search, never a wrong answer, because every acceptance rule is a "
            "property of the candidate."
        ),
    ),
    Threshold(
        key="init-mm-scan-mm-count-max",
        test="tests/unit/test_data_symbols_init_mm.py",
        group=OTHER,
        module="pakunoda.symbol_synthesis.init_mm_scan",
        attr=None,
        literal=10,
        where="symbol_synthesis/init_mm_scan.py:396",
        unit="count",
        gates="Largest `mm_count` an `init_mm` candidate may hold (the range is 1..10).",
        reason_kind="heuristic",
        reason=(
            "No derivation in the code; `init_mm.mm_count` starts at 1 and lazy-TLB users raise it."
        ),
        breaks_if=(
            "Too small: a host where many CPUs borrow `init_mm` lazily is refused. Too large: a "
            "random word pair passes more easily."
        ),
    ),
    Threshold(
        key="init-mm-scan-mm-users-max",
        test="tests/unit/test_data_symbols_init_mm.py",
        group=OTHER,
        module="pakunoda.symbol_synthesis.init_mm_scan",
        attr=None,
        literal=1000,
        where="symbol_synthesis/init_mm_scan.py:398",
        unit="count",
        gates="Largest `mm_users` an `init_mm` candidate may hold (the range is 1..1000).",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: a live `init_mm` with an unusual user count is refused. Too large: a "
            "random word passes more easily."
        ),
    ),
    Threshold(
        key="init-mm-walker-pgds",
        test="tests/unit/test_init_mm_walker_confirmation.py",
        group=OTHER,
        module="pakunoda.symbol_synthesis.init_mm",
        attr="_MAX_WALKER_TESTED_PGDS",
        unit="count",
        gates="Distinct `pgd` values that get a page-table walker built to test them.",
        reason_kind="heuristic",
        reason=(
            "The walker route is for a handful of survivors, not the thousand a filter can leave; "
            "16 is not derived."
        ),
        breaks_if=(
            "Too small: the right `pgd` is behind the cap. Too large: a walker is built per decoy."
        ),
    ),
    Threshold(
        key="iomem-scan-radius",
        test="tests/unit/test_data_symbols_carved_symbols.py",
        group=OTHER,
        module=_IOMEM,
        attr="_IOMEM_SCAN_RADIUS",
        unit="bytes",
        gates="How far either side of `init_task` the `iomem_resource` scan looks.",
        reason_kind="heuristic",
        reason=(
            "A code comment says `iomem_resource` sits under 0.5 MiB from `init_task` on the "
            "validation corpus; `measurements.json` holds no such measurement."
        ),
        breaks_if=(
            "Too small: on a kernel whose `.data` places `iomem_resource` farther from `init_task` "
            "the root is never scanned. Too large: more physical memory is read and more "
            "candidates are tested."
        ),
    ),
    Threshold(
        key="iomem-min-children",
        group=OTHER,
        module=_IOMEM,
        attr="_IOMEM_MIN_CHILDREN",
        unit="count",
        gates="Top-level children that must name an `iomem_resource` candidate as parent.",
        reason_kind="code",
        reason="One back-pointer could be coincidence, and every booted kernel registers several.",
    ),
    Threshold(
        key="iomem-max-children",
        group=OTHER,
        module=_IOMEM,
        attr="_IOMEM_MAX_CHILDREN",
        unit="count",
        gates="Bound on the `iomem_resource` sibling walk.",
        reason_kind="code",
        reason=(
            "A real top-level list holds dozens to a few hundred entries; the bound only stops a "
            "cyclic chain."
        ),
    ),
    Threshold(
        key="iomem-child-name-max",
        test="tests/unit/test_data_symbols_r249.py",
        group=OTHER,
        module=_IOMEM,
        attr="_IOMEM_CHILD_NAME_MAX",
        unit="bytes",
        gates="Bytes read for a resource child's name, NUL included.",
        reason_kind="heuristic",
        reason="Device-tree resource names can exceed 64 bytes; 256 is not derived.",
        breaks_if=(
            "Too small: a long device-tree name silences the whole children derivation. Too large:"
            " costs nothing for short names."
        ),
    ),
    Threshold(
        key="iomem-min-end-bits",
        group=OTHER,
        module=_IOMEM,
        attr="_IOMEM_MIN_END_BITS",
        unit="bits",
        gates="Fewest all-ones bits `iomem_resource.end` must carry.",
        reason_kind="kernel",
        reason=(
            "`end` is the highest physical byte (-1, or the CPU's physical width on x86); 32 bits "
            "separates it from `ioport_resource` (0xffff)."
        ),
    ),
    Threshold(
        key="function-read-limit",
        group=OTHER,
        module="pakunoda.symbol_synthesis.code_reads",
        attr="_FUNCTION_READ_LIMIT",
        unit="bytes",
        gates="Bytes read from a text symbol for the code-anchored decoders.",
        reason_kind="code",
        reason=(
            "Covers an inlined `lookup_mountpoint` in `get_mountpoint`; a decode that reaches no "
            "return reports itself incomplete."
        ),
    ),
    Threshold(
        key="text-tier-min-unexported",
        test="tests/unit/test_data_symbols_r249.py",
        group=OTHER,
        module="pakunoda.symbol_synthesis.code_reads",
        attr="_TEXT_TIER_MIN_UNEXPORTED",
        unit="count",
        gates="Non-exported text symbols that prove a complete text-symbol tier filled the table.",
        reason_kind="code",
        reason=(
            "Any complete tier names tens of thousands of static functions, a `KALLSYMS=n` table "
            "only exports and a few bounds; 256 sits far from both."
        ),
    ),
    Threshold(
        key="vmcoreinfo-min-systemic-facts",
        test="tests/unit/core/test_vmcoreinfo_layout.py",
        group=OTHER,
        module="pakunoda.core.vmcoreinfo_layout",
        attr="MIN_SYSTEMIC_FACTS",
        unit="count",
        gates=(
            "Checkable facts below which a contradicting vmcoreinfo note says nothing about "
            "provenance."
        ),
        reason_kind="heuristic",
        reason=(
            "A two-fact note that disagrees twice is as likely a profile omitting a struct; 8 is "
            "not derived."
        ),
        breaks_if=(
            "Too high: a foreign note with few facts is never reported. Too low: an incomplete "
            "profile is reported as a foreign note."
        ),
    ),
    Threshold(
        key="vmcoreinfo-contradiction-fraction",
        group=OTHER,
        module="pakunoda.core.vmcoreinfo_layout",
        attr="SYSTEMIC_CONTRADICTION_FRACTION",
        unit="ratio",
        gates="Share of checked facts that must contradict before the disagreement is systemic.",
        reason_kind="code",
        reason="A foreign blob does not get one offset wrong, it gets most of them wrong.",
    ),
    Threshold(
        key="vmcoreinfo-note-read",
        group=OTHER,
        module="pakunoda.scanners.vmcoreinfo_scanner",
        attr="_NOTE_READ_BYTES",
        unit="bytes",
        gates="Text read at a vmcoreinfo candidate.",
        reason_kind="heuristic",
        reason=(
            "The code says several times the largest note seen, without turning the read into a "
            "scan; no measurement backs it. The kernel caps the note at `VMCOREINFO_BYTES` "
            "(`PAGE_SIZE`), 4 KiB on x86_64."
        ),
        kernel_link=_k("VMCOREINFO_BYTES", "include/linux/vmcore_info.h", 23),
        breaks_if=(
            "Too small: on a 16 or 64 KiB-page arm64 kernel a full note is cut and its late keys "
            "are lost. Too large: a bigger read per candidate."
        ),
    ),
    Threshold(
        key="vmcoreinfo-pattern-hits",
        group=OTHER,
        module="pakunoda.scanners.vmcoreinfo_scanner",
        attr=None,
        literal=64,
        where="scanners/vmcoreinfo_scanner.py:121",
        unit="count",
        gates="`OSRELEASE=` hits parsed as vmcoreinfo candidates.",
        reason_kind="heuristic",
        reason=(
            "The string also appears in page-cached kernel source and in format strings, so the "
            "cap leaves room for decoys outnumbering notes; the value is not derived."
        ),
        breaks_if=(
            "Too small: decoys that precede the note in physical order fill the cap. Too large: "
            "more candidates are read and parsed."
        ),
    ),
    Threshold(
        key="vmcoreinfo-results-kept",
        group=OTHER,
        module="pakunoda.scanners.vmcoreinfo_scanner",
        attr=None,
        literal=3,
        where="scanners/vmcoreinfo_scanner.py:125",
        unit="count",
        gates="Highest-confidence vmcoreinfo candidates returned.",
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "Too small: when stale copies outrank the live note, the live note is dropped. Too "
            "large: consumers see more stale copies."
        ),
    ),
    Threshold(
        key="vmcoreinfo-confidence-base",
        group=OTHER,
        module="pakunoda.scanners.vmcoreinfo_scanner",
        attr=None,
        literal=0.4,
        where="scanners/vmcoreinfo_scanner.py:173",
        unit="ratio",
        gates=(
            "Starting confidence of a vmcoreinfo candidate; each evidence item adds 0.1, capped "
            "at 0.95."
        ),
        reason_kind="heuristic",
        reason="No derivation in the code.",
        breaks_if=(
            "The value only orders candidates against each other and against other scanners' "
            "confidences; a different base shifts which consumers treat a note as strong "
            "evidence."
        ),
    ),
    Threshold(
        key="kernel-config-hits",
        group=OTHER,
        module="pakunoda.scanners.kernel_config_scanner",
        attr="MAX_CONFIG_HITS",
        unit="count",
        gates="`IKCFG_ST` hits considered.",
        reason_kind="code",
        reason=(
            "Most hits are decoys (page-cached copies of `scripts/extract-ikconfig`) that can "
            "precede the real config."
        ),
    ),
    Threshold(
        key="log-buf-len-min",
        group=OTHER,
        module="pakunoda.recovery.code_anchored",
        attr="_LOG_BUF_LEN_MIN",
        unit="bytes",
        gates="Smallest plausible printk log buffer.",
        reason_kind="kernel",
        reason="`LOG_BUF_SHIFT` in `init/Kconfig` has range 12..25.",
        kernel_link=_k("LOG_BUF_SHIFT", "init/Kconfig", 737),
    ),
    Threshold(
        key="log-buf-len-max",
        group=OTHER,
        module="pakunoda.recovery.code_anchored",
        attr="_LOG_BUF_LEN_MAX",
        unit="bytes",
        gates="Largest plausible printk log buffer.",
        reason_kind="kernel",
        reason="`LOG_BUF_LEN_MAX` in `kernel/printk/printk.c` is 2 GiB, `1 << 31` as a u32.",
        kernel_link=_k("LOG_BUF_LEN_MAX", "kernel/printk/printk.c", 526),
    ),
    Threshold(
        key="taint-enterprise-flags",
        group=OTHER,
        module="pakunoda.core.taint_flags",
        attr="_ENTERPRISE_FLAGS_COUNT",
        unit="count",
        gates="Slot count below which all-zero `taint_flags` slots are bridged.",
        reason_kind="kernel",
        reason="The enterprise `TAINT_FLAGS_COUNT`: RHEL 8/9 and SUSE pad the table to 32.",
    ),
    Threshold(
        key="taint-desc-window",
        group=OTHER,
        module="pakunoda.core.taint_flags",
        attr="_DESC_WINDOW",
        unit="bytes",
        gates="How far apart two `desc` pointers of one `taint_flags` run may lie.",
        reason_kind="code",
        reason=(
            "Above any distribution kernel's whole `.rodata`, yet it rejects direct-map, vmalloc "
            "or module pointers."
        ),
    ),
    Threshold(
        key="dump-seam-window",
        test="tests/unit/core/test_memory_dump_scan_window.py",
        group=OTHER,
        module="pakunoda.core.memory_dump",
        attr="_SEAM_WINDOW",
        unit="bytes",
        gates="How far either side of a segment seam a scan re-reads as one buffer.",
        reason_kind="code",
        reason=(
            "Bounds the longest pattern plus lookahead found across a seam; every in-tree pattern "
            "is far shorter."
        ),
    ),
    Threshold(
        key="dump-enough-distinct-pages",
        test="tests/unit/core/test_dump_viability.py",
        group=OTHER,
        module="pakunoda.core.dump_viability",
        attr="ENOUGH_DISTINCT",
        unit="count",
        gates="Distinct pages after which a dump is plainly real.",
        reason_kind="code",
        reason="Counting further would hash another gigabyte to refine a number nothing reads.",
    ),
)

THRESHOLDS: tuple[Threshold, ...] = (
    *_BANNER_ENTRIES,
    *_BTF_ENTRIES,
    *_KALLSYMS_ENTRIES,
    *_KASLR_ENTRIES,
    *_INIT_TASK_ENTRIES,
    *_LAYOUT_ENTRIES,
    *_TABLE_ENTRIES,
    *_SYSCALL_ENTRIES,
    *_EXPORT_ENTRIES,
    *_SYSTEM_MAP_ENTRIES,
    *_MODULE_ENTRIES,
    *_PROC_NET_ENTRIES,
    *_TIMEKEEPING_ENTRIES,
    *_MOUNT_ENTRIES,
    *_WALK_ENTRIES,
    *_OTHER_ENTRIES,
)
