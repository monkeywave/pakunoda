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
NO_DERIVATION = "The code gives no derivation."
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
        gates='Maximum number of "Linux version " prefixes the banner scanner examines.',
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit can exclude the live banner if copies in the printk ring and page cache "
            "precede it in physical memory. Each additional decoy costs only one regular "
            "expression match."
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
        gates="Maximum length of the banner text after the version number.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A short limit can truncate a long compiler or build string. Volatility then fails to "
            "match the recorded banner to the kernel. A larger limit is harmless because the "
            "match ends at a NUL or newline."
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
        gates="Number of bytes read at each prefix match before applying the banner pattern.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A read shorter than the prefix plus the 496-byte tail can truncate a long banner and "
            "omit its terminator. Increasing the limit adds bytes to each read."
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
        gates="Match length required for the `long_banner` evidence item.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "If the threshold is too high, genuine banners lose this evidence and rank below "
            "decoys. A low threshold gives the same evidence to format strings and fragments."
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
        gates="Match length required for the `full_banner` evidence item.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "Raising the threshold can cause genuine banners to lose this evidence and rank below "
            "decoys. Lowering it too far gives shorter copies the same rank as complete banners."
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
        gates=(
            "Initial confidence in a banner match. Each item of evidence adds 0.1, up to a "
            "maximum of 0.99."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "The score ranks banners against one another and against results from other scanners. "
            "Changing the initial value can affect which callers treat the banner as strong "
            "evidence."
        ),
    ),
    Threshold(
        key="banner-min-page-size",
        group=BANNER,
        module=_BANNER_SCANNER,
        attr="MIN_PAGE_SIZE",
        unit="bytes",
        gates="Required alignment of the VA-to-PA delta for a banner copy.",
        reason_kind="code",
        reason=(
            "All supported architectures map pages of at least this size. The image delta must be "
            "a multiple of the smallest page size."
        ),
    ),
    Threshold(
        key="banner-isolation-radius",
        group=BANNER,
        module="pakunoda.pipeline_stages.discovery_wave",
        attr="_BANNER_ISOLATION_RADIUS",
        unit="bytes",
        gates=(
            "Maximum distance from the nearest BTF or kallsyms anchor before Pakunoda classifies "
            "the selected banner as isolated."
        ),
        reason_kind="heuristic",
        reason=(
            "The code gives no derivation. The largest observed distance between a banner and "
            "kallsyms was 6.6 MiB on x86_64."
        ),
        measurement="banner_to_kallsyms",
        breaks_if=(
            "On ARM64, a genuine banner can be more than 100 MB from its BTF. A small radius can "
            "mark that banner as isolated, while a large one can leave a distant decoy "
            "undetected."
        ),
    ),
    Threshold(
        key="banner-hints-per-version",
        group=BANNER,
        module=_CONSTANTS,
        attr="MAX_BANNER_HINTS_PER_VERSION",
        unit="count",
        gates="Number of banner locations passed to the kallsyms scanner per kernel version.",
        reason_kind="code",
        reason=(
            "The copy at the lowest address often belongs to the unrelocated boot image, so "
            "Pakunoda tries several copies. It limits their number because each hint requires "
            "another search with increasing radii."
        ),
    ),
    Threshold(
        key="banner-release-span",
        group=BANNER,
        module="pakunoda.core.translate",
        attr="_RELEASE_SPAN",
        unit="bytes",
        gates=(
            "Maximum distance after `init_uts_ns` or `linux_proc_banner` at which the release "
            "string can confirm a banner copy's delta."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A narrow window can miss the release string and leave a correct delta unconfirmed. A "
            "wider one may include an unrelated release string that confirms an incorrect delta."
        ),
    ),
    Threshold(
        key="orientation-radius",
        test="tests/unit/arch/test_windows.py",
        group=BANNER,
        module="pakunoda.arch.base",
        attr="ORIENTATION_RADIUS",
        unit="bytes",
        gates="Search radius around each banner match for determining byte order.",
        reason_kind="code",
        reason=(
            "The banner, vmlinux BTF and kallsyms tables lie within a few megabytes of one "
            "another in `.rodata`. Each byte-order probe requires a scan (about 20 s per "
            "gigabyte), so Pakunoda reads only the surrounding region."
        ),
        measurement="banner_to_kallsyms",
    ),
)

# -- BTF ----------------------------------------------------------------------

_BTF_RADII_BREAKS = (
    "If all radii miss the vmlinux BTF, the scanner has to search the entire dump. Increasing the "
    "radii makes it parse more eBPF program BTF blobs per banner."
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
                "On x86_64, the banner, BTF and kallsyms typically lie a few megabytes apart. The "
                "largest observed distance between a banner and BTF on this architecture was 8.7 "
                "MiB."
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
        gates="Maximum number of magic matches held in memory during a full scan without hints.",
        reason_kind="code",
        reason=(
            "This limit controls memory use during the full scan. A multi-gigabyte image "
            "typically yields only a few thousand matches, so the scanner can normally search the "
            "entire dump before reaching the limit."
        ),
    ),
    Threshold(
        key="btf-windowed-scan-cap",
        group=BTF,
        module="pakunoda.scanners.btf_scanner",
        attr="_WINDOWED_SCAN_CAP",
        unit="count",
        gates="Match limit for BTF scans within narrowed regions or banner search radii.",
        reason_kind="code",
        reason=(
            "Each of these scans already covers a limited area. The cap therefore applies only to "
            "that window and cannot truncate the full scan."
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
        gates=(
            "Minimum fraction of printable or NUL bytes in a sample from the BTF string section."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high threshold can reject a capture with only a few damaged bytes. A low one can "
            "admit binary data that starts with NUL."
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
        reason=(
            "The code describes this as the smallest plausible kernel BTF without deriving the "
            "value."
        ),
        breaks_if=(
            "A high minimum can exclude small module or program BTF blobs that the caller needs. "
            "A low minimum allows random magic matches to pass the size check."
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
            "The limit is twice the kernel's `BTF_MAX_SIZE` for loaded BTF (16 MiB in "
            "`kernel/bpf/btf.c`). The largest observed vmlinux `.BTF` was 6.6 MiB on arm64."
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
        reason="The limit allows for the 32-byte header and leaves room for future extensions.",
        breaks_if=(
            "A low limit can cause the scanner to reject an extended header as corrupt. If the "
            "limit is too high, the scanner may accept an invalid `hdr_len` and read the sections "
            "at incorrect offsets."
        ),
    ),
    Threshold(
        key="kernel-btf-min-size",
        test="tests/unit/scanners/test_btf_scanner.py",
        group=BTF,
        module=_CONSTANTS,
        attr="KERNEL_BTF_MIN_TOTAL_SIZE",
        unit="bytes",
        gates=(
            "Minimum size at which the scanner treats a blob as vmlinux BTF rather than eBPF "
            "program BTF."
        ),
        reason_kind="heuristic",
        reason=(
            "If the search around the banner finds only smaller blobs, the scanner searches the "
            "entire dump. The code does not derive this threshold."
        ),
        breaks_if=(
            "A high threshold can misclassify a small vmlinux BTF and trigger a slow full scan. A "
            "low threshold can stop the search at a large program BTF before the scanner reaches "
            "the vmlinux BTF."
        ),
    ),
    Threshold(
        key="config-min-btf-size",
        test="tests/unit/core/test_config.py",
        group=BTF,
        module=_CONFIG,
        attr="PakunodaConfig.min_btf_size_bytes",
        unit="bytes",
        gates="Default minimum BTF size. You can override this setting.",
        reason_kind="heuristic",
        reason="Matches `BTF_MIN_SIZE`.",
        breaks_if="The same effects apply as for `btf-min-size`.",
    ),
    Threshold(
        key="config-max-btf-size",
        test="tests/unit/core/test_config.py",
        group=BTF,
        module=_CONFIG,
        attr="PakunodaConfig.max_btf_size_bytes",
        unit="bytes",
        gates="Default maximum BTF size. You can override this setting.",
        reason_kind="kernel",
        reason=(
            "Matches `BTF_MAX_SIZE`, which is twice the kernel limit of the same name (16 MiB in "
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
        gates="Minimum type count for the named-type integrity check.",
        reason_kind="heuristic",
        reason=(
            "A few types provide too little evidence to assess a table. The code gives no "
            "derivation for the exact count."
        ),
        breaks_if=(
            "A high minimum can exempt a small table whose entries the parser has misaligned. If "
            "the minimum is too low, the check can reject a valid small table with few names."
        ),
    ),
    Threshold(
        key="btf-integrity-min-named",
        group=BTF,
        module="pakunoda.parsers.btf.parser",
        attr="BTFParser._INTEGRITY_MIN_NAMED",
        unit="count",
        gates="Minimum number of named types required in a BTF table subject to the check.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum can reject a valid table with few named types. A low minimum may "
            "admit meaningless types from an incorrect parse."
        ),
    ),
    Threshold(
        key="btf-integrity-min-type-bytes",
        group=BTF,
        module="pakunoda.parsers.btf.parser",
        attr="BTFParser._INTEGRITY_MIN_TYPE_BYTES",
        unit="bytes",
        gates=(
            "Type-section size at which the integrity check applies even if parsing stopped early."
        ),
        reason_kind="code",
        reason=(
            "Without this size check, a parser that loses its position at type 5 in a "
            "multi-megabyte blob could return too few types to trigger any integrity check."
        ),
    ),
    Threshold(
        key="btf-max-resolve-depth",
        test="tests/unit/generators/test_isf_generator.py",
        group=BTF,
        module="pakunoda.parsers.btf.parser",
        attr="MAX_RESOLVE_DEPTH",
        unit="count",
        gates="Maximum depth of a type-reference chain in the BTF parser.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit truncates long chains of qualifiers or typedefs and leaves the emitted "
            "type unresolved. A high limit increases the work required to stop a cycle in corrupt "
            "BTF."
        ),
    ),
    Threshold(
        key="arch-name-matches",
        test="tests/unit/arch/test_btf_names.py",
        group=BTF,
        module="pakunoda.arch.btf_names",
        attr="MINIMUM_ARCH_NAME_MATCHES",
        unit="count",
        gates="Minimum number of matching BTF identifiers needed to identify an architecture.",
        reason_kind="code",
        reason=(
            "The threshold exceeds the size of an entire unrelated UAPI block (five `s390_*` KVM "
            "members or seven `ccw_` helpers). A kernel built for the architecture typically "
            "provides hundreds of matches."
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
            "This is `sizeof(struct btf_header)` before Linux 7.1 added `layout_off` and "
            "`layout_len`."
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
            "Step size when searching for the BTF magic in both narrowed regions and windows "
            "around the banner."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A larger step can miss a blob aligned to 4 bytes but not to a wider boundary. A "
            "smaller step adds magic matches that require validation without improving detection."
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
            "The string section can end at any byte. If another section follows, the encoder pads "
            "the length to a multiple of 4. A random offset still falls within this window with "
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
            "Number of bytes sampled from the string section to check the printable fraction and "
            "count kernel fingerprints."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A short sample can omit kernel type names near the end of the section, reducing both "
            "the fingerprint count and confidence in the vmlinux BTF. A larger sample requires a "
            "longer read for each magic match."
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
        gates="Minimum number of kernel type names required for `strong_kernel_fingerprint`.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "With a high threshold, a sample containing few names may fail to identify the "
            "vmlinux BTF as a strong match. A low threshold can give the same rating to eBPF "
            "program BTF that names a few kernel types."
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
            "Initial confidence in a BTF candidate with valid magic and header. A valid string "
            "section adds 0.2. The score increases by 0.1 at each of 1, 3, 5 and 8 fingerprints."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "The score ranks BTF candidates against one another and against results from other "
            "scanners. Changing the initial value can affect which callers treat a candidate as "
            "strong evidence."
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
            "The code gives no derivation. The current score reaches at most 0.9, so the cap has "
            "no effect."
        ),
        breaks_if=(
            "A cap below 0.9 can give the strongest candidates equal scores. A cap of 1.0 could "
            "imply certainty if further increments were added."
        ),
    ),
)

# -- kallsyms -----------------------------------------------------------------

_HINT_BREAKS = (
    "Small radii can miss this copy at every step. Larger radii increase the work at each step "
    "for every hint."
)
_TOKEN_BOUND_BREAKS = (
    "A narrow range may exclude a genuine `token_index` and prevent detection of the byte order "
    "or table. A wide range can admit random arrays as a `token_index`."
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
                "The banner, BTF and kallsyms typically lie a few megabytes apart. The search "
                "radius increases because the canonical kallsyms copy in `.rodata` on arm64 can "
                "lie far from the banner copies. On x86_64, the largest observed distance between "
                "a banner and kallsyms was 6.6 MiB."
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
        gates="Number of BTF blob locations used as starting points for the kallsyms search.",
        reason_kind="code",
        reason=(
            "Each hint requires a search with increasing radii. Passing the location of every "
            "eBPF program BTF would account for most of the runtime."
        ),
    ),
    Threshold(
        key="kallsyms-max-token-len",
        test="tests/unit/scanners/test_kallsyms_long_tokens.py",
        group=KALLSYMS,
        module=_CONSTANTS,
        attr="KALLSYMS_MAX_TOKEN_LEN",
        unit="bytes",
        gates="Maximum length of a single token in the kallsyms token table.",
        reason_kind="measured",
        reason=(
            "The kernel imposes no limit. The longest observed token had length 47 on a 6.14 "
            "kernel with `CONFIG_RUST`, where mangled names compress into long tokens."
        ),
    ),
    Threshold(
        key="kallsyms-slow-path-token-len",
        test="tests/unit/scanners/test_kallsyms_long_tokens.py",
        group=KALLSYMS,
        module=_CONSTANTS,
        attr="KALLSYMS_SLOW_PATH_TOKEN_LEN",
        unit="bytes",
        gates="Token length limit used only by the slower forward parser.",
        reason_kind="code",
        reason=(
            "At 47, the parser reads much further into ordinary string tables, roughly tripling "
            "the scan time. The fast path detects tables with longer tokens."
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
            reason=NO_DERIVATION,
            breaks_if=_TOKEN_BOUND_BREAKS,
            test="tests/unit/arch/test_orientation.py" if attr == "_LAST_TOKEN_MAX" else None,
        )
        for key, attr, gates in (
            (
                "token-index-first-min",
                "_FIRST_TOKEN_MIN",
                "Minimum offset of the first token in a valid `token_index`.",
            ),
            (
                "token-index-first-max",
                "_FIRST_TOKEN_MAX",
                "Maximum offset of the first token in a valid `token_index`.",
            ),
            (
                "token-index-last-min",
                "_LAST_TOKEN_MIN",
                "Minimum offset in the last `token_index` entry.",
            ),
            (
                "token-index-last-max",
                "_LAST_TOKEN_MAX",
                "Maximum offset in the last `token_index` entry.",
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
            reason=NO_DERIVATION,
            breaks_if=breaks,
            test="tests/unit/scanners/test_kallsyms_markers.py",
        )
        for key, attr, gates, breaks in (
            (
                "kallsyms-marker-min-step",
                "_MIN_MARKER_DIFF",
                "Smallest step between consecutive markers (compressed bytes per 256 symbols).",
                (
                    "A high minimum rejects tables of short names. A low one can admit small "
                    "arrays of integers as markers."
                ),
            ),
            (
                "kallsyms-marker-max-step",
                "_MAX_MARKER_DIFF",
                "Largest step between consecutive markers.",
                (
                    "A low maximum can exclude tables with long names, such as Rust symbols. A "
                    "high one may admit unrelated arrays as markers."
                ),
            ),
            (
                "kallsyms-marker-max-value",
                "_MAX_MARKER_VALUE",
                "Largest offset a marker may hold.",
                (
                    "A low limit rejects a very large `kallsyms_names` section. A high limit may "
                    "let invalid words pass as markers."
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
        gates=(
            "Distance searched below `kallsyms_token_table` on the first attempt to locate the "
            "markers."
        ),
        reason_kind="measured",
        reason=(
            "On more than 90 % of kernels, the markers are adjacent to the token table, so a "
            "short, inexpensive search suffices."
        ),
    ),
    Threshold(
        key="kallsyms-markers-window-wide",
        test="tests/unit/scanners/test_kallsyms_markers.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MARKERS_WINDOW_WIDE",
        unit="bytes",
        gates="Size of the search window on the second attempt to locate the markers.",
        reason_kind="code",
        reason=(
            "In kernels 6.2 and 6.3, `kallsyms_seqs_of_names` occupies about 3 bytes per symbol "
            "between the markers and the token table. This window accommodates 650,000 symbols."
        ),
    ),
    Threshold(
        key="kallsyms-min-num-syms-scan",
        test="tests/unit/scanners/test_kallsyms_forward_address_table.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MIN_NUM_SYMS_SCAN",
        unit="count",
        gates="Minimum value of a candidate `num_syms` during the forward scan.",
        reason_kind="heuristic",
        reason="Real kernels have at least this many symbols. The code gives no derivation.",
        breaks_if=(
            "A high minimum can exclude a small embedded kernel. A low one can admit small "
            "integers as `num_syms`."
        ),
    ),
    Threshold(
        key="kallsyms-max-relative-offset",
        test="tests/unit/scanners/test_kallsyms_backward_address_table.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MAX_RELATIVE_OFFSET",
        unit="bytes",
        gates="Maximum absolute value of a relative `kallsyms_offsets` entry.",
        reason_kind="heuristic",
        reason=(
            "The code gives no derivation. The largest observed value of `_end - _text` was 60.2 "
            "MiB on x86_64."
        ),
        measurement="image_span",
        breaks_if=(
            "A low limit excludes distant symbols in large images and causes the check to reject "
            "the table. A high limit may admit arbitrary 32-bit arrays as offsets."
        ),
    ),
    Threshold(
        key="kallsyms-seqs-sample",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_SEQS_SAMPLE",
        unit="count",
        gates="Number of `kallsyms_seqs_of_names` entries used to accept or reject a candidate.",
        reason_kind="code",
        reason=(
            "The first entry rules out an incorrect container. The sample size therefore limits "
            "only the cost of confirming a valid one."
        ),
    ),
    Threshold(
        key="kallsyms-zero-shift-probe",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_ZERO_SHIFT_PROBE",
        unit="bytes",
        gates="Offset added to a candidate link base before calculating the implied slide.",
        reason_kind="code",
        reason=(
            "On AArch64, 16 MiB exceeds the 64 KiB `_TEXT_OFFSET` gap. Since 16 MiB is a multiple "
            "of every modelled KASLR alignment, the resulting change is exactly 16 MiB."
        ),
    ),
    Threshold(
        key="kallsyms-min-image-span",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MIN_IMAGE_SPAN",
        unit="bytes",
        gates="Minimum span between the lowest and highest addresses in a kallsyms table.",
        reason_kind="heuristic",
        reason=(
            "Below this limit, the candidate is too small to represent a kernel. The code gives "
            "no derivation."
        ),
        breaks_if=(
            "A high minimum excludes small kernels. A low minimum can admit a table fragment as a "
            "kernel."
        ),
    ),
    Threshold(
        key="kallsyms-max-image-span",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MAX_IMAGE_SPAN",
        unit="bytes",
        gates="Maximum span between the lowest and highest addresses in a kallsyms table.",
        reason_kind="heuristic",
        reason=(
            "Beyond this limit, the offsets no longer describe a single image. The code gives no "
            "derivation. The largest observed value of `_end - _text` was 60.2 MiB on x86_64."
        ),
        measurement="image_span",
        breaks_if=(
            "A low maximum rejects large images. A high one can admit offsets that mix kernel "
            "image and module addresses."
        ),
    ),
    Threshold(
        key="kallsyms-token-index-sweep-cap",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_TOKEN_INDEX_SWEEP_CAP",
        unit="count",
        gates="Maximum number of raw `token_index` matches retained per region.",
        reason_kind="measured",
        reason=(
            "The limit exceeds the highest match count observed in a full image scan, which came "
            "from a non-Linux image. It therefore avoids truncating a genuine scan."
        ),
    ),
    Threshold(
        key="kallsyms-percpu-sample",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_PERCPU_DETECT_SAMPLE",
        unit="count",
        gates="Number of entries inspected to detect ABSOLUTE_PERCPU encoding.",
        reason_kind="code",
        reason=(
            "A single negative entry is sufficient. In text-only tables, negative entries start "
            "at index 0, so the scanner needs to inspect only the start of the table."
        ),
    ),
    Threshold(
        key="kallsyms-token-table-gap",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MAX_TOKEN_TABLE_GAP",
        unit="bytes",
        gates="Maximum padding tested between the end of a token table and its index.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A small limit can cause the fast path to miss builds with wider alignment padding. A "
            "larger one increases the number of unrelated table and index combinations it tries."
        ),
    ),
    Threshold(
        key="kallsyms-token-step-agreement",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MIN_TOKEN_STEP_AGREEMENT",
        unit="ratio",
        gates="Fraction of `token_index` steps that a reconstructed token table must explain.",
        reason_kind="heuristic",
        reason=(
            "A valid table accounts for all 255 steps. The tolerance allows for acquisition "
            "damage, although the code does not derive its exact size."
        ),
        breaks_if=(
            "A high threshold rejects a table with only a few damaged bytes. A low threshold may "
            "accept an incorrect reconstruction."
        ),
    ),
    Threshold(
        key="kallsyms-slow-path-overlap",
        test="tests/unit/scanners/test_kallsyms_candidate_spans.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_SLOW_PATH_OVERLAP_BYTES",
        unit="bytes",
        gates="Overlap between consecutive chunks on the slow path.",
        reason_kind="code",
        reason=(
            "The overlap keeps a token table and its 512-byte `token_index` together across a "
            "chunk boundary."
        ),
    ),
    Threshold(
        key="kallsyms-min-kernel-num-symbols",
        test="tests/unit/scanners/test_kallsyms_forward_address_table.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MIN_KERNEL_NUM_SYMBOLS",
        unit="count",
        gates="Minimum symbol count required to stop the search early.",
        reason_kind="measured",
        reason=(
            "Production kernels export 80,000 to 300,000 symbols. A count well below 10,000 "
            "almost always indicates a partial decode or a fragment."
        ),
    ),
    Threshold(
        key="kallsyms-implausible-base-candidates",
        test="tests/unit/scanners/test_kallsyms_relative_base_prefilter.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_MAX_IMPLAUSIBLE_BASE_SLOT_CANDIDATES",
        unit="count",
        gates="Number of implausible `num_syms` candidates tested during the backward scan.",
        reason_kind="measured",
        reason=(
            "For a self-relative table from Linux 7.0, the correct candidate ranked 12th. A limit "
            "of 256 leaves a margin of about 20 times that rank."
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
            "Since 6.1, `KSYM_NAME_LEN` has been 512 (previously 128). There is no margin. "
            "Increase the limit if the kernel increases it."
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
        gates=(
            "Maximum shift at which the parser consumes a continuation byte for the name length."
        ),
        reason_kind="code",
        reason=(
            "A valid entry needs at most two length bytes. The bound prevents a sequence of 0xFF "
            "bytes from producing an arbitrarily large integer."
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
        gates="Minimum confidence required to end the search early for a table of kernel size.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low threshold lets a weak match near a banner stop the wider search. A high "
            "threshold can force the full fallback search on every run."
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
        gates=(
            "Minimum number of known symbols decoded from a candidate start of the names array in "
            "the initial search range."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high threshold may exclude a correct start with few recognisable names. A low one "
            "can admit a misaligned start that produces meaningless names."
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
        gates=(
            "Minimum number of known symbols decoded from a candidate start of the names array on "
            "the unrestricted retry."
        ),
        reason_kind="heuristic",
        reason="The retry uses a stricter check. The code gives no derivation for this value.",
        breaks_if=(
            "A high threshold can exclude a valid table found only on the second attempt. A low "
            "one allows the wider search to accept noise."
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
        gates="Fraction of `num_syms` that the scanner must decode before using the table.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high threshold discards tables with damaged pages. A low one may allow a partial "
            "decode to confirm an incorrect `num_syms`."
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
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum excludes small kernels. A low minimum allows small integers to pass "
            "as `num_syms`."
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
            "The code gives no derivation. The highest observed number of text symbols in a "
            "System.map was 128,752 on x86_64."
        ),
        measurement="text_symbol_count",
        breaks_if=(
            "A low maximum can exclude very large kernels. A high one may admit large, unrelated "
            "words as `num_syms`."
        ),
    ),
    Threshold(
        key="config-max-scan-results",
        test="tests/unit/scanners/test_btf_scanner.py",
        group=KALLSYMS,
        module=_CONFIG,
        attr="PakunodaConfig.max_scan_results_per_scanner",
        unit="count",
        gates="Maximum number of candidate offsets returned by a scanner.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "If too many decoys precede the correct candidate, a low limit excludes it. A higher "
            "limit increases the number of candidates to validate."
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
            "The kernel writes the tokens consecutively. A token of length L occupies L + 1 "
            "bytes, so the maximum step is `KALLSYMS_MAX_TOKEN_LEN + 1`."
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
            "Number of `u16` entries after `values[0]` constrained by the full-image "
            "`token_index` search pattern."
        ),
        reason_kind="code",
        reason=(
            "Entry k cannot exceed k times the maximum token step. Consequently, `0xFF // step` "
            "is the last index for which the high byte must be zero. Applying the low-byte "
            "restriction beyond this point would exclude valid tables."
        ),
    ),
    Threshold(
        key="kallsyms-candidate-tile",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_CANDIDATE_TILE_BYTES",
        unit="bytes",
        gates="Block size used to filter candidates on the slow path.",
        reason_kind="code",
        reason=(
            "Any block at least as large as the widest token table suffices. The smallest such "
            "page is 4 KiB, which aligns the blocks with the runs of zero pages the filter skips."
        ),
    ),
    Threshold(
        key="kallsyms-slow-path-chunk",
        test="tests/unit/scanners/test_kallsyms_scanner.py",
        group=KALLSYMS,
        module=_KALLSYMS_SCANNER,
        attr="_SLOW_PATH_CHUNK_BYTES",
        unit="bytes",
        gates="Number of bytes read per chunk during the slow forward parse of the token table.",
        reason_kind="heuristic",
        reason=(
            "The code requires only that the chunk size exceed the 8 KiB overlap so the scanner "
            "advances. It gives no derivation for the size itself."
        ),
        breaks_if=(
            "In small chunks, the scanner rereads a larger fraction of each chunk. Larger chunks "
            "require more memory per read and increase the time between deadline checks."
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
                "First offset from `kallsyms_num_syms` tested for the start of `kallsyms_names`.",
                "`scripts/kallsyms.c` emits `.balign 8` before each label on 64-bit builds.",
                362,
            ),
            (
                1,
                "kallsyms-names-start-narrow",
                "Second offset from `kallsyms_num_syms` tested for the start of `kallsyms_names`.",
                (
                    "The count is a `u32`. On 32-bit builds, `scripts/kallsyms.c` emits `.balign "
                    "4`. Linux 7.0 on x86_64 also places the names at +4."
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
            "Initial confidence in a decoded kallsyms table. Each symbol required by Volatility "
            "and found in the table adds 0.05, up to a total bonus of 0.4. The overall limit is "
            "0.95."
        ),
        reason_kind="heuristic",
        reason=(
            "The code gives no derivation. Even with the maximum bonus of 0.4, the initial score "
            "increases to only 0.9."
        ),
        breaks_if=(
            "The score ranks tables against one another and against results from other scanners. "
            "Changing the initial value can affect which callers treat the table as strong "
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
            "According to the code, the markers are adjacent to the token table on more than 90 % "
            "of kernels. It gives no derivation for the limit."
        ),
        breaks_if=(
            "If the padding exceeds the window, the scanner has to use the slower unrestricted "
            "search. Increasing the window adds possible gap positions, each of which requires a "
            "backward walk."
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
            "Minimum number of entries in a run of `kallsyms_markers`. Both the adjacent and "
            "unrestricted searches use this minimum."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum can exclude kernels with fewer than 50 × 256 symbols. A low one may "
            "admit short, increasing sequences in unrelated data as markers."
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
        gates=(
            "Minimum `kallsyms_num_syms` value near the start of the names array estimated from "
            "the markers."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum excludes the correct count for a small kernel. With few markers, a "
            "low minimum can admit small integers near the estimate."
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
        gates="Number of names expanded to score a candidate start of the names array.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "With too few known names, the scanner cannot distinguish a valid start from a "
            "misaligned one. A larger sample requires more decoding for each candidate."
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
            "Divisor applied to the symbol count estimated from the markers to obtain the narrow "
            "`num_syms` range (±10 %)."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A large divisor narrows the range. If the count falls outside it, the scanner has to "
            "search the full configured range. A small divisor admits more incorrect counts."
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
        gates="Minimum half-width of the narrow `num_syms` range.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A small half-width can exclude the correct count for a small kernel. A large one "
            "removes the benefit of restricting the search."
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
        gates=(
            "Number of entries sampled from the middle of an address array to identify its format."
        ),
        reason_kind="heuristic",
        reason=(
            "On x86_64 with `ABSOLUTE_PERCPU`, the first entries contain per-CPU offsets. The "
            "scanner therefore samples the middle of the array. The code does not derive the "
            "sample size."
        ),
        breaks_if=(
            "A few unusual entries can determine the format in a small sample. A large sample "
            "requires more reads and may extend into the per-CPU offsets of a short table."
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
            "Required fraction of the middle sample that must resolve to kernel VAs for an "
            "inferred `relative_base`, in quarters (3 of 4)."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high threshold can exclude a valid base if some entries fall outside the range. A "
            "low one may admit an incorrect base that maps only part of the sample into kernel "
            "space."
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
            "Fraction of the sample that must meet the address-format condition, in quarters (3 "
            "of 4)."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high threshold can reject the correct format if some pages are damaged. A low one "
            "can accept a similar format that fits only part of the sample."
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
        gates="Required alignment of the KASLR slide on x86_64.",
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
        gates="Required alignment of the KASLR slide on i386.",
        reason_kind="kernel",
        reason=(
            "This is the x86 default for `PHYSICAL_ALIGN` in `arch/x86/Kconfig`. Since the two "
            "link bases differ by 0x00F00000, the 2 MiB alignment distinguishes them. The check "
            "rejects slides with finer alignment."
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
        gates="Required alignment of the KASLR slide on arm64.",
        reason_kind="kernel",
        reason=(
            "On arm64, the kernel randomises its VA in steps of `SEGMENT_ALIGN`, which is 64 KiB "
            "for 4 KiB and 16 KiB pages."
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
        gates="Lower bound of the x86_64 kernel text window.",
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
        reason="Add the 1 GiB `KERNEL_IMAGE_SIZE` of a KASLR build to `__START_KERNEL_map`.",
        kernel_link=_k("KERNEL_IMAGE_SIZE", "arch/x86/include/asm/page_64_types.h", 96),
    ),
    Threshold(
        key="x86-64-modules-low",
        group=KASLR,
        module=_X86_64,
        attr="_X86_64_MODULES_VA_RANGE",
        index=0,
        unit="VA",
        gates="Lower bound of the x86_64 module region.",
        reason_kind="kernel",
        reason=(
            "The kernel defines `MODULES_VADDR = __START_KERNEL_map + KERNEL_IMAGE_SIZE`. Using "
            "the 512 MiB size of a non-KASLR build accommodates both layouts."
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
        gates=(
            "Maximum value of `_etext - _stext` accepted when measuring text via the x86_64 page "
            "tables."
        ),
        reason_kind="measured",
        reason=(
            "The limit is twice the largest observed x86_64 `.text` size (observed range 16–32 "
            "MiB). A walk that extends into modules therefore falls outside the range."
        ),
    ),
    Threshold(
        key="arm64-max-text-span",
        group=KASLR,
        module=_AARCH64,
        attr="_AARCH64_MAX_KERNEL_TEXT_SPAN",
        unit="bytes",
        gates=(
            "Maximum value of `_etext - _stext` accepted when measuring text via the arm64 page "
            "tables."
        ),
        reason_kind="measured",
        reason="As on x86_64, the limit is twice the largest observed kernel `.text` size.",
    ),
    Threshold(
        key="arm64-image-reach",
        test="tests/unit/arch/test_arch.py",
        group=KASLR,
        module=_AARCH64,
        attr="_AARCH64_IMAGE_REACH",
        unit="bytes",
        gates="Maximum extent of the arm64 kernel image above `KIMAGE_VADDR`.",
        reason_kind="measured",
        reason=(
            "The largest observed image (6.8.5-301.fc40.aarch64) ends 59.4 MiB above its base. "
            "The lowest observed module allocation lies about 385 MiB above the base. A low limit "
            "excludes valid image addresses from translation, while a high one can apply the "
            "image delta to a vmalloc address."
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
        gates="Maximum extent of the i386 image above its published base.",
        reason_kind="measured",
        reason=(
            "The limit is about 1.9 times the largest observed `_end - _text` (17.2 MiB on "
            "6.1.0-50-686-pae) and remains well below module space."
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
        gates="Additional range above the i386 link base to accommodate KASLR slides.",
        reason_kind="measured",
        reason=(
            "The largest observed slide was 128 MiB. A range of 160 MiB adds two 16 MiB slots. "
            "Even with the image extent included, it ends below the lowest observed vmalloc base."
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
            "This is the lowest `high_memory` value observed in the corpus. The actual value is "
            "specific to the machine."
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
            "Minimum number of symbols that a vmcoreinfo note must share with kallsyms before "
            "Pakunoda promotes its `KERNELOFFSET`."
        ),
        reason_kind="code",
        reason=(
            "With only one shared symbol, the agreement check always passes. Two symbols are the "
            "minimum needed to detect conflicting deltas."
        ),
    ),
    Threshold(
        key="x86-64-default-stext",
        test="tests/unit/arch/test_arch.py",
        group=KASLR,
        module=_REGISTRY,
        attr="X86_64.default_stext",
        unit="VA",
        gates=(
            "Reference `_stext` address for calculating the x86_64 slide, taken from a kernel "
            "without KASLR."
        ),
        reason_kind="kernel",
        reason=(
            "Add the default `CONFIG_PHYSICAL_START` of 0x1000000 to `__START_KERNEL_map`. "
            "According to the code, all major distributions retain this default."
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
        gates="Address of `_stext` on arm64 without KASLR for `VA_BITS=48` after 6.6.",
        reason_kind="kernel",
        reason=(
            "Add the 64 KiB offset between `_text` and `_stext` to `KIMAGE_VADDR` (`MODULES_END` "
            "with a 2 GiB `MODULES_VSIZE`). The code identifies this as the most common layout. "
            "Other address widths and kernel releases use different link addresses."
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
            "The `.head.text` section starts at `_text`. The kernel aligns `.text`, which starts "
            "at `_stext`, to `SEGMENT_ALIGN` (64 KiB)."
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
            "Linux 2.6.26 links `_text` at `PAGE_OFFSET` plus the former `CONFIG_PHYSICAL_START` "
            "default of 1 MiB. This default no longer appears in the current kernel source."
        ),
    ),
    Threshold(
        key="x86-32-modern-link-base",
        test="tests/unit/arch/test_x86_32.py",
        group=KASLR,
        module=_X86_32,
        attr="_X86_32_MODERN_LINK_BASE",
        unit="VA",
        gates=(
            "Current i386 link base for `_text`. From 4.19 onwards, the scanner tries only this "
            "base."
        ),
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
        gates=(
            "Minimum number of independent observations required to establish a per-CPU section "
            "base."
        ),
        reason_kind="heuristic",
        reason=(
            "Requiring two observations prevents a single name collision between a BTF variable "
            "and an unrelated kernel symbol from determining the address frame."
        ),
        breaks_if=(
            "With a minimum of 1, a name collision can establish the per-CPU frame. A high "
            "minimum can leave kernels that provide little per-CPU evidence without a frame, "
            "causing Pakunoda to reject the section."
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
            "Number of distinct kallsyms anchors that must yield the same base before Pakunoda "
            "places the variables of a BTF DATASEC section. Any disagreement rules out the "
            "section."
        ),
        reason_kind="heuristic",
        reason=(
            "A single anchor always agrees with itself. As the module comment explains, a "
            "meaningful comparison requires at least two independent anchors that agree to the "
            "byte."
        ),
        breaks_if=(
            "A minimum of 1 lets one name collision determine the location of every variable in "
            "the section. A high minimum can exclude sections for which kallsyms lists few "
            "globals."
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
        reason="The boot protocol defines the offset in `struct arm64_image_header`.",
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
        reason="The boot protocol defines the offset in `struct arm64_image_header`.",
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
            "The limit is 2.5 times the largest gap measured in the ground-truth profiles (51.2 "
            "MiB on arm64 6.8). It distinguishes the running kernel from a second copy of the "
            "image that never booted."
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
            "Maximum `task_struct` size used when matching self-pointers and windows to a base."
        ),
        reason_kind="measured",
        reason=(
            "The largest `task_struct` in the corpus is 14,016 bytes (x86_64 6.14), leaving a "
            "margin of 2 %. The positions subject to this limit lie several kilobytes before "
            "`thread`, which `sched.h` requires to be the last member on x86."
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
        gates="Maximum distance a validated candidate may precede the base of a `task_struct`.",
        reason_kind="code",
        reason=(
            "The validator looks no further back from `comm` than this distance, so the limit "
            "cannot exclude a genuine candidate."
        ),
    ),
    Threshold(
        key="min-validator-backward-span",
        test="tests/unit/test_init_task_donor_layout.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="MIN_VALIDATOR_BACKWARD_SPAN",
        unit="bytes",
        gates="Minimum size of the window the validator reads backwards from `comm`.",
        reason_kind="heuristic",
        reason=(
            "The checks share this lower limit for a window large enough to contain `pid`. The "
            "code gives no derivation."
        ),
        breaks_if=(
            "A high minimum prevents a donor with a small `task_struct` from narrowing the "
            "window. A low one permits reads of windows too short to contain `pid`, which cannot "
            "match."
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
        gates=(
            "Lower end of the typical `offsetof(comm) - offsetof(pid)` range. Pakunoda logs it "
            "without using it to accept or reject a candidate."
        ),
        reason_kind="measured",
        reason="The lowest value in the ground-truth corpus comes from i386.",
    ),
    Threshold(
        key="comm-to-pid-max",
        test="tests/unit/test_init_task_donor_layout.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="COMM_TO_PID_DISTANCE_RANGE",
        index=1,
        unit="bytes",
        gates=(
            "Upper end of the typical `offsetof(comm) - offsetof(pid)` range. Pakunoda logs it "
            "without using it to accept or reject a candidate."
        ),
        reason_kind="measured",
        reason="The value comes from the ground-truth corpus.",
    ),
    Threshold(
        key="sweep-backward-span",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="_SWEEP_BACKWARD_SPAN",
        unit="bytes",
        gates="Search distance below the validated candidate for self-pointers.",
        reason_kind="measured",
        reason=(
            "The window covers `offsetof(task_struct, pid)` and is about 1.5 times the largest "
            "observed offset."
        ),
    ),
    Threshold(
        key="sweep-forward-span",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="_SWEEP_FORWARD_SPAN",
        unit="bytes",
        gates="Distance searched beyond `comm` for self-pointers.",
        reason_kind="heuristic",
        reason=(
            "Stage A uses the `list_head` fields near the end of the structure for voting. The "
            "inherited limit covers these fields but has not been calibrated."
        ),
        breaks_if=(
            "A narrow window excludes the last `list_head` fields and reduces the number of votes "
            "in Stage A. A wide one can include self-pointers from the next object."
        ),
    ),
    Threshold(
        key="max-sweep-window",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="_MAX_SWEEP_WINDOW",
        unit="bytes",
        gates="Maximum size of the entire search window for callers outside the main path.",
        reason_kind="heuristic",
        reason="The margin comes from an earlier implementation and has no derivation.",
        breaks_if=(
            "A low maximum can exclude a valid window. A high maximum lets an invalid request "
            "read a large region before the check rejects it."
        ),
    ),
    Threshold(
        key="self-base-search-backward",
        test="tests/unit/test_init_task_self_reference.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_SEARCH_BACKWARD",
        unit="bytes",
        gates="Search distance below a `swapper/0` match for the base of the structure.",
        reason_kind="measured",
        reason="Across the corpus, `comm` lies 1.2–3.2 KB from the start of `task_struct`.",
    ),
    Threshold(
        key="self-base-search-forward",
        test="tests/unit/test_init_task_self_reference.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_SEARCH_FORWARD",
        unit="bytes",
        gates="Minimum distance between a candidate base and the `comm` match.",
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
        gates=(
            "Distance within which a reference to a candidate base counts as internal to the "
            "structure."
        ),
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
        reason=(
            "For children of PID 0, `real_parent == &init_task`. The code does not derive the "
            "window width."
        ),
        breaks_if=(
            "If no child of PID 0 lies within the window, the running copy receives no external "
            "reference. A wider window increases the amount of data read per candidate."
        ),
    ),
    Threshold(
        key="self-base-min-span",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="_SELF_BASE_MIN_SPAN",
        unit="bytes",
        gates=(
            "Minimum external search window retained when a read crosses a physical memory range "
            "boundary."
        ),
        reason_kind="heuristic",
        reason=(
            "A smaller window may not contain the entire structure. The code gives no derivation."
        ),
        breaks_if=(
            "A high minimum can prevent the window from shrinking enough for the read to succeed "
            "at the boundary. A low one can leave too little room for the structure."
        ),
    ),
    Threshold(
        key="self-base-min-self-pointers",
        test="tests/unit/test_init_task_self_reference.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_MIN_SELF_POINTERS",
        unit="count",
        gates="Minimum number of self-pointers required when no other evidence locates the base.",
        reason_kind="measured",
        reason=(
            "The fields `real_parent`, `parent` and `group_leader` all contain `&init_task`. The "
            "correct base therefore receives 3 votes, while other bases receive at most 2."
        ),
    ),
    Threshold(
        key="self-base-min-readback-pointers",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_MIN_READBACK_POINTERS",
        unit="count",
        gates=(
            "Minimum number of self-pointers required when a symbol or the page tables already "
            "locate the base."
        ),
        reason_kind="code",
        reason=(
            "Since this evidence establishes the base, the count only needs to confirm the head "
            "of a task structure (two empty `list_head` objects)."
        ),
    ),
    Threshold(
        key="self-base-min-external-refs",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="SELF_BASE_MIN_EXTERNAL_REFS",
        unit="count",
        gates="Minimum number of external references required to identify the running copy.",
        reason_kind="code",
        reason="A copy with no incoming references belongs to a kernel image that never booted.",
    ),
    Threshold(
        key="init-task-comm-hits",
        test="tests/unit/test_probes_init_task_decision.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="DEFAULT_MAX_HITS",
        unit="count",
        gates="Number of `comm` matches scored by default.",
        reason_kind="heuristic",
        reason=(
            "A memory image can contain several kernel copies. The code gives no derivation for "
            "the count."
        ),
        breaks_if=(
            "A low limit may exclude the running copy from scoring. A higher limit increases the "
            "number of candidates to score."
        ),
    ),
    Threshold(
        key="bare-swapper-hits",
        test="tests/unit/test_probes_init_task_decision.py",
        group=INIT_TASK,
        module=_INIT_TASK,
        attr="MAX_BARE_COMM_HITS",
        unit="count",
        gates=(
            "Maximum number of matches retained for the bare task name `swapper`. Matches for "
            "`swapper/0` have no limit."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "On kernels from the 2.6 series, the idle task can have the name `swapper`. If decoys "
            "fill the quota first, Pakunoda drops the genuine match. A higher limit increases the "
            "number of candidates to score."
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
            "Required alignment of the `init_task` base. The field vote and the heuristic "
            "strategy use the same test."
        ),
        reason_kind="kernel",
        reason=(
            "The kernel declares `init_task` with `__aligned(L1_CACHE_BYTES)`. The alignment is "
            "64 bytes on x86_64 and most arm64 builds. On i386, a 32-byte cache line can place "
            "the object between these boundaries."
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
            "Minimum number of self-referencing list heads that must agree on an image delta "
            "aligned to the page size. With fewer matches, the scanner tries the next `comm` "
            "match."
        ),
        reason_kind="heuristic",
        reason="The docstring states the rule without deriving the value.",
        breaks_if=(
            "A low minimum lets a single stale or coincidental pair determine the delta. A high "
            "one can exclude the running copy when the window contains few empty list heads."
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
        gates="Minimum distance below a PID match at which the heuristic tests a candidate base.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A large minimum excludes the correct base if `pid` is near the start of "
            "`task_struct`. A smaller minimum adds candidates, one of which may outscore the "
            "correct base."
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
        gates=("Exclusive upper bound on the distance searched below a PID match for the base."),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low bound excludes the correct base if `pid` lies further into `task_struct`. A "
            "high one adds candidates, one of which may outscore the correct base."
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
        gates=(
            "Number of matches retained per `swapper` task name pattern when grouping the results."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit lets page-cache and log copies fill the quota before the scanner reaches "
            "the live `init_task.comm`. A higher limit increases the number of matches to score."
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
        gates="Size of `task_struct.comm` that each solver reads and claims.",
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
            "Maximum search distance from the base of an anchored instance if kallsyms lists no "
            "closer neighbour."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        measurement="task_struct_size",
        breaks_if=(
            "A short window excludes members near the end of a large `task_struct`. A long one "
            "can include words from the next object in the vote."
        ),
    ),
    Threshold(
        key="text-only-data-share",
        test="tests/unit/test_pipeline_layout_leg.py",
        group=LAYOUT,
        module="pakunoda.pipeline_stages.layout_leg",
        attr="TEXT_ONLY_DATA_SHARE",
        unit="ratio",
        gates=(
            "Fraction of data symbol type letters below which Pakunoda classifies kallsyms as "
            "text-only."
        ),
        reason_kind="measured",
        reason=(
            "A `KALLSYMS_ALL=n` table contains at most one data letter. In a full table, about "
            "half the symbols have data letters. The 1 % threshold lies roughly two orders of "
            "magnitude below the share in a full table."
        ),
    ),
    Threshold(
        key="derived-chunk-bytes",
        test="tests/unit/recovery/layout/test_derived.py",
        group=LAYOUT,
        module=_DERIVED,
        attr="CHUNK_BYTES",
        unit="bytes",
        gates=(
            "Maximum number of bytes per image read. This also limits the size of a function body "
            "that can be decoded in one read."
        ),
        reason_kind="code",
        reason=(
            "Tier A reads a range in chunks of this size and stops at the first short or failed "
            "read."
        ),
    ),
    Threshold(
        key="derived-data-scan-cap",
        group=LAYOUT,
        module=_DERIVED,
        attr="DATA_SCAN_CAP",
        unit="bytes",
        gates="Distance searched beyond `_etext` for the `init_mm.pgd` word.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A narrow search can miss `init_mm`. A wider search brings more unrelated pgd values "
            "into the vote."
        ),
    ),
    Threshold(
        key="derived-end-code-words",
        group=LAYOUT,
        module=_DERIVED,
        attr="END_CODE_WORDS",
        unit="words",
        gates=(
            "Distance in words from the pgd match within which `_etext` (`init_mm.end_code`) must "
            "occur."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A small window excludes builds with a larger gap between `end_code` and `pgd`. A "
            "large window can let an unrelated `_etext` value confirm an incorrect match."
        ),
    ),
    Threshold(
        key="derived-max-pgd-words",
        group=LAYOUT,
        module=_DERIVED,
        attr="MAX_PGD_WORDS",
        unit="words",
        gates="Maximum distance in words from `pgd` back to the base of `init_mm`.",
        reason_kind="heuristic",
        reason=(
            "The first member is never `pgd`. The code gives no derivation for the upper bound."
        ),
        breaks_if=(
            "A small limit misses builds with more members before `pgd`. A higher limit increases "
            "the number of competing bases."
        ),
    ),
    Threshold(
        key="derived-min-votes",
        group=LAYOUT,
        module=_DERIVED,
        attr="MIN_VOTES",
        unit="count",
        gates=(
            "Minimum number of code references required for the selected `init_mm` base. The next "
            "candidate may have at most half as many."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum can exclude kernels in which few functions reference the base. A low "
            "minimum lets a coincidental match win."
        ),
    ),
    Threshold(
        key="derived-fdt-reach",
        group=LAYOUT,
        module=_DERIVED,
        attr="FDT_REACH",
        unit="bytes",
        gates="Maximum offset of `fdt` from the start of `files_struct`.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit prevents recovery of `init_files` on builds with a larger header. A high "
            "limit can admit unrelated pointers."
        ),
    ),
    Threshold(
        key="derived-fd-array-reach",
        group=LAYOUT,
        module=_DERIVED,
        attr="FD_ARRAY_REACH",
        unit="bytes",
        gates=(
            "Maximum reach of the `fd` pointer beyond `fdt` (`fdt < fd < fdt + FD_ARRAY_REACH`)."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit prevents recovery of `init_files`. A high one can admit unrelated "
            "pointers."
        ),
    ),
    Threshold(
        key="layout-max-raw-bytes",
        test="tests/unit/recovery/layout/test_reads.py",
        group=LAYOUT,
        module="pakunoda.recovery.layout.reads",
        attr="MAX_RAW_BYTES",
        unit="bytes",
        gates="Maximum number of bytes returned by a single layout read.",
        reason_kind="code",
        reason=(
            "The limit covers the largest structure or window between symbols. The reader refuses "
            "larger requests. A `task_struct` occupies less than 16 KiB. The largest observed "
            "instance was 14,016 bytes on x86_64."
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
        gates="Number of words examined in `init_mm` to derive the DTB.",
        reason_kind="measured",
        reason=(
            "On all ground-truth builds from 2.6.26 to 6.8, `mm_struct.pgd` lies within the first "
            "128 bytes."
        ),
    ),
    Threshold(
        key="population-min-tasks",
        test="tests/unit/recovery/layout/test_population.py",
        group=LAYOUT,
        module=_POPULATION,
        attr="MIN_TASKS",
        unit="count",
        gates="Minimum number of tasks needed to assess the ring invariants.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum excludes task rings on small systems. A low one allows a short, "
            "unrelated ring to satisfy the invariants by chance."
        ),
    ),
    Threshold(
        key="population-max-tasks",
        test="tests/unit/recovery/layout/test_population.py",
        group=LAYOUT,
        module=_POPULATION,
        attr="MAX_TASKS",
        unit="count",
        gates="Maximum number of tasks the walk visits before rejecting the ring as a task list.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low maximum can exclude the task ring of a busy host. A high maximum prolongs a "
            "walk that never returns to its starting point."
        ),
    ),
    Threshold(
        key="population-epsilon",
        group=LAYOUT,
        module=_POPULATION,
        attr="EPSILON",
        unit="ratio",
        gates="Fraction of tasks allowed to violate an invariant, for example during exit.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low tolerance can exclude a live capture that includes tasks in the process of "
            "exiting. A high tolerance allows an incorrect offset to pass if it matches most "
            "tasks."
        ),
    ),
    Threshold(
        key="pid-max-limit",
        test="tests/unit/recovery/layout/test_population.py",
        group=LAYOUT,
        module=_POPULATION,
        attr="PID_MAX_LIMIT",
        unit="count",
        gates="Exclusive upper bound on a live PID.",
        reason_kind="kernel",
        reason=(
            "This is the kernel's `PID_MAX_LIMIT` (`include/linux/threads.h`) on 64-bit builds. "
            "The limit is lower on 32-bit builds."
        ),
        kernel_link=_k("PID_MAX_LIMIT", "include/linux/threads.h", 34),
    ),
    Threshold(
        key="population-cred-window",
        group=LAYOUT,
        module=_POPULATION,
        attr="CRED_WINDOW",
        unit="bytes",
        gates="Number of bytes searched in `struct cred` for the eight UID and GID words.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A short search can miss the eight IDs on builds with a larger header. A longer one "
            "may include other words that resemble these IDs."
        ),
    ),
    Threshold(
        key="population-cred-fraction",
        group=LAYOUT,
        module=_POPULATION,
        attr="CRED_CONSISTENT_FRACTION",
        unit="ratio",
        gates=(
            "Fraction of credential structures in which the eight UID and GID values must be "
            "internally consistent."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high threshold can exclude the correct offset when setuid processes have different "
            "IDs. A low one can let an incorrect offset pass."
        ),
    ),
    Threshold(
        key="population-slot-window",
        group=LAYOUT,
        module=_POPULATION,
        attr="SLOT_WINDOW_PAST_ANCHORS",
        unit="bytes",
        gates=(
            "Maximum distance from the last anchored member to a candidate slot that follows it."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A small limit can exclude members near the end of the structure. A larger limit adds "
            "competing slots and increases the likelihood of chance matches."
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
        gates=(
            "Bit in `task_struct.flags` that must be set for `kworker/` tasks and may be set only "
            "for kernel threads."
        ),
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
            "Highest bit in `task_struct.flags`. At most one task can have this bit set, so a "
            "candidate word must keep it clear."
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
            "The code describes the value as provisional. Revalidation with a "
            "leave-one-kernel-out evaluation is pending."
        ),
        breaks_if=(
            "A high threshold can exclude functions whose structure has changed, leaving members "
            "unresolved. A low one can assign offsets based on an incorrect alignment."
        ),
    ),
    Threshold(
        key="accessor-min-tau",
        test="tests/unit/recovery/layout/test_accessor_align.py",
        group=LAYOUT,
        module=_ACCESSOR_ALIGN,
        attr="MIN_TAU",
        unit="ratio",
        gates="Minimum rank correlation between instruction orders for an accessor alignment.",
        reason_kind="heuristic",
        reason=(
            "The code describes the value as provisional. Revalidation with a "
            "leave-one-kernel-out evaluation is pending."
        ),
        breaks_if=(
            "A high threshold can reject instructions reordered by the compiler. A low one may "
            "assign offsets from an out-of-order match."
        ),
    ),
    Threshold(
        key="accessor-min-pairs",
        group=LAYOUT,
        module=_ACCESSOR_ALIGN,
        attr="MIN_PAIRS",
        unit="count",
        gates="Minimum number of matched pairs for an accessor alignment.",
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
            "Number of members fixed by anchors that a single function must reproduce for the "
            "refusal message to report corroboration."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "This value affects only the information in the refusal message. No claim depends on "
            "it."
        ),
    ),
    Threshold(
        key="data-ref-sweep-bytes",
        test="tests/unit/arch/test_decode_aarch64_sweep.py",
        group=LAYOUT,
        module="pakunoda.arch.data_refs",
        attr="MAX_SWEEP_BYTES",
        unit="bytes",
        gates=(
            "Number of bytes searched in a function for data references during a full-body scan."
        ),
        reason_kind="code",
        reason=(
            "A page provides a fixed read size when the caller does not know the length of the "
            "function."
        ),
    ),
    Threshold(
        key="decoder-function-bytes-x86-64",
        test="tests/unit/arch/test_decode_x86_64.py",
        group=LAYOUT,
        module="pakunoda.arch.decode_x86_64",
        attr="MAX_FUNCTION_BYTES",
        unit="bytes",
        gates="Maximum number of bytes decoded from the start of an x86_64 function.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A small limit misses accesses near the end of a long function. A large limit can "
            "extend the decode into the next function."
        ),
    ),
    Threshold(
        key="decoder-function-bytes-arm64",
        test="tests/unit/arch/test_decode_aarch64.py",
        group=LAYOUT,
        module="pakunoda.arch.decode_aarch64",
        attr="MAX_FUNCTION_BYTES",
        unit="bytes",
        gates="Maximum number of bytes decoded from the start of an arm64 function.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A small limit misses accesses near the end of a long function. A large limit can "
            "extend the decode into the next function."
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
        gates="Search distance beyond `_etext` for anchors in function pointer tables.",
        reason_kind="measured",
        reason=(
            "The tables reside in `.rodata` after `.text`. The 32 MiB window exceeds the largest "
            "observed distance by a wide margin (3.3 MiB on 6.8.5-301.fc40.aarch64)."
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
            "When the number of hits reaches this limit, the scanner discards all hits for "
            "the current anchor and tries the next one."
        ),
        reason_kind="heuristic",
        reason=(
            "At this count, the anchor is no longer as rare as the method assumes. The code "
            "gives no derivation for the limit."
        ),
        breaks_if=(
            "With a low limit, the scanner can abandon a common anchor before it reaches the "
            "correct table. A higher limit increases the number of candidates to score."
        ),
    ),
    Threshold(
        key="table-min-agreeing",
        test="tests/unit/recovery/test_fingerprints.py",
        group=TABLES,
        module=_FINGERPRINTS,
        attr="TableSignature.min_agreeing",
        unit="count",
        gates=(
            "Minimum number of matching members in a table candidate by default, including the "
            "anchor."
        ),
        reason_kind="heuristic",
        reason=(
            "A total of six requires five members to corroborate the anchor. The code gives no "
            "derivation for this number."
        ),
        breaks_if=(
            "A high minimum excludes builds that lack some handlers. A low one can admit a "
            "coincidental sequence of pointers."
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
            "Minimum number of matches among the thirteen members of `sockfs_dentry_operations`. "
            "The count includes the `sockfs_dname` anchor and the matching NULL entries."
        ),
        reason_kind="heuristic",
        reason=(
            "Twelve members should contain NULL. Each zero word gives little evidence on its "
            "own. Older kernels also lack some members. The kernel introduced `d_real` in v4.6 "
            "and `d_init` in v4.8. The code gives no derivation for the minimum of eight."
        ),
        breaks_if=(
            "A low minimum can admit another `dentry_operations` with a matching anchor and "
            "mostly NULL slots. A high minimum can exclude layouts that lack a member or "
            "contain an additional non-NULL entry."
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
            "Applications can read `SOCKFS_MAGIC` through `statfs` on a socket. It is part of the "
            "user-visible ABI and cannot change."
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
        gates="Minimum number of distinct socket files with matching, readable `f_op` values.",
        reason_kind="code",
        reason=(
            "Two files allow an independent comparison. A host running a daemon typically "
            "provides dozens."
        ),
    ),
    Threshold(
        key="sockfs-max-fds-per-task",
        test="tests/unit/recovery/test_r249_coverage_gaps.py",
        group=TABLES,
        module=_SOCKFS,
        attr="MAX_FDS_PER_TASK",
        unit="count",
        gates="Largest `max_fds` accepted for a descriptor table. Larger tables are skipped.",
        reason_kind="heuristic",
        reason=(
            "Starting at 64, `max_fds` doubles as the table grows. The code gives no derivation "
            "for the limit beyond which it rejects the table."
        ),
        breaks_if=(
            "A low limit may omit sockets on a server with many descriptors. A high limit extends "
            "the search through a corrupt table."
        ),
    ),
    Threshold(
        key="sockfs-max-fd-slots",
        test="tests/unit/recovery/test_r249_coverage_gaps.py",
        group=TABLES,
        module=_SOCKFS,
        attr="MAX_FD_SLOTS",
        unit="count",
        gates="Maximum total number of slots examined, including empty and unreadable slots.",
        reason_kind="code",
        reason=(
            "The limit prevents a corrupt `max_fds` from causing a scan of the entire dump. Only "
            "the observations collected during the walk contribute to the vote."
        ),
    ),
    Threshold(
        key="idt-min-valid-gates",
        group=TABLES,
        module=_HARDWARE,
        attr="_X86_MIN_VALID_GATES",
        unit="count",
        gates="Minimum number of valid gates required to identify a page as the x86 IDT.",
        reason_kind="heuristic",
        reason=(
            "A kernel fills all 256 vectors. Requiring only 32 leaves a wide margin, although the "
            "code does not derive this number."
        ),
        breaks_if=(
            "A high minimum can exclude an IDT with damaged gates. A low one can admit a page in "
            "which only the first entries resemble gates."
        ),
    ),
    Threshold(
        key="arm64-vector-min-slots",
        group=TABLES,
        module=_HARDWARE,
        attr="_AARCH64_MIN_MATCHING_SLOTS",
        unit="slots",
        gates=(
            "Number of vector table slots that must share a prologue and branch to nearby targets."
        ),
        reason_kind="heuristic",
        reason=(
            "Some of the 16 slots in the table can differ. The code gives no derivation for the "
            "count."
        ),
        breaks_if=(
            "A high minimum excludes kernels with more variation between slots. A low one can "
            "admit unrelated code as the vector table."
        ),
    ),
    Threshold(
        key="arm64-vector-cluster-window",
        group=TABLES,
        module=_HARDWARE,
        attr="_AARCH64_CLUSTER_WINDOW",
        unit="bytes",
        gates="Maximum spread of the vector branch targets.",
        reason_kind="heuristic",
        reason=(
            "A range of 1 MiB covers the entry trampolines and excludes widely scattered targets. "
            "The code gives no derivation for this range."
        ),
        breaks_if=(
            "A narrow range excludes entry code distributed over a larger area. A wide one can "
            "group unrelated branches into a cluster."
        ),
    ),
    Threshold(
        key="idt-descr-confirmed-handlers",
        group=TABLES,
        module="pakunoda.recovery.idt_descr",
        attr="_MIN_CONFIRMED_HANDLERS",
        unit="count",
        gates=(
            "Minimum number of vectors in the recipe whose names must match when any names can be "
            "checked."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum excludes kernels that name few handlers. A low minimum allows one "
            "coincidental name to confirm the wrong table."
        ),
    ),
    Threshold(
        key="sched-class-max-tasks",
        test="tests/unit/recovery/test_sched_classes.py",
        group=TABLES,
        module="pakunoda.recovery.sched_classes",
        attr="MAX_TASKS",
        unit="count",
        gates=(
            "Maximum number of tasks per walk of the task ring, including `init_task`. After a "
            "break, the limit applies separately to each direction."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit may exclude the task ring of a busy host. A high limit prolongs a walk "
            "that never returns to its starting point."
        ),
    ),
    Threshold(
        key="sched-class-min-harvested",
        test="tests/unit/recovery/test_sched_classes.py",
        group=TABLES,
        module="pakunoda.recovery.sched_classes",
        attr="MIN_HARVESTED_TASKS",
        unit="count",
        gates=(
            "Minimum number of distinct tasks in the two partial walks of a broken ring combined. "
            "The count includes `init_task`. An intact ring has no such minimum."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum excludes broken rings on small systems. A low one lets a few tasks "
            "determine the class layout."
        ),
    ),
    Threshold(
        key="sched-class-majority",
        group=TABLES,
        module="pakunoda.recovery.sched_classes",
        attr="_MAJORITY_FRACTION",
        unit="ratio",
        gates=(
            "Minimum fraction of samples with the same label that must agree on one class pointer."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high threshold can exclude a class after a single priority boost changes one "
            "task's pointer. A low one may admit a pointer shared by only a minority of the "
            "tasks with that label."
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
            "Number of the twelve `sys_call_table` slots in the fingerprint that must contain the "
            "expected handler."
        ),
        reason_kind="heuristic",
        reason=(
            "A kernel built without a particular system call does not export its handler. The "
            "check therefore accepts fewer than twelve matches. The code gives no derivation for "
            "the choice of eight."
        ),
        breaks_if=(
            "A high minimum excludes kernels that omit some system calls. A low minimum can admit "
            "another pointer table."
        ),
    ),
    Threshold(
        key="sys-call-table-padding-words",
        test="tests/unit/test_data_symbols_r249.py",
        group=SYSCALLS,
        module="pakunoda.recovery.sys_call_table_end",
        attr="MAX_PADDING_WORDS",
        unit="words",
        gates=(
            "Number of words checked for the next object, starting at the first word after "
            "the last entry in `sys_call_table`."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A short search can miss `vdso_mapping` after alignment padding. Pakunoda then "
            "places its own marker at the measured end of the table. A longer search risks "
            "selecting an unrelated object."
        ),
    ),
    Threshold(
        key="sys-call-table-min-stub-run",
        test="tests/unit/recovery/test_sys_call_table_compat_rows.py",
        group=SYSCALLS,
        module=_NAME_FREE,
        attr="MIN_STUB_RUN",
        unit="slots",
        gates="Default minimum run of identical stub pointers for the name-free search.",
        reason_kind="code",
        reason=(
            "For each applicable row, Pakunoda measures its longest block of pinned slots. The "
            "minimum run is the smaller of 64 and the shortest of these lengths. Both native "
            "rows (x86_64 and arm64) have blocks of more than 64 slots."
        ),
    ),
    Threshold(
        key="sys-call-table-distinct-fraction",
        group=SYSCALLS,
        module=_NAME_FREE,
        attr="MIN_DISTINCT_FRACTION",
        unit="ratio",
        gates=(
            "Minimum ratio of distinct handler addresses to entries after excluding all "
            "occurrences of the stub."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high threshold can exclude a table with aliased handlers. A low one can admit a "
            "repetitive pointer array."
        ),
    ),
    Threshold(
        key="sys-call-table-max-slots",
        group=SYSCALLS,
        module=_NAME_FREE,
        attr="MAX_TABLE_SLOTS",
        unit="slots",
        gates=("Maximum number of slots to inspect for a row without an explicit ABI size limit."),
        reason_kind="heuristic",
        reason=(
            "The code gives no derivation. The distance to the next symbol gives only an "
            "upper bound on the table length, as it can include padding. The largest span in the "
            "sample occurs on x86_64."
        ),
        measurement="sys_call_table_slots",
        breaks_if=(
            "A short search can miss the first word outside text and leave the length unknown. "
            "A larger limit can require more readable memory beyond the table."
        ),
    ),
    Threshold(
        key="sys-call-table-stub-read",
        group=SYSCALLS,
        module=_NAME_FREE,
        attr="STUB_READ_BYTES",
        unit="bytes",
        gates="Number of bytes read for the body of a stub and its single callee.",
        reason_kind="heuristic",
        reason="A stub occupies a few words. The code gives no derivation for the exact limit.",
        breaks_if=(
            "A short read can miss a stub with a longer prologue. A longer read requires more "
            "decoding per slot."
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
                "Both the banner and `__ksymtab_strings` reside in `.rodata`, which FG_KASLR does "
                "not randomise. The 8 MB radius matches `ORIENTATION_RADIUS`, while 64 MB matches "
                "the widest kallsyms hint radius. If neither search succeeds, the scanner "
                "examines the entire image."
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
            "An `s32` field requires 4-byte alignment. The `abs64` scan additionally requires "
            "pointer alignment."
        ),
    ),
    Threshold(
        key="ksymtab-blob-growth",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_BLOB_GROWTH",
        unit="factor",
        gates=(
            "Factor by which the window around a string blob match grows until both ends of the "
            "run are known."
        ),
        reason_kind="code",
        reason=(
            "With geometric growth, the number of reads increases logarithmically with the size "
            "of the blob."
        ),
    ),
    Threshold(
        key="ksymtab-min-tokens",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MIN_TOKENS",
        unit="count",
        gates=(
            "Minimum number of distinct tokens required to consider a blob as a candidate export "
            "string table."
        ),
        reason_kind="heuristic",
        reason=(
            "Shorter blobs are more likely to be coincidental runs of ASCII characters. The code "
            "gives no derivation for the minimum."
        ),
        breaks_if=(
            "A high minimum excludes export tables from small kernels. A low one lets unrelated "
            "ASCII strings compete with valid tables."
        ),
    ),
    Threshold(
        key="ksymtab-min-anchors",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MIN_ANCHORS",
        unit="count",
        gates="Minimum number of anchor names required in a candidate string blob.",
        reason_kind="code",
        reason=(
            "Depending on the configuration, a kernel table may contain only two or three "
            "anchors. Since a user-space blob can contain four, a higher minimum would provide no "
            "additional assurance."
        ),
    ),
    Threshold(
        key="ksymtab-min-run",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MIN_RUN",
        unit="count",
        gates=(
            "Minimum number of consecutive entries that must decode correctly in a candidate "
            "`__ksymtab`."
        ),
        reason_kind="code",
        reason=(
            "Random bytes are very unlikely to yield eight consistent PREL32 references to token "
            "boundaries."
        ),
    ),
    Threshold(
        key="ksymtab-min-named-exports",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MIN_NAMED_EXPORTS",
        unit="count",
        gates=(
            "Minimum number of distinct export names a run must provide before Pakunoda publishes "
            "them."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high threshold excludes the names of short, valid tables. A low one can cause "
            "Pakunoda to publish coincidental matches."
        ),
    ),
    Threshold(
        key="ksymtab-delta-probes",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MAX_DELTA_PROBES",
        unit="count",
        gates="Maximum number of probes used to find the `abs64` delta.",
        reason_kind="code",
        reason=(
            "The limit bounds the work independently of the dump size. A stride longer than the "
            "table can cause the search to miss it, but cannot produce a false table."
        ),
    ),
    Threshold(
        key="ksymtab-delta-hypotheses",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MAX_DELTA_HYPOTHESES",
        unit="count",
        gates="Maximum number of distinct deltas passed from the sample to the scan.",
        reason_kind="code",
        reason=(
            "An image has one delta. Retaining four candidates prevents a single group of decoys "
            "from displacing the correct delta. Testing an incorrect candidate only costs time."
        ),
    ),
    Threshold(
        key="ksymtab-table-search-back",
        test="tests/unit/recovery/test_ksymtab_image_local_retry.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_TABLE_SEARCH_BACK",
        unit="bytes",
        gates="Search distance before the string blob for the `__ksymtab` table.",
        reason_kind="heuristic",
        reason=(
            "The kernel places `__ksymtab` a few megabytes before `__ksymtab_strings`. The code "
            "gives no derivation for the limit."
        ),
        breaks_if=(
            "A narrow window can leave the table out of reach, so the carve declines. A wide "
            "window increases the number of unrelated runs to examine."
        ),
    ),
    Threshold(
        key="ksymtab-blob-probe-radius",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_BLOB_PROBE_RADIUS",
        unit="bytes",
        gates="Half-width of the initial window around an anchor match in the string blob.",
        reason_kind="code",
        reason=(
            "Most matches are short user-space strings, so a small initial window keeps the first "
            "read inexpensive. Geometric growth keeps the number of reads logarithmic."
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
            "Minimum gap of unmatched bytes between a run and the edge of the window needed to "
            "establish the blob boundary."
        ),
        reason_kind="code",
        reason="A gap longer than any C identifier establishes that the run has ended.",
    ),
    Threshold(
        key="ksymtab-kernel-blob-tokens",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_KERNEL_BLOB_TOKENS",
        unit="count",
        gates="Minimum number of tokens required to accept a blob near the banner.",
        reason_kind="code",
        reason=(
            "Kernel export tables contain thousands of tokens, while user-space blobs contain a "
            "few hundred. Raising the minimum too far only increases the search time."
        ),
    ),
    Threshold(
        key="ksymtab-table-candidates",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MAX_TABLE_CANDIDATES",
        unit="count",
        gates="Number of ranked string blob candidates examined for an associated table.",
        reason_kind="code",
        reason=(
            "On a kernel with BTF, density alone selects the `.BTF` string section. Each "
            "candidate requires a table search, so the limit of four bounds the work."
        ),
    ),
    Threshold(
        key="ksymtab-max-name-resets",
        test="tests/unit/recovery/test_ksymtab.py",
        group=EXPORTS,
        module=_KSYMTAB,
        attr="_MAX_NAME_RESETS",
        unit="count",
        gates=(
            "Maximum number of changes back to an earlier name in lexicographic order across the "
            "extended export table."
        ),
        reason_kind="kernel",
        reason=(
            "The linker script `include/asm-generic/vmlinux.lds.h` builds `__ksymtab` from "
            "`SORT(___ksymtab+*)` and `__ksymtab_gpl` from `SORT(___ksymtab_gpl+*)`. The two "
            "tables are contiguous and sorted separately, so a scan across both encounters "
            "exactly one reset."
        ),
        kernel_link=_k("___ksymtab", "include/asm-generic/vmlinux.lds.h", 485),
    ),
    Threshold(
        key="kcrctab-nonzero-fraction",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_MIN_NONZERO_FRACTION",
        unit="ratio",
        gates="Minimum fraction of non-zero entries in `__kcrctab`.",
        reason_kind="code",
        reason=(
            "The probability of a zero CRC for a single export is 2^-32. A table in which 1 % of "
            "the entries are zero is therefore inconsistent with a CRC table."
        ),
    ),
    Threshold(
        key="kcrctab-duplicate-fraction",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_MAX_DUPLICATE_FRACTION",
        unit="ratio",
        gates="Maximum fraction of `__kcrctab` entries that may duplicate another value.",
        reason_kind="code",
        reason=(
            "Among approximately 10,000 32-bit CRCs, at most a few dozen genuine collisions are "
            "expected."
        ),
    ),
    Threshold(
        key="kcrctab-relative-reach",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_RELATIVE_REACH",
        unit="bytes",
        gates=(
            "Maximum magnitude, exclusive, for interpreting an `s32` as a self-relative "
            "displacement."
        ),
        reason_kind="code",
        reason=(
            "A kernel image occupies much less than 256 MiB. A uniformly distributed CRC falls "
            "within the range only once in eight attempts."
        ),
    ),
    Threshold(
        key="kcrctab-encoding-agreement",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_ENCODING_AGREEMENT_FRACTION",
        unit="ratio",
        gates="Required fraction of entries whose magnitudes agree with the proposed encoding.",
        reason_kind="code",
        reason=(
            "Given the one-in-eight probability above, the check can detect a misclassification "
            "in either direction."
        ),
    ),
    Threshold(
        key="kcrctab-adjacency-slack",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_ADJACENCY_SLACK",
        unit="bytes",
        gates=(
            "Tolerance for the distance between the calculated end of the table and the start of "
            "the string blob."
        ),
        reason_kind="heuristic",
        reason=(
            "The carve can place the start of the blob a few bytes too early. The code gives no "
            "derivation for the tolerance."
        ),
        breaks_if=(
            "A tight tolerance can reject a valid table if a CRC byte becomes part of the first "
            "name. A loose tolerance can admit a table that is not adjacent to the blob."
        ),
    ),
    Threshold(
        key="kcrctab-max-table-bytes",
        test="tests/unit/recovery/test_kcrctab.py",
        group=EXPORTS,
        module=_KCRCTAB,
        attr="_MAX_TABLE_BYTES",
        unit="bytes",
        gates="Maximum number of bytes read for a CRC table.",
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
            "Number of `__ksymtab_<name>` entries read back to verify the image delta used for "
            "CRC recovery."
        ),
        reason_kind="code",
        reason=(
            "An incorrect delta fails on the first entry. The sample could also detect a delta "
            "that works almost everywhere, but such a delta does not occur. The count therefore "
            "limits the cost of the check."
        ),
    ),
    Threshold(
        key="crc-index-digest-hex-len",
        group=EXPORTS,
        module="pakunoda.donor_crc_index",
        attr="_DIGEST_HEX_LEN",
        unit="hex digits",
        gates=(
            "Length of the digest of member offsets stored for each structure in a CRC index row."
        ),
        reason_kind="code",
        reason=(
            "Twelve hexadecimal digits represent 48 bits. A collision is very unlikely with only "
            "a few hundred distinct layouts per structure."
        ),
    ),
    Threshold(
        key="bug-table-min-run",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MIN_RUN",
        unit="count",
        gates="Minimum number of consecutive valid entries in a verbose bug table.",
        reason_kind="code",
        reason=(
            "It is very unlikely that eight random entries would each resolve to a kernel source "
            "path preceded by NUL."
        ),
    ),
    Threshold(
        key="bug-table-min-run-nonverbose",
        test="tests/unit/recovery/test_kernel_tables.py",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MIN_RUN_NONVERBOSE",
        unit="count",
        gates="Minimum number of consecutive valid entries in a non-verbose bug table.",
        reason_kind="code",
        reason=(
            "Without a source path, each entry provides less evidence. Requiring a longer run "
            "keeps the probability of a false match comparably low."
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
            "The largest kernel source files contain a few tens of thousands of lines. The source "
            "comment incorrectly states that 8/9 of random u16 values exceed this limit. Of the "
            "65,536 possible values, 5,535 (about 8.45 %) exceed 60,000."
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
            "`BUGFLAG_TAINT` shifts the taint index into the high byte. Observed flags reach "
            "about 0x12FF, while a limit of 0x1FFF still excludes 7/8 of random values."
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
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum excludes short paths. A low one may admit strings of one or two bytes "
            "as paths."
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
        reason=NO_DERIVATION,
        breaks_if=(
            "A low maximum can exclude paths with many directory levels. A high one may admit "
            "long strings of ordinary text as paths."
        ),
    ),
    Threshold(
        key="bug-table-max-seeds",
        test="tests/unit/recovery/test_kernel_tables.py",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MAX_SEEDS",
        unit="count",
        gates="Maximum number of seeds carved per layout before the scan stops.",
        reason_kind="code",
        reason=(
            "A genuine table contains a few thousand entries. Substantially more matches indicate "
            "that unrelated data meets the criteria."
        ),
    ),
    Threshold(
        key="tracepoints-min-run",
        group=EXPORTS,
        module=_KERNEL_TABLES,
        attr="_MIN_RUN_TRACEPOINTS",
        unit="count",
        gates="Minimum number of consecutive valid elements in a `__tracepoints_ptrs` candidate.",
        reason_kind="code",
        reason=(
            "Each element provides less evidence than a verbose bug entry, as the check reads "
            "no source path. A code comment estimates hundreds to thousands of entries per table."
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
        reason=NO_DERIVATION,
        breaks_if=(
            "A low maximum excludes long tracepoint names. A high one can admit arbitrary strings "
            "as names."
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
            "Minimum number of distinct names in a `__tracepoints_ptrs` run. The count must "
            "also reach at least half the number of entries. Too few names suggest an "
            "incorrect image delta, so Pakunoda publishes none."
        ),
        reason_kind="heuristic",
        reason="The limit is an alias for `_MIN_RUN` and has no separate derivation.",
        breaks_if=(
            "The shortest run has 32 entries, so the second check already requires at least "
            "16 distinct names. Lowering the minimum of eight alone has no effect. Raising "
            "it above 16 can exclude short runs with few valid names."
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
            "Distance between candidate entry starts when scanning `__bug_table` and PREL32 "
            "`__tracepoints_ptrs`."
        ),
        reason_kind="kernel",
        reason=(
            "In every layout, a `bug_entry` starts with a field aligned to 4 bytes. Each PREL32 "
            "element is a single `s32`."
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
            "Size of a PREL32 `__tracepoints_ptrs` element. Pakunoda uses it to calculate "
            "`__stop___tracepoints_ptrs`."
        ),
        reason_kind="kernel",
        reason=(
            "With `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`, each element contains one `s32` "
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
        reason=(
            "On each side of the match, the window covers more than twice the roughly 7 MB "
            "occupied by the dense region of a map."
        ),
    ),
    Threshold(
        key="system-map-min-shared-names",
        test="tests/unit/recovery/test_system_map.py",
        group=SYSTEM_MAP,
        module=_SYSTEM_MAP,
        attr="_MIN_SHARED_NAMES",
        unit="count",
        gates=(
            "Minimum number of names a System.map in the page cache must share with kallsyms for "
            "an agreement check."
        ),
        reason_kind="heuristic",
        reason="The value has no documented derivation.",
        breaks_if=(
            "A high minimum can exclude a valid map when the reference table is small. A low one "
            "lets a few chance matches validate a map from another build."
        ),
    ),
    Threshold(
        key="system-map-min-agreement",
        test="tests/unit/recovery/test_system_map.py",
        group=SYSTEM_MAP,
        module=_SYSTEM_MAP,
        attr="_MIN_AGREEMENT",
        unit="ratio",
        gates=(
            "Agreement threshold for shared names. Below this value, Pakunoda attributes the map "
            "to a different build."
        ),
        reason_kind="measured",
        reason=(
            "In the validation corpus, all genuine maps agree on more than 99.8 % of shared names."
        ),
    ),
    Threshold(
        key="system-map-anchor-hits",
        test="tests/unit/recovery/test_system_map.py",
        group=SYSTEM_MAP,
        module=_SYSTEM_MAP,
        attr="_MAX_ANCHOR_HITS",
        unit="count",
        gates="Maximum number of anchor matches examined across all patterns.",
        reason_kind="heuristic",
        reason=(
            "Several stale maps can remain in the page cache. The limit ensures that the search "
            "terminates, although the code does not derive the value."
        ),
        breaks_if=(
            "A low limit can exclude the correct map if stale copies precede it. A higher limit "
            "increases the number of maps to score."
        ),
    ),
    Threshold(
        key="residue-min-text-lines",
        group=SYSTEM_MAP,
        module=_RESIDUE,
        attr="MIN_TEXT_LINES",
        unit="count",
        gates=(
            "Minimum number of text lines with a kallsyms counterpart required to assess a "
            "System.map page by its text symbols."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum excludes sparse pages from the check. A low one lets a few lines "
            "validate a page from another build."
        ),
    ),
    Threshold(
        key="residue-min-text-agreement",
        group=SYSTEM_MAP,
        module=_RESIDUE,
        attr="MIN_TEXT_AGREEMENT",
        unit="ratio",
        gates=(
            "Fraction of these lines that must agree in a single address frame to validate the "
            "page."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high threshold rejects a page with one stale line. A low one can admit a page from "
            "a closely related build."
        ),
    ),
    Threshold(
        key="residue-min-anchor-hits",
        group=SYSTEM_MAP,
        module=_RESIDUE,
        attr="MIN_ANCHOR_HITS",
        unit="count",
        gates=(
            "Number of data lines that must match an independent anchor to validate a page "
            "without other evidence."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum can prevent validation of pages containing only data symbols. A low "
            "one lets a single coincidence validate a page."
        ),
    ),
    Threshold(
        key="residue-prefilter-hits",
        group=SYSTEM_MAP,
        module=_RESIDUE,
        attr="PREFILTER_MIN_HITS",
        unit="count",
        gates=(
            "Minimum number of kernel VA prefixes immediately after newlines required to parse a "
            "page."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum excludes partially cached pages. A low one causes the parser to "
            "examine more unrelated pages."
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
        gates=(
            "Minimum number of distinct functions that must identify the same empty `modules` head."
        ),
        reason_kind="code",
        reason=(
            "Empty `list_head` objects are indistinguishable in memory. Only the code provides "
            "evidence for the head, and a single function is insufficient."
        ),
    ),
    Threshold(
        key="modules-callees-per-entrypoint",
        test="tests/unit/recovery/test_symbol_get_chain.py",
        group=MODULES,
        module="pakunoda.recovery.code_anchored",
        attr="MAX_CALLEES_PER_ENTRYPOINT",
        unit="count",
        gates="Maximum number of distinct callees followed from one entry point.",
        reason_kind="heuristic",
        reason=(
            "`__symbol_get` calls about six functions. The code gives no derivation for the limit."
        ),
        breaks_if=(
            "A low limit can exclude the callee that references `modules`. A higher limit "
            "requires decoding more function bodies."
        ),
    ),
    Threshold(
        key="module-ring-walk",
        test="tests/unit/test_data_symbols_module_ring.py",
        group=MODULES,
        module="pakunoda.symbol_synthesis.module_ring",
        attr="_MAX_MODULE_RING",
        unit="count",
        gates="Maximum length of the walk around the `modules` ring.",
        reason_kind="code",
        reason=(
            "Actual module counts are in the low hundreds. The limit serves only to stop walks "
            "through corrupt data."
        ),
    ),
    Threshold(
        key="modules-legacy-radius",
        group=MODULES,
        module="pakunoda.symbol_synthesis.module_ring",
        attr="_MODULES_LEGACY_RADIUS",
        unit="bytes",
        gates="Initial search radius around `init_task` for the `modules` head.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A small radius leaves only the data window to locate `modules`. A larger radius "
            "increases the number of unrelated heads to test."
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
            "The definition of `enum module_state` in `include/linux/module.h` assigns LIVE=0, "
            "COMING=1, GOING=2 and UNFORMED=3."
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
        gates="Maximum length of the walk around the carved module ring.",
        reason_kind="code",
        reason=(
            "Actual module counts are in the low hundreds. The limit serves only to stop walks "
            "through corrupt data."
        ),
    ),
    Threshold(
        key="module-list-candidates",
        test="tests/unit/recovery/test_module_list.py",
        group=MODULES,
        module=_MODULE_LIST,
        attr="_MAX_CANDIDATES",
        unit="count",
        gates="Maximum number of module candidates retained during carving.",
        reason_kind="code",
        reason=(
            "A typical dump contains a few hundred modules. If thousands of candidates pass, the "
            "checks also match unrelated data."
        ),
    ),
    Threshold(
        key="module-list-head-candidates",
        group=MODULES,
        module=_MODULE_LIST,
        attr="_MAX_HEAD_CANDIDATES",
        unit="count",
        gates="Maximum number of distinct candidate heads from which the scanner starts a walk.",
        reason_kind="code",
        reason=(
            "Each genuine ring identifies exactly one head. Additional nominations beyond this "
            "limit indicate unrelated matches."
        ),
    ),
    Threshold(
        key="mod-tree-callee-depth",
        group=MODULES,
        module=_MOD_TREE,
        attr="_CALLEE_DEPTH",
        unit="count",
        gates="Maximum call depth from the exported caller when locating `mod_tree`.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A shallow search may miss the reference if the compiler inlines functions "
            "differently. A deeper search requires decoding more function bodies."
        ),
    ),
    Threshold(
        key="mod-tree-max-bodies",
        group=MODULES,
        module=_MOD_TREE,
        attr="_MAX_BODIES",
        unit="count",
        gates=(
            "Maximum number of function bodies decoded while following callees to locate "
            "`mod_tree`."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit may exclude the function that contains the reference. A higher one "
            "increases decoding time per run."
        ),
    ),
    Threshold(
        key="mod-tree-max-climb",
        group=MODULES,
        module=_MOD_TREE,
        attr="_MAX_CLIMB",
        unit="count",
        gates="Maximum number of parent links followed to reach the tree root.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit excludes the root of a deep tree. A higher one prolongs the walk if the "
            "parent chain contains a cycle."
        ),
    ),
    Threshold(
        key="mod-tree-max-nodes",
        group=MODULES,
        module=_MOD_TREE,
        attr="_MAX_TREE_NODES",
        unit="count",
        gates="Maximum number of nodes accepted during the closure walk of the module tree.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit excludes large sets of modules. A high limit extends the walk through a "
            "corrupt tree."
        ),
    ),
    Threshold(
        key="kobject-scan-span",
        test="tests/unit/recovery/test_kobject.py",
        group=MODULES,
        module=_KOBJECT,
        attr="_SCAN_SPAN",
        unit="bytes",
        gates=(
            "Search distance above `init_task` for the `module_kset` slot when `__bss_stop` is "
            "unavailable."
        ),
        reason_kind="heuristic",
        reason=("The preferred limit is `__bss_stop - init_task`."),
        breaks_if=(
            "A short search can miss `module_kset`. A longer one includes more unrelated slots."
        ),
    ),
    Threshold(
        key="kobject-trusted-span",
        test="tests/unit/recovery/test_kobject.py",
        group=MODULES,
        module=_KOBJECT,
        attr="_MAX_TRUSTED_SPAN",
        unit="bytes",
        gates="Maximum span accepted when using `__bss_stop` to bound the window.",
        reason_kind="measured",
        reason=(
            "The limit is about ten times the largest observed distance. It protects against an "
            "incorrect parse of `__bss_stop`."
        ),
    ),
    Threshold(
        key="kobject-ring-walk",
        test="tests/unit/recovery/test_kobject.py",
        group=MODULES,
        module=_KOBJECT,
        attr="_MAX_RING_KOBJECTS",
        unit="count",
        gates="Maximum length of the kset ring walk.",
        reason_kind="code",
        reason=(
            "A typical ring contains at most a few hundred kobjects. A ring captured at the time "
            "of a crash may never close."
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
        gates="Maximum number of children visited under `/proc/net`.",
        reason_kind="code",
        reason=(
            "The limit exceeds the number expected in any real `init_net`. Its sole purpose is to "
            "stop an unbounded walk through a corrupt tree."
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
        reason=(
            "Actual names are short. The limit prevents a read of an entire page through an "
            "invalid pointer."
        ),
    ),
    Threshold(
        key="list-poison2-offset",
        test="tests/unit/recovery/test_list_sentinels_poison_reader.py",
        group=WALKS,
        module=_SENTINELS,
        attr="_LIST_POISON2_OFFSET",
        unit="value",
        gates=(
            "Offset of `LIST_POISON2` from `POISON_POINTER_DELTA`. A `prev` pointer with this "
            "value identifies a deleted node."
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
            "Upper 16 bits of a 64-bit `POISON_POINTER_DELTA` (`_POISON_DELTA_TAG_SHIFT` = 48)."
        ),
        reason_kind="kernel",
        reason=(
            "The default value of `CONFIG_ILLEGAL_POINTER_VALUE` is `0xdead000000000000` on "
            "x86_64 and 0 on x86_32."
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
        gates="Maximum length of the network namespace ring walk.",
        reason_kind="code",
        reason=(
            "The limit is well above the number expected on a typical host but low enough to stop "
            "a walk if the ring fails to close."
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
        gates=(
            "Minimum number of distinct getters that must agree on the timekeeper base. "
            "Publication also requires confirmation from `offsets[]` and all applicable checks."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A high minimum can exclude kernels whose compilers inline most getters. A "
            "minimum of one lets a single getter determine the base for Route 1."
        ),
    ),
    Threshold(
        key="clocksource-name-max",
        group=TIMEKEEPING,
        module="pakunoda.recovery.timekeeping",
        attr="_CLOCKSOURCE_NAME_MAX",
        unit="bytes",
        gates="Bytes required for the clocksource name read, including the terminating NUL.",
        reason_kind="code",
        reason=(
            "The name `arch_sys_counter` has 16 characters. The check requires a complete "
            "64-byte read and a non-empty printable ASCII name with a NUL within those bytes."
        ),
    ),
    Threshold(
        key="timekeeping-flatten-depth",
        group=TIMEKEEPING,
        module="pakunoda.recovery.timekeeping",
        attr="_MAX_FLATTEN_DEPTH",
        unit="count",
        gates="Maximum recursion depth when flattening the timekeeper structure into leaves.",
        reason_kind="heuristic",
        reason="The BTF input is untrusted. The code gives no derivation for this depth.",
        breaks_if=(
            "A shallow limit omits leaves from deeply nested timekeepers. A high limit permits "
            "deeper recursion through malicious BTF."
        ),
    ),
    Threshold(
        key="module-symbols-max-modules",
        group=PROC_NET,
        module="pakunoda.recovery.module_symbols",
        attr="DEFAULT_MAX_MODULES",
        unit="count",
        gates="Maximum number of modules visited when collecting module symbols.",
        reason_kind="heuristic",
        reason=(
            "A distribution kernel loads about 100 to 200 modules. The limit prevents an "
            "unbounded walk through corrupt memory."
        ),
        breaks_if=(
            "A low maximum omits symbols from later modules on a host with many modules. A high "
            "one extends the walk through a corrupt ring."
        ),
    ),
    Threshold(
        key="module-symbols-max-symbols",
        group=PROC_NET,
        module="pakunoda.recovery.module_symbols",
        attr="DEFAULT_MAX_SYMBOLS",
        unit="count",
        gates="Maximum total number of symbols read from module symbol tables.",
        reason_kind="heuristic",
        reason=(
            "The ipv6 module contains a few thousand core symbols. The limit prevents an "
            "unbounded walk through corrupt memory."
        ),
        breaks_if=(
            "A low maximum omits symbols from later modules. A high one extends the read through "
            "a corrupt table."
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
        reason="Since 6.1, the kernel has set `KSYM_NAME_LEN` to 512.",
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
            "An offset beyond this range is inconsistent with a module string table. The code "
            "gives no derivation for the limit."
        ),
        breaks_if=(
            "A low limit excludes modules with very large string tables. A high one allows the "
            "reader to follow an invalid offset."
        ),
    ),
    Threshold(
        key="timekeeping-raw-interval-unshifted-size",
        group=TIMEKEEPING,
        module="pakunoda.recovery.timekeeping",
        attr="_RAW_INTERVAL_UNSHIFTED_SIZE",
        unit="bytes",
        gates=("Width required for `raw_interval` to test identity i (the unshifted u64 form)."),
        reason_kind="kernel",
        reason=(
            "In v4.11, `raw_interval` was a u32 holding the product shifted right by `shift`. "
            "Linux v4.12 stores the unshifted product in a u64. The check uses the field "
            "width and skips the earlier layout."
        ),
    ),
    Threshold(
        key="x86-64-cacheline-alignment-floor",
        group=TIMEKEEPING,
        module=_REGISTRY,
        attr="X86_64.cacheline_alignment_floor",
        unit="bytes",
        gates=(
            "Common divisor of the addresses of `____cacheline_aligned` objects on x86_64 "
            "(timekeeping identity b)."
        ),
        reason_kind="kernel",
        reason=(
            "On x86_64, `CONFIG_X86_L1_CACHE_SHIFT` is either 6 or 7. Both layouts meet the "
            "alignment requirement because 128 is a multiple of 64."
        ),
        kernel_link=KernelLink("X86_L1_CACHE_SHIFT", "arch/x86/Kconfig.cpu", 318),
    ),
    Threshold(
        key="aarch64-cacheline-alignment-floor",
        group=TIMEKEEPING,
        module=_REGISTRY,
        attr="AARCH64.cacheline_alignment_floor",
        unit="bytes",
        gates=(
            "Common divisor of the addresses of `____cacheline_aligned` objects on aarch64 "
            "(timekeeping identity b)."
        ),
        reason_kind="kernel",
        reason=(
            "The value of `L1_CACHE_SHIFT` changed from 7 to 6 in v4.15. Both layouts meet the "
            "alignment requirement because 128 is a multiple of 64."
        ),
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
        reason=NO_DERIVATION,
        breaks_if=breaks,
        test=test,
    )
    for key, attr, unit, gates, breaks, test in (
        (
            "mount-hash-neighbourhood",
            "NEIGHBOURHOOD",
            "bytes",
            "Maximum distance between any two members of a hash table cluster.",
            "A small distance separates the two tables. A large one brings unrelated pointers "
            "into the cluster.",
            "tests/unit/recovery/test_mount_hash_loose.py",
        ),
        (
            "mount-hash-max-buckets",
            "MAX_BUCKETS",
            "count",
            "Number of buckets the classifier reads per table.",
            "A small sample may provide too few nodes for a vote. A larger one increases the "
            "number of reads per candidate.",
            None,
        ),
        (
            "mount-hash-max-nodes",
            "MAX_NODES",
            "count",
            "Maximum number of nodes the classifier examines.",
            "A low limit may yield too few votes. A higher one requires more reads per candidate.",
            "tests/unit/recovery/test_mount_hash.py",
        ),
        (
            "mount-hash-min-votes",
            "MIN_VOTES",
            "count",
            "Minimum number of exclusive votes needed to classify a table.",
            (
                "A high minimum can leave tables on a quiet host unclassified. A low minimum lets "
                "a single coincidence determine the class."
            ),
            None,
        ),
        (
            "mount-hash-max-m-count",
            "MAX_M_COUNT",
            "count",
            "Largest plausible `mountpoint.m_count`.",
            "A low limit excludes busy mountpoints. A high one can admit pointers as counts.",
            None,
        ),
        (
            "mount-hash-min-coverage",
            "MIN_COVERAGE_PERCENT",
            "percent",
            "Percentage of hashed nodes for which the table must contain the corresponding bucket.",
            (
                "A high threshold can exclude a capture with a few inconsistent nodes due to "
                "acquisition smear. A low one can admit the wrong table."
            ),
            None,
        ),
        (
            "mount-hash-min-covered-nodes",
            "MIN_COVERED_NODES",
            "count",
            "Minimum number of nodes required for the coverage check.",
            (
                "A high minimum excludes hosts with few mounts. A low minimum allows one or two "
                "nodes to determine coverage."
            ),
            None,
        ),
        (
            "mount-hash-max-reverse-slots",
            "MAX_REVERSE_SLOTS",
            "slots",
            "Maximum number of slots read in full by the reverse check (8 MiB of buckets).",
            (
                "A low limit can exclude the table on a host with a large amount of memory. A "
                "high one permits a large read if the recorded size is corrupt."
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
        gates="Maximum number of nodes in the search for `super_blocks`, including the head.",
        reason_kind="code",
        reason=(
            "The source comment estimates dozens to hundreds of superblocks on a container "
            "host. It puts the limit about an order of magnitude higher and estimates a walk "
            "of less than a second even if the ring fails to close."
        ),
    ),
    Threshold(
        key="smeared-links-floor",
        group=WALKS,
        module=_SENTINELS,
        attr="_MAX_SMEARED_LINKS_FLOOR",
        unit="count",
        gates=(
            "Lower bound on the number of back-pointer mismatches tolerated within a single ring."
        ),
        reason_kind="code",
        reason=(
            "A live capture can record a list operation in progress. A tolerance of two leaves "
            "room for a second such operation."
        ),
    ),
    Threshold(
        key="smeared-links-fraction",
        group=WALKS,
        module=_SENTINELS,
        attr="_MAX_SMEARED_LINKS_FRACTION",
        unit="ratio",
        gates="Fraction of the ring allowed to have mismatched back-pointers.",
        reason_kind="heuristic",
        reason=(
            "On a busy host, the tolerance for two concurrent changes scales with the ring size. "
            "The code gives no derivation for the choice of 5 %."
        ),
        breaks_if=(
            "A low tolerance excludes rings captured on busy systems. A high tolerance can allow "
            "a different ring to pass the check."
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
        gates=(
            "Maximum number of additional function bodies reached by direct calls from "
            "`bpf_prog_put` in the search for `prog_idr`. The starting function is excluded."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit may exclude the function that contains the reference. A higher one "
            "increases decoding time per run."
        ),
    ),
    Threshold(
        key="prog-idr-max-progs",
        group=WALKS,
        module="pakunoda.recovery.prog_idr",
        attr="_MAX_PROGS",
        unit="count",
        gates="Maximum number of programs accepted during an IDR walk.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit excludes hosts with many BPF programs. A high one extends the walk "
            "through a corrupt tree."
        ),
    ),
    Threshold(
        key="etext-call-depth",
        group=WALKS,
        module="pakunoda.recovery.etext",
        attr="MAX_CALL_DEPTH",
        unit="count",
        gates="Number of call levels searched below a caller for a reference to `_etext`.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A shallow search can miss the reference when the compiler does not inline "
            "`core_kernel_text`. A deeper search requires decoding more function bodies."
        ),
    ),
    Threshold(
        key="etext-callee-bodies",
        group=WALKS,
        module="pakunoda.recovery.etext",
        attr="MAX_CALLEE_BODIES",
        unit="count",
        gates="Maximum number of callee bodies decoded when searching for `_etext`.",
        reason_kind="code",
        reason=(
            "The first function that `symbol_put_addr` calls is `core_kernel_text`. The "
            "depth-first walk therefore reaches it within the limit."
        ),
    ),
    Threshold(
        key="window-chunk",
        group=WALKS,
        module="pakunoda.recovery._scan",
        attr="WINDOW_CHUNK",
        unit="bytes",
        gates=(
            "Number of bytes per step when scanning a virtual address window for `idt_descr` or "
            "other data."
        ),
        reason_kind="code",
        reason=(
            "This value limits only the read size. Consecutive chunks overlap by the candidate "
            "length, so the earlier chunk contains any candidate that crosses the boundary. The "
            "result is independent of the chunk size."
        ),
    ),
    Threshold(
        key="tty-drivers-max-ring",
        test="tests/unit/recovery/test_tty_drivers.py",
        group=WALKS,
        module="pakunoda.recovery.tty_drivers",
        attr="_MAX_TTY_DRIVERS",
        unit="count",
        gates="Maximum number of nodes in the `tty_drivers` ring, including the head.",
        reason_kind="heuristic",
        reason=(
            "A machine typically registers tens of tty drivers. The limit of 4096 is well above "
            "this number and stops the walk if the ring fails to close."
        ),
        breaks_if=(
            "A low maximum excludes hosts with more drivers. A high one extends the walk through "
            "a broken ring."
        ),
    ),
    Threshold(
        key="ftrace-mod-maps-max-ring",
        test="tests/unit/recovery/test_ftrace_mod_maps.py",
        group=WALKS,
        module="pakunoda.recovery.ftrace_mod_maps",
        attr="_MAX_MOD_MAPS",
        unit="count",
        gates="Maximum number of nodes in the `ftrace_mod_maps` ring, including the head.",
        reason_kind="heuristic",
        reason=(
            "The estimate assumes at most one map per loaded module. A host typically loads "
            "up to a few hundred modules. The limit stops the walk if the ring fails to close."
        ),
        breaks_if=(
            "A low maximum excludes hosts with more module maps. A high one extends the walk "
            "through a broken ring."
        ),
    ),
    Threshold(
        key="ftrace-ops-max-chain-steps",
        test="tests/unit/recovery/test_ftrace_ops.py",
        group=WALKS,
        module="pakunoda.recovery.ftrace_ops",
        attr="_MAX_CHAIN_STEPS",
        unit="count",
        gates=(
            "Maximum number of comparisons with the sentinel, including the first node. "
            "The walk can reach the sentinel after at most 255 `next` links."
        ),
        reason_kind="heuristic",
        reason=(
            "Few `ftrace_ops` instances are registered. The code gives no derivation for the limit."
        ),
        breaks_if=(
            "A low limit excludes systems with many registered tracers. A high one extends the "
            "walk along a broken chain."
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
        gates=(
            "Lowest bit in `xa_flags` that can contain the `IDR_FREE` mark (bits 20 through 31)."
        ),
        reason_kind="heuristic",
        reason=(
            "The mark is `1 << __GFP_BITS_SHIFT`. Without lockdep, its position is bit 27 on v6.1 "
            "and bit 26 on v6.8. The range allows for changes across builds and releases."
        ),
        breaks_if=(
            "A narrow range excludes kernels whose GFP bit count falls outside it. A wide one "
            "increases the chance that a random flags word passes the check."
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
            "Internal xarray entries at or below this value represent markers (retry, zero or "
            "sibling). Higher entries can point to nodes."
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
        gates="Number of bytes of anchors per window when scanning for mount hash clusters.",
        reason_kind="code",
        reason=(
            "This value limits only the read size. Each read includes an additional "
            "`NEIGHBOURHOOD` margin to keep anchors intact at window boundaries."
        ),
    ),
    Threshold(
        key="mount-namespace-max-super-blocks",
        test="tests/unit/recovery/test_mount_namespace.py",
        group=WALKS,
        module="pakunoda.recovery.mount_namespace",
        attr="MAX_SUPER_BLOCKS",
        unit="count",
        gates=(
            "Maximum number of superblocks in a mount namespace or sockfs walk, excluding the head."
        ),
        reason_kind="heuristic",
        reason=(
            "The limit prevents an unbounded walk through a corrupt list. The code gives no "
            "derivation for the value."
        ),
        breaks_if=(
            "If the list exceeds the limit, the entire ring walk fails. A high limit extends "
            "the walk through a broken list."
        ),
    ),
    Threshold(
        key="mount-namespace-max-mounts-per-list",
        test="tests/unit/recovery/test_mount_namespace.py",
        group=WALKS,
        module="pakunoda.recovery.mount_namespace",
        attr="MAX_MOUNTS_PER_LIST",
        unit="count",
        gates="Maximum number of mounts read from the mount list of a single superblock.",
        reason_kind="heuristic",
        reason=(
            "The limit prevents an unbounded walk through a corrupt list. The code gives no "
            "derivation for the value."
        ),
        breaks_if=(
            "If a list exceeds the limit, Pakunoda skips the mounts of that superblock and "
            "marks the result as incomplete. A higher limit can prolong a walk of a broken list."
        ),
    ),
    Threshold(
        key="mount-namespace-max-mounts",
        test="tests/unit/recovery/test_mount_namespace.py",
        group=WALKS,
        module="pakunoda.recovery.mount_namespace",
        attr="MAX_MOUNTS",
        unit="count",
        gates="Maximum number of distinct mounts collected across superblocks or in one namespace.",
        reason_kind="heuristic",
        reason=(
            "The limit prevents an unbounded walk through a corrupt list. The code gives no "
            "derivation for the value."
        ),
        breaks_if=(
            "On reaching this limit across superblocks, the walk returns the mounts collected "
            "so far and marks the result as incomplete. A single namespace walk fails if it "
            "exceeds the limit. A higher limit can prolong a walk of a corrupt list or tree."
        ),
    ),
    Threshold(
        key="donor-probe-max-task-walk",
        group=WALKS,
        module="pakunoda.profile_probe",
        attr="MAX_TASK_WALK",
        unit="count",
        gates=(
            "Maximum length of the donor probe's `init_task.tasks` walk before it confirms a donor."
        ),
        reason_kind="heuristic",
        reason=(
            "The code describes the limit as larger than any plausible process count. However, it "
            "is below the kernel's default `pid_max` of 32768 and has no derivation."
        ),
        breaks_if=(
            "If the task count exceeds the limit, the probe rejects a valid donor. A high limit "
            "extends the walk through a corrupt ring."
        ),
    ),
    Threshold(
        key="donor-max-load-attempts",
        test="tests/unit/test_donor_fetch_walk.py",
        group=WALKS,
        module="pakunoda.profile_selector",
        attr="MAX_DONOR_LOAD_ATTEMPTS",
        unit="count",
        gates=(
            "Maximum number of donor files opened in one run before Pakunoda reports a broken "
            "cache and stops the search."
        ),
        reason_kind="heuristic",
        reason=(
            "Each attempt uses a lower-ranked donor, and genuine damage is usually sparse. The "
            "code gives no derivation for the limit."
        ),
        breaks_if=(
            "A few unreadable files can exhaust a small limit before the search reaches a "
            "readable donor. With a large limit and an empty payload directory, Pakunoda tries "
            "candidates one by one."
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
        gates=(
            "Maximum distance from the end of the text mapping in the page tables back to `_etext`."
        ),
        reason_kind="code",
        reason=(
            "The mapping ends at `PFN_ALIGN(_etext)` on x86_64 and at `_etext` on arm64. One page "
            "would suffice in these cases. The 2 MiB limit also accommodates a large-page leaf."
        ),
    ),
    Threshold(
        key="utsname-sweep-hits",
        test="tests/unit/recovery/test_scan.py",
        group=OTHER,
        module="pakunoda.recovery.utsname",
        attr="_MAX_SWEEP_HITS",
        unit="count",
        gates="Maximum number of matches retained by either `init_uts_ns` scan.",
        reason_kind="code",
        reason=(
            "The limit exceeds the observed count in the corpus by three orders of magnitude. If "
            "either scan reaches it, Pakunoda publishes no address."
        ),
    ),
    Threshold(
        key="utsname-image-span",
        group=OTHER,
        module="pakunoda.recovery.utsname",
        attr="_IMAGE_SPAN_ABOVE",
        unit="bytes",
        gates="Extent of the `init_uts_ns` search window beyond the `.rodata` anchor.",
        reason_kind="measured",
        reason=(
            "The window covers the largest observed distance in the corpus while excluding most "
            "slab copies."
        ),
    ),
    Threshold(
        key="init-mm-scan-radius",
        test="tests/unit/test_data_symbols_init_mm.py",
        group=OTHER,
        module="pakunoda.symbol_synthesis.init_mm_scan",
        attr="_INIT_MM_SCAN_RADIUS",
        unit="bytes",
        gates="Search radius around `init_task` for `init_mm`.",
        reason_kind="measured",
        reason=(
            "The radius is the next power of two above the largest observed distance between "
            "`init_task` and `init_mm` (4.4 MiB on x86_64 5.14.0-611.45.1.el9_7)."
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
            "Smaller radius used to retry the `init_mm` search if the initial window extends "
            "beyond the dump."
        ),
        reason_kind="code",
        reason=(
            "A read beyond the physical range raises an exception instead of returning partial "
            "data. Since all acceptance criteria depend on the candidate itself, narrowing the "
            "window reduces coverage without introducing an incorrect result."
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
        gates="Maximum `mm_count` for an `init_mm` candidate (range 1 to 10).",
        reason_kind="heuristic",
        reason=(
            "The value of `init_mm.mm_count` starts at 1 and increases with lazy-TLB users. The "
            "code gives no derivation for the maximum."
        ),
        breaks_if=(
            "A low maximum can exclude a host on which many CPUs borrow `init_mm` lazily. A high "
            "one increases the chance that a random pair of words passes the check."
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
        gates="Maximum `mm_users` for an `init_mm` candidate (range 1 to 1000).",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low maximum can exclude a live `init_mm` with an unusual number of users. A high "
            "one increases the chance that a random word passes the check."
        ),
    ),
    Threshold(
        key="init-mm-walker-pgds",
        test="tests/unit/test_init_mm_walker_confirmation.py",
        group=OTHER,
        module="pakunoda.symbol_synthesis.init_mm",
        attr="_MAX_WALKER_TESTED_PGDS",
        unit="count",
        gates="Maximum number of distinct `pgd` values tested with separate page-table walkers.",
        reason_kind="heuristic",
        reason=(
            "The walker is intended to test a few remaining candidates. A filter may leave a "
            "thousand. The code gives no derivation for the limit of 16."
        ),
        breaks_if=(
            "A low limit can exclude the correct `pgd`. A high one requires a walker for each "
            "additional decoy."
        ),
    ),
    Threshold(
        key="iomem-scan-radius",
        test="tests/unit/test_data_symbols_carved_symbols.py",
        group=OTHER,
        module=_IOMEM,
        attr="_IOMEM_SCAN_RADIUS",
        unit="bytes",
        gates="Search radius around `init_task` for `iomem_resource`.",
        reason_kind="heuristic",
        reason=(
            "According to a code comment, `iomem_resource` lies less than 0.5 MiB from "
            "`init_task` in the validation corpus. There is no corresponding measurement in "
            "`measurements.json`."
        ),
        breaks_if=(
            "A short search misses the root if the kernel's `.data` layout places "
            "`iomem_resource` further from `init_task`. A wider search reads more physical memory "
            "and tests more candidates."
        ),
    ),
    Threshold(
        key="iomem-min-children",
        group=OTHER,
        module=_IOMEM,
        attr="_IOMEM_MIN_CHILDREN",
        unit="count",
        gates=(
            "Minimum number of top-level children that must point back to a candidate "
            "`iomem_resource` as their parent."
        ),
        reason_kind="code",
        reason=(
            "A single back-pointer could occur by chance. Every booted kernel registers several "
            "children."
        ),
    ),
    Threshold(
        key="iomem-max-children",
        group=OTHER,
        module=_IOMEM,
        attr="_IOMEM_MAX_CHILDREN",
        unit="count",
        gates="Maximum length of the `iomem_resource` sibling walk.",
        reason_kind="code",
        reason=(
            "A typical top-level list contains dozens to a few hundred entries. The walk rejects "
            "any repeated node it visits. At the limit, it keeps the count if the last sibling "
            "pointer is readable, even if that pointer is non-NULL."
        ),
    ),
    Threshold(
        key="iomem-child-name-max",
        test="tests/unit/test_data_symbols_r249.py",
        group=OTHER,
        module=_IOMEM,
        attr="_IOMEM_CHILD_NAME_MAX",
        unit="bytes",
        gates=(
            "Number of bytes read for the name of a child resource, including the terminating NUL."
        ),
        reason_kind="heuristic",
        reason=(
            "Device-tree resource names can exceed 64 bytes. The code gives no derivation for the "
            "choice of 256."
        ),
        breaks_if=(
            "With a lower limit, one long device-tree name can invalidate the entire walk. "
            "A higher limit leaves the result for short names unchanged, although the reader "
            "can fetch more bytes before it checks for the first NUL."
        ),
    ),
    Threshold(
        key="iomem-min-end-bits",
        group=OTHER,
        module=_IOMEM,
        attr="_IOMEM_MIN_END_BITS",
        unit="bits",
        gates="Minimum bit length of `iomem_resource.end`. All bits in this value must be set.",
        reason_kind="kernel",
        reason=(
            "The value of `end` identifies the highest physical byte (-1, or the CPU's physical "
            "address width on x86). Requiring 32 bits distinguishes it from `ioport_resource` "
            "(0xffff)."
        ),
    ),
    Threshold(
        key="function-read-limit",
        group=OTHER,
        module="pakunoda.symbol_synthesis.code_reads",
        attr="_FUNCTION_READ_LIMIT",
        unit="bytes",
        gates="Number of bytes read from a text symbol for code-anchored decoding.",
        reason_kind="code",
        reason=(
            "The read covers a copy of `lookup_mountpoint` inlined in `get_mountpoint`. If the "
            "decoder reaches no return instruction, it reports an incomplete decode."
        ),
    ),
    Threshold(
        key="text-tier-min-unexported",
        test="tests/unit/test_data_symbols_r249.py",
        group=OTHER,
        module="pakunoda.symbol_synthesis.code_reads",
        attr="_TEXT_TIER_MIN_UNEXPORTED",
        unit="count",
        gates=(
            "Minimum number of non-exported text symbols needed to establish that a complete "
            "text-symbol tier populated the table."
        ),
        reason_kind="code",
        reason=(
            "A complete tier provides tens of thousands of static function names. A `KALLSYMS=n` "
            "table contains only exports and a few bounds. The threshold of 256 lies well between "
            "the two counts."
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
            "Minimum number of checkable facts needed to infer provenance from contradictions in "
            "a vmcoreinfo note."
        ),
        reason_kind="heuristic",
        reason=(
            "If both facts in a two-fact note disagree, an omitted structure in the profile is an "
            "equally plausible explanation. The code gives no derivation for the threshold of 8."
        ),
        breaks_if=(
            "A high minimum leaves a foreign note with few facts unreported. If the minimum is "
            "too low, omissions in the profile can cause Pakunoda to attribute a matching note to "
            "another build."
        ),
    ),
    Threshold(
        key="vmcoreinfo-contradiction-fraction",
        group=OTHER,
        module="pakunoda.core.vmcoreinfo_layout",
        attr="SYSTEMIC_CONTRADICTION_FRACTION",
        unit="ratio",
        gates=(
            "Fraction of checked facts that must disagree before Pakunoda treats the disagreement "
            "as systemic."
        ),
        reason_kind="code",
        reason="A blob from another build typically disagrees on most offsets.",
    ),
    Threshold(
        key="vmcoreinfo-note-read",
        group=OTHER,
        module="pakunoda.scanners.vmcoreinfo_scanner",
        attr="_NOTE_READ_BYTES",
        unit="bytes",
        gates="Amount of text read at each vmcoreinfo candidate.",
        reason_kind="heuristic",
        reason=(
            "The code describes the read as several times the largest observed note, yet short "
            "enough to avoid a scan. No measurement supports this statement. The kernel limits "
            "the note to `VMCOREINFO_BYTES` (`PAGE_SIZE`), which is 4 KiB on x86_64."
        ),
        kernel_link=_k("VMCOREINFO_BYTES", "include/linux/vmcore_info.h", 23),
        breaks_if=(
            "A short read can truncate a full note on an arm64 kernel with 16 or 64 KiB pages and "
            "omit keys near the end. A longer read increases the amount of data read per "
            "candidate."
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
        gates="Maximum number of `OSRELEASE=` matches parsed as vmcoreinfo candidates.",
        reason_kind="heuristic",
        reason=(
            "The same string occurs in page-cached kernel sources and format strings. The limit "
            "allows for more decoys than genuine notes, although the code does not derive the "
            "value."
        ),
        breaks_if=(
            "A low limit can be exhausted by decoys that precede the note in physical memory. A "
            "high one requires more reads and parsing."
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
        gates="Number of vmcoreinfo candidates returned in descending order of confidence.",
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "A low limit may exclude the live note if stale copies outrank it. A higher one "
            "passes more stale copies to callers."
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
            "Initial confidence in a vmcoreinfo candidate. Each item of evidence adds 0.1, up to "
            "a maximum of 0.95."
        ),
        reason_kind="heuristic",
        reason=NO_DERIVATION,
        breaks_if=(
            "The score ranks notes against one another and against results from other scanners. "
            "Changing the initial value can affect which callers treat a note as strong evidence."
        ),
    ),
    Threshold(
        key="kernel-config-hits",
        group=OTHER,
        module="pakunoda.scanners.kernel_config_scanner",
        attr="MAX_CONFIG_HITS",
        unit="count",
        gates="Maximum number of `IKCFG_ST` matches considered.",
        reason_kind="code",
        reason=(
            "Most matches come from copies of `scripts/extract-ikconfig` in the page cache. These "
            "can precede the actual configuration."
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
        reason="The allowed range for `LOG_BUF_SHIFT` in `init/Kconfig` is 12 to 25.",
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
        reason=(
            "The kernel defines `LOG_BUF_LEN_MAX` in `kernel/printk/printk.c` as 2 GiB (`1 << 31` "
            "as a u32)."
        ),
        kernel_link=_k("LOG_BUF_LEN_MAX", "kernel/printk/printk.c", 526),
    ),
    Threshold(
        key="taint-enterprise-flags",
        group=OTHER,
        module="pakunoda.core.taint_flags",
        attr="_ENTERPRISE_FLAGS_COUNT",
        unit="count",
        gates="Slot count below which the scan continues across all-zero `taint_flags` slots.",
        reason_kind="kernel",
        reason=(
            "RHEL 8/9 and SUSE pad the table to 32 entries, the enterprise value of "
            "`TAINT_FLAGS_COUNT`."
        ),
    ),
    Threshold(
        key="taint-desc-window",
        group=OTHER,
        module="pakunoda.core.taint_flags",
        attr="_DESC_WINDOW",
        unit="bytes",
        gates="Maximum distance between two `desc` pointers in a single run of `taint_flags`.",
        reason_kind="code",
        reason=(
            "The range exceeds the entire `.rodata` section of distribution kernels but still "
            "excludes pointers into the direct map, vmalloc space or modules."
        ),
    ),
    Threshold(
        key="dump-seam-window",
        test="tests/unit/core/test_memory_dump_scan_window.py",
        group=OTHER,
        module="pakunoda.core.memory_dump",
        attr="_SEAM_WINDOW",
        unit="bytes",
        gates=(
            "Distance on either side of a segment boundary that the scanner rereads as one buffer."
        ),
        reason_kind="code",
        reason=(
            "The limit covers the longest pattern and its lookahead across the boundary. All "
            "patterns in the codebase are considerably shorter."
        ),
    ),
    Threshold(
        key="dump-enough-distinct-pages",
        test="tests/unit/core/test_dump_viability.py",
        group=OTHER,
        module="pakunoda.core.dump_viability",
        attr="ENOUGH_DISTINCT",
        unit="count",
        gates=(
            "Number of distinct pages at which the viability check stops counting. A dump with "
            "more than one distinct page already passes."
        ),
        reason_kind="code",
        reason=(
            "Counting further would require hashing another gigabyte without affecting any "
            "decision."
        ),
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
