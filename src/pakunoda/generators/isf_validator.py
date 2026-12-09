"""ISF JSON validation against Volatility 3 schema 6.2.0."""

from __future__ import annotations

import base64
import copy
import json
import logging
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

from pakunoda.arch.detection import detect_arch_from_banner
from pakunoda.arch.kernel_config import NOT_SET
from pakunoda.checks import Check, CheckContext, Finding, Severity, check, run_checks
from pakunoda.core.constants import (
    DTB_SYMBOLS,
    ISF_TOP_LEVEL_SECTIONS,
    PAKUNODA_PROVENANCE_KEY,
    PROFILE_MODE_KEY,
    PROFILE_MODE_RECONSTRUCTED,
    SYMBOL_ALTERNATIVE_GROUPS,
    SYMBOL_RELEASE_RANGES,
    VOL3_REQUIRED_SYMBOLS,
    group_deficit,
    group_is_answered,
)
from pakunoda.core.isf_descriptors import (
    ALWAYS_RESOLVABLE_BASE_TYPES,
    DESCRIPTOR_SECTIONS,
    MAX_RESOLVE_DEPTH,
    SECTION_NAMES,
    descriptor_targets,
    missing_targets,
)
from pakunoda.core.isf_flatten import flatten_isf_fields
from pakunoda.core.paging_mode import PAGING_LEVELS_KEY, image_features
from pakunoda.core.symbol_invariants import (
    SYMBOL_TABLE_INVARIANTS,
    SymbolTableInvariant,
)
from pakunoda.core.upstream_defects import defects_for_plugin
from pakunoda.core.version_utils import (
    VERSION_UNAVAILABLE,
    parse_kernel_version,
    spell_release,
)
from pakunoda.core.vol3_contract import (
    DEFAULT_VOL_BUILD,
    PLUGIN_CONTRACTS,
    SYMBOL_REQUIREMENTS,
    VOID_TYPE,
    expected_absence,
)
from pakunoda.generators.known_symbols import KNOWN_SYMBOL_TYPES

if TYPE_CHECKING:
    from pakunoda.core.upstream_defects import UpstreamDefect
    from pakunoda.core.version_utils import Release
    from pakunoda.core.vol3_contract import (
        AlternativeGroup,
        EnumRequirement,
        MemberRequirement,
        PluginContract,
        ScopedRequirement,
        TypeRequirement,
        VolBuild,
    )

logger = logging.getLogger(__name__)

_VENDORED_SCHEMA_PATH = Path(__file__).parent.parent / "vendor" / "isf_schema_6_2_0.json"


@lru_cache(maxsize=1)
def _load_isf_schema() -> dict[str, Any] | None:
    """Load the ISF 6.2.0 JSON schema, vendored copy first.

    Falls back to the volatility3 package schema if the vendored copy
    is not found.  Returns ``None`` when neither source is available.
    Cached, since the schema is fixed for the life of the process.
    """
    # 1. Vendored copy (works without volatility3 installed)
    if _VENDORED_SCHEMA_PATH.is_file():
        try:
            return json.loads(_VENDORED_SCHEMA_PATH.read_text(encoding="utf-8"))  # type: ignore[no-any-return]
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("Failed to load vendored ISF schema: %s", exc)

    # 2. Fallback: volatility3 package
    try:
        import importlib.resources as _resources  # noqa: PLC0415

        _vol3_schemas = _resources.files("volatility3") / "schemas" / "schema-6.2.0.json"
        return json.loads(_vol3_schemas.read_text(encoding="utf-8"))  # type: ignore[no-any-return]
    except Exception:  # noqa: BLE001 — optional dependency
        logger.debug("volatility3 schema not available either")

    return None


@lru_cache(maxsize=1)
def _compiled_schema_validator() -> Callable[[dict[str, Any]], Any] | None:
    """Return a compiled schema validator, or ``None`` if unavailable.

    ``fastjsonschema`` compiles the schema once into Python source, an
    order-of-magnitude faster than ``jsonschema`` re-resolving the recursive
    ``oneOf``/``$ref`` graph per symbol, with identical accept/reject behaviour.
    Cached process-wide. Returns ``None`` when ``fastjsonschema`` is missing or
    compilation fails; the caller then falls back to ``jsonschema``.

    ``use_formats=False`` keeps the backends in agreement: Volatility 3 builds
    its ``jsonschema`` validator without a ``format_checker``
    (``volatility3/schemas/__init__.py``), so the schema's ``format: date-time``
    on ``metadata.producer.datetime`` must not be enforced here either. The
    draft is not chosen by us: the version-less ``$schema`` makes each library
    pick its own newest draft, harmless for the keywords the ISF schema uses;
    ``tests/unit/test_isf_validator_backends.py`` pins both resolved drafts.
    """
    schema = _load_isf_schema()
    if schema is None:
        return None
    try:
        import fastjsonschema  # noqa: PLC0415

        # compile() may mutate the schema dict in place; give it a private copy
        # so the jsonschema fallback path keeps an unmodified schema.
        validator: Callable[[dict[str, Any]], Any] = fastjsonschema.compile(
            copy.deepcopy(schema), use_formats=False
        )
        return validator
    except ImportError:
        logger.debug("fastjsonschema not installed — using jsonschema")
    except Exception as exc:  # noqa: BLE001 — never fail extraction on this
        logger.debug("Schema compilation failed (%s) — using jsonschema", exc)
    return None


@lru_cache(maxsize=1)
def _interpreted_schema_validator() -> tuple[Any | None, str | None]:
    """Return ``(validator, None)``, or ``(None, reason)`` if none can be built.

    Built exactly the way Volatility 3 builds its own
    (``jsonschema.validators.validator_for(schema)``, no ``format_checker``), so
    the fallback path's verdicts are the consumer's verdicts by construction.

    The *reason* is returned because this is the last backend: without it a
    requested schema check must be reported as unperformed, not as passed.
    ``validator_for`` warns that the schema's ``$schema`` metaschema is not
    found, so construction raises under ``PYTHONWARNINGS=error``. The draft is
    deliberately not pinned: pinning would silence that warning and keep
    certifying profiles after Volatility starts rejecting them. Cached, because
    building a validator per call costs far more than validating with one.
    """
    schema = _load_isf_schema()
    if schema is None:
        return None, "the ISF 6.2.0 schema could not be loaded"
    try:
        import jsonschema  # noqa: PLC0415

        return jsonschema.validators.validator_for(schema)(schema), None
    except ImportError as exc:
        logger.debug("jsonschema not installed (%s)", exc)
        return None, f"jsonschema is not installed ({exc})"
    except Exception as exc:  # noqa: BLE001 — reported, never raised at the caller
        logger.debug("Could not build jsonschema validator (%s)", exc)
        return None, f"the jsonschema validator could not be built ({exc})"


# Critical types that Volatility 3 Linux plugins need
CRITICAL_STRUCTS: tuple[str, ...] = (
    "task_struct",
    "mm_struct",
    "vm_area_struct",
    "file",
    "dentry",
    "inode",
    "super_block",
    "cred",
    "nsproxy",
    "pid_namespace",
    "mount",
    "socket",
    "sock",
    "inet_sock",
    "module",
    "list_head",
    "rb_node",
)

# Vol3-required symbols that cannot be asked for unconditionally. The validator
# is handed an ISF, not an architecture and not a kernel release, so a symbol
# whose presence depends on either would warn on profiles that are entirely
# correct. Everything not excluded here is critical, so the two lists are
# defined in terms of each other rather than maintained separately.

#: Volatility needs one of these, not all, and `_check_dtb_symbol_present` asks.
#:
#: A flat exclusion rather than a `SYMBOL_ALTERNATIVE_GROUPS` check: DTB names
#: are complementary by architecture (ARM64 has `swapper_pg_dir`, x86_64
#: `init_top_pgt` or `init_level4_pgt`), and an ISF read off disk carries no
#: `ArchDefinition` to tell a genuine absence from a defect. This deliberately
#: diverges from `unsatisfied_required_symbols`, where over-reporting only
#: costs a recovery attempt; here it would be a false warning.
_DTB_ALTERNATIVES = frozenset(DTB_SYMBOLS)

#: x86_64 memory-layout symbols. An ARM64 kernel has no such variables.
_ARCH_SPECIFIC_SYMBOLS = frozenset(
    {
        "page_offset_base",
        "vmemmap_base",
        "vmalloc_base",
        "idt_table",
    }
)

#: The printk ring buffer replaced the log_buf cursors in 5.10, so a kernel
#: carries `prb` or the legacy five and never both.
#:
#: This flat exclusion only decides whether a name is ever required
#: (`CRITICAL_SYMBOLS`). Whether an absent name warns on a given ISF is decided
#: per profile by `_check_partial_printk_group`, which flags a partial legacy
#: answer. `log_buf` and `log_buf_len` belong to no `SYMBOL_ALTERNATIVE_GROUPS`
#: entry; kernels on both sides of 5.10 carry them, so excusing them is inert.
_PRINTK_ALTERNATIVES = frozenset(
    {
        "log_buf",
        "log_buf_len",
        "log_first_idx",
        "log_next_idx",
        "clear_idx",
        "prb",
    }
)

#: The subset of `_PRINTK_ALTERNATIVES` that genuinely alternates (excludes
#: `log_buf`/`log_buf_len`; see the comment above). Derived from
#: `SYMBOL_ALTERNATIVE_GROUPS` rather than restated, so the two cannot list
#: different names for the same group.
_PRINTK_GROUP = next(g for g in SYMBOL_ALTERNATIVE_GROUPS if any("prb" in answer for answer in g))
_PRINTK_GROUP_NAMES = frozenset().union(*_PRINTK_GROUP)

#: Every name whose existence `SYMBOL_RELEASE_RANGES` ties to a release, on
#: either side of the boundary (`vmap_area_list` removed in 6.9, `vmap_nodes`
#: introduced in 6.9). `validate_isf` derives no release from the profile, so
#: it excuses these unconditionally; `unsatisfied_required_symbols` can check
#: the window because it is given the dump's banner.
#:
#: WARNING: any name added to `SYMBOL_RELEASE_RANGES` is silently demoted out
#: of `CRITICAL_SYMBOLS`. Only add a name whose existence depends on the release.
_RELEASE_SCOPED = frozenset(SYMBOL_RELEASE_RANGES)

_NON_CRITICAL_SYMBOLS = (
    _DTB_ALTERNATIVES | _ARCH_SPECIFIC_SYMBOLS | _PRINTK_ALTERNATIVES | _RELEASE_SCOPED
)

#: Symbols whose absence is a plugin failure attributable to the profile: every
#: `VOL3_REQUIRED_SYMBOLS` name not excused above.
CRITICAL_SYMBOLS: tuple[str, ...] = tuple(
    name for name in VOL3_REQUIRED_SYMBOLS if name not in _NON_CRITICAL_SYMBOLS
)

# Fields without which process enumeration cannot work at all: the structural
# probe treats their absence as disqualifying.
TASK_STRUCT_REQUIRED_FIELDS: tuple[str, ...] = (
    "comm",
    "pid",
    "tasks",
    "mm",
)

# Everything a well-formed profile should carry: the required fields plus tgid,
# derived so the structural probe and the validator cannot disagree.
TASK_STRUCT_ESSENTIAL_FIELDS: tuple[str, ...] = (
    *TASK_STRUCT_REQUIRED_FIELDS,
    "tgid",
)

# Prefix of the error raised when schema validation was requested but no backend
# could be built. Distinct from "JSON schema violation" on purpose: one says the
# profile is wrong, the other says we do not know whether it is.
SCHEMA_UNCHECKED_ERROR_PREFIX = "JSON schema check could not be performed"


@dataclass
class ValidationResult:
    """Result of ISF validation."""

    is_valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _record(result: ValidationResult, finding: Finding) -> None:
    """File *finding* in ``findings`` and in the message list of its severity."""
    result.findings.append(finding)
    if finding.severity is Severity.ERROR:
        result.errors.append(finding.message)
        result.is_valid = False
    else:
        result.warnings.append(finding.message)


def _record_all(result: ValidationResult, findings: Iterable[Finding]) -> None:
    """`_record` every finding in order."""
    for finding in findings:
        _record(result, finding)


def validate_isf(
    isf: dict[str, Any],
    *,
    check_schema: bool = True,
    checks: Iterable[Check] = (),
    arch: str | None = None,
) -> ValidationResult:
    """Validate an ISF dict for Volatility 3 compatibility.

    Checks:
    1. JSON schema conformance (skippable, and by far the most expensive)
    2. Required top-level sections exist
    3. Pointer base type exists (critical for arch detection)
    4. Critical structs and symbols are present
    5. task_struct has essential fields
    6. Every type descriptor resolves to a definition in the same profile

    Pass ``check_schema=False`` when schema conformance is already established
    (a borrowed dwarf2json profile, say): the schema check costs seconds, the
    structural checks milliseconds. A requested schema check that *cannot run*
    is an error, never a pass.

    *checks* run after the built-in ones, and only when every required section
    is present; a check that raises becomes an ERROR finding. The global
    registry in `pakunoda.checks` is never consulted here, so a caller's
    verdict depends only on what it passes. *arch* is the architecture name
    those checks see as `CheckContext.arch`; the built-in checks ignore it.
    """
    result = ValidationResult(is_valid=True)

    if check_schema:
        _check_isf_schema(isf, result)

    return _validate_isf_structure(isf, result, checks, arch)


#: Names of the two steps that run outside `_BUILTIN_CHECKS`.
_SCHEMA_CHECK_NAME = "isf.schema"
_SECTIONS_CHECK_NAME = "isf.sections"


def _record_schema_error(result: ValidationResult, message: str) -> None:
    """Attach a schema-check failure to the result and invalidate it."""
    _record(result, Finding(_SCHEMA_CHECK_NAME, Severity.ERROR, message))


def _check_isf_schema(isf: dict[str, Any], result: ValidationResult) -> None:
    """Record any JSON schema violation, or why none could be looked for.

    Prefers the compiled validator (identical verdicts, much faster). An
    *unrunnable* check is an error, never a silent pass; the pipeline still
    emits the profile alongside its validation errors.
    """
    compiled = _compiled_schema_validator()
    if compiled is not None:
        _run_compiled_schema_check(compiled, isf, result)
        return
    _run_interpreted_schema_check(isf, result)


def _run_compiled_schema_check(
    compiled: Callable[[dict[str, Any]], Any],
    isf: dict[str, Any],
    result: ValidationResult,
) -> None:
    """Validate with the compiled ``fastjsonschema`` validator."""
    try:
        compiled(isf)
        logger.debug("ISF passed JSON schema validation (compiled)")
    except Exception as exc:  # noqa: BLE001 — fastjsonschema raises its own type
        _record_schema_error(result, f"JSON schema violation: {exc}")


def _run_interpreted_schema_check(isf: dict[str, Any], result: ValidationResult) -> None:
    """Validate with the interpreted ``jsonschema`` backend, or say why not."""
    interpreted, unavailable_reason = _interpreted_schema_validator()
    if interpreted is None:
        _record_schema_error(result, f"{SCHEMA_UNCHECKED_ERROR_PREFIX}: {unavailable_reason}")
        return

    try:
        import jsonschema  # noqa: PLC0415
    except ImportError as exc:  # pragma: no cover — the validator above needed it
        _record_schema_error(result, f"{SCHEMA_UNCHECKED_ERROR_PREFIX}: {exc}")
        return
    _record_best_schema_violation(jsonschema, interpreted, isf, result)


def _record_best_schema_violation(
    jsonschema: Any, interpreted: Any, isf: dict[str, Any], result: ValidationResult
) -> None:
    """Report the most specific violation the interpreted validator finds."""
    # best_match, not the first error: it descends into a failing ``oneOf``'s
    # ``context`` to name the offending field rather than reporting that the
    # whole ``metadata`` blob "is not valid under any of the given schemas".
    violation = jsonschema.exceptions.best_match(interpreted.iter_errors(isf))
    if violation is None:
        logger.debug("ISF passed JSON schema validation")
        return
    _record_schema_error(result, f"JSON schema violation: {violation.message}")


#: Which ISF section a terminal type descriptor's ``name`` must be a key of.
#: Shared with the emitter through `core.isf_descriptors`, so what it refuses to
#: write and what this module refuses to accept cannot drift apart.
_DESCRIPTOR_SECTIONS = DESCRIPTOR_SECTIONS

#: Descriptor nesting the walk will follow: the depth the emitter stops building
#: at (`core.isf_descriptors.MAX_RESOLVE_DEPTH`), so nothing Pakunoda writes is
#: deeper. For donor profiles it guards against hostile or cyclic descriptors.
_MAX_DESCRIPTOR_DEPTH = MAX_RESOLVE_DEPTH

#: How many missing target names the single inherited-dangle warning names
#: before it elides the rest; one warning per dangle would bury every other
#: diagnostic in the result.
_DANGLING_WARNING_LIMIT = 10

#: Base-type names excused from resolution; see `core.isf_descriptors` for why.
_ALWAYS_RESOLVABLE_BASE_TYPES = ALWAYS_RESOLVABLE_BASE_TYPES

#: The key inside the `PAKUNODA_PROVENANCE_KEY` block beneath which
#: `stamp_selected_donor_provenance` nests the donor's own producer block.
#: Restated so this module does not import the pipeline; a test asserts it
#: equals `pipeline_stages.keys.DONOR_PROVENANCE_KEY`.
_DONOR_PROVENANCE_KEY = "donor_profile"


@dataclass(frozen=True)
class DanglingReport:
    """Type references that resolve to no definition in the same ISF.

    Split by *attribution*, because the fact of a dangle says nothing about
    whose defect it is. A borrowed dwarf2json profile routinely references
    types its own `user_types` omits, and rejecting those would reject the
    entire donor path; a descriptor Pakunoda wrote itself has no such excuse.
    """

    #: Symbol name -> the missing target names its own descriptor references,
    #: for descriptors Pakunoda authored. These are defects.
    authored: dict[str, list[str]] = field(default_factory=dict)
    #: Missing target name -> the sites referring to it, for everything else.
    #: Reported as one summarised warning.
    inherited: dict[str, list[str]] = field(default_factory=dict)
    #: Who produced this profile, as `_producer_name` resolves it; never the
    #: `VOL3_PRODUCER_NAME` compatibility identity. Reads `pakunoda` on an
    #: emitted donor profile -- see `donor_producer` for whose the types are.
    producer: str | None = None
    #: The donor's *own* producer name, recorded only when this profile was
    #: stamped as a selected donor; the summary warning prefers it to `producer`.
    donor_producer: str | None = None


#: The shared descriptor walk from `core.isf_descriptors`, under the names this
#: module's call sites and tests use.
_descriptor_targets = descriptor_targets
_missing_targets = missing_targets


def _nested(root: Any, *keys: str) -> Any:
    """Follow *keys* through nested dicts, yielding whatever is there or ``None``.

    Every metadata read tolerates a malformed document at each level through
    this one helper, so two readers of the same block cannot drift apart.
    """
    for key in keys:
        if not isinstance(root, dict):
            return None
        root = root.get(key)
    return root


def _nested_str(root: Any, *keys: str) -> str | None:
    """`_nested`, narrowed to a string: anything else reads as ``None``."""
    value = _nested(root, *keys)
    return value if isinstance(value, str) else None


def isf_pointer_size(isf: Mapping[str, Any]) -> int | None:
    """The size of *isf*'s ``pointer`` base type, or ``None`` if it has none."""
    pointer = (isf.get("base_types") or {}).get("pointer")
    size = pointer.get("size") if isinstance(pointer, dict) else None
    return size if isinstance(size, int) and size > 0 else None


def _image_features(isf: Mapping[str, Any]) -> frozenset[str] | None:
    """The image features this profile's own provenance states, or ``None``.

    Read from the paging record `pipeline` stamps from the kernel's vmcoreinfo
    (`core.paging_mode`); a profile without one -- a dwarf2json file, or a run
    whose note did not print ``pgtable_l5_enabled`` -- states nothing.
    """
    record = _nested(isf, "metadata", "producer", PAKUNODA_PROVENANCE_KEY, PAGING_LEVELS_KEY)
    return image_features(record)


def _pakunoda_field(isf: Mapping[str, Any], key: str) -> str | None:
    """One string out of Pakunoda's nested provenance block, or ``None``.

    Serves Pakunoda's own *name* and the *mode*. Not ``metadata.producer``:
    that slot holds the ``dwarf2json`` compatibility identity
    (`constants.VOL3_PRODUCER_NAME`) and says nothing about who wrote the types.
    """
    return _nested_str(isf, "metadata", "producer", PAKUNODA_PROVENANCE_KEY, key)


def _producer_name(isf: Mapping[str, Any]) -> str | None:
    """Who to name as this profile's producer in a diagnostic.

    Prefers Pakunoda's nested name, so a profile Pakunoda emitted reads
    ``pakunoda`` rather than the ``dwarf2json`` compatibility identity sitting
    in the outer slot. Falls back to the outer name, which is what a profile
    Pakunoda never touched -- a raw dwarf2json file -- carries.
    """
    return _pakunoda_field(isf, "name") or _nested_str(isf, "metadata", "producer", "name")


def _donor_producer_name(isf: Mapping[str, Any]) -> str | None:
    """The donor's *own* producer name, when this ISF was stamped as selected.

    `stamp_selected_donor_provenance` nests a copy of the donor's original
    producer block here. The outer slot cannot be read as an origin, since on
    other paths it carries the `VOL3_PRODUCER_NAME` compatibility identity.
    """
    return _nested_str(
        isf,
        "metadata",
        "producer",
        PAKUNODA_PROVENANCE_KEY,
        _DONOR_PROVENANCE_KEY,
        "producer",
        "name",
    )


def _is_authored(sym_name: str, desc: Any, mode: str | None) -> bool:
    """Whether Pakunoda, rather than a donor, wrote this symbol's descriptor.

    True when the profile is `PROFILE_MODE_RECONSTRUCTED`, or the descriptor
    the ISF actually carries equals the curated `KNOWN_SYMBOL_TYPES` entry
    (`profile_selector` may keep a donor's own spelling). Keyed on the mode,
    not the producer name, which is ``dwarf2json`` on every path. No mode
    reads as not-reconstructed: a missed error beats rejecting the donor path.
    """
    if mode == PROFILE_MODE_RECONSTRUCTED:
        return True
    curated = KNOWN_SYMBOL_TYPES.get(sym_name)
    return curated is not None and desc == curated


def dangling_type_references(isf: Mapping[str, Any]) -> DanglingReport:
    """Find type references in ``isf`` that no definition in ``isf`` satisfies.

    Walks every symbol's descriptor and every `user_types` field descriptor.
    Field-position dangles are always inherited: no field descriptor comes from
    `KNOWN_SYMBOL_TYPES`, which types symbols only.
    """
    sections: dict[str, Any] = {name: isf.get(name) or {} for name in SECTION_NAMES}
    producer = _producer_name(isf)
    mode = _pakunoda_field(isf, PROFILE_MODE_KEY)
    authored: dict[str, list[str]] = {}
    inherited: dict[str, list[str]] = {}
    _collect_symbol_dangles(isf.get("symbols") or {}, sections, mode, authored, inherited)
    _collect_field_dangles(sections, inherited)
    return DanglingReport(
        authored=authored,
        inherited=inherited,
        producer=producer,
        donor_producer=_donor_producer_name(isf),
    )


def _record_inherited(inherited: dict[str, list[str]], names: list[str], site: str) -> None:
    """File *site* under every missing target name it refers to."""
    for name in names:
        inherited.setdefault(name, []).append(site)


def _collect_symbol_dangles(
    symbols: Mapping[str, Any],
    sections: dict[str, Any],
    mode: str | None,
    authored: dict[str, list[str]],
    inherited: dict[str, list[str]],
) -> None:
    """Split every symbol descriptor's dangles into authored and inherited."""
    for sym_name, symbol in symbols.items():
        if not isinstance(symbol, dict):
            continue
        desc = symbol.get("type")
        missing = _missing_targets(desc, sections)
        if not missing:
            continue
        if _is_authored(sym_name, desc, mode):
            authored[sym_name] = missing
        else:
            _record_inherited(inherited, missing, f"symbol {sym_name}")


def _collect_field_dangles(sections: dict[str, Any], inherited: dict[str, list[str]]) -> None:
    """Record every `user_types` field descriptor's dangles as inherited."""
    for type_name, definition in sections["user_types"].items():
        if not isinstance(definition, dict):
            continue
        for field_name, field_def in (definition.get("fields") or {}).items():
            if not isinstance(field_def, dict):
                continue
            _record_inherited(
                inherited,
                _missing_targets(field_def.get("type"), sections),
                f"{type_name}.{field_name}",
            )


def _summarise_inherited(report: DanglingReport) -> str:
    """One line for every inherited dangle, naming at most a few of them."""
    names = sorted(report.inherited)
    shown = ", ".join(names[:_DANGLING_WARNING_LIMIT])
    if len(names) > _DANGLING_WARNING_LIMIT:
        shown += ", ..."
    # The donor's name when one is recorded: these references are the donor's,
    # and Pakunoda merely stamped a profile it selected. Naming ourselves there
    # sends the reader hunting our own emitter for a defect that is not in it.
    attributable_to = report.donor_producer or report.producer
    origin = repr(attributable_to) if attributable_to else "unknown"
    return (
        f"{len(names)} type references resolve to no definition "
        f"(inherited from producer {origin}): {shown}"
    )


#: What a built-in check reports before it is stamped with its name.
_Issue = tuple[Severity, str]
_IssueFunction = Callable[[CheckContext], Iterable[_Issue]]


def _builtin(name: str) -> Callable[[_IssueFunction], Check]:
    """Make a `Check` named *name* from a function yielding (severity, message)."""

    def wrap(function: _IssueFunction) -> Check:
        def run(context: CheckContext) -> list[Finding]:
            return [Finding(name, severity, message) for severity, message in function(context)]

        return check(name)(run)

    return wrap


@_builtin("isf.dangling-types")
def _check_dangling_type_references(context: CheckContext) -> Iterator[_Issue]:
    """Record dangling type references, severity split by attribution.

    Every type descriptor must resolve inside this same profile. Running as a
    built-in check covers both the BTF and the donor branch.
    """
    report = dangling_type_references(context.isf)
    for sym_name, missing in sorted(report.authored.items()):
        yield (
            Severity.ERROR,
            f"Symbol '{sym_name}' is typed against undefined type(s): {', '.join(missing)}",
        )
    if report.inherited:
        yield Severity.WARNING, _summarise_inherited(report)


def _validate_isf_structure(
    isf: dict[str, Any],
    result: ValidationResult,
    extra_checks: Iterable[Check] = (),
    arch: str | None = None,
) -> ValidationResult:
    """Structural checks: sections first, then `_BUILTIN_CHECKS`, then *extra_checks*."""
    if _report_missing_sections(isf, result):
        return result

    context = CheckContext(isf, arch)
    for builtin in _BUILTIN_CHECKS:
        _record_all(result, builtin.run(context))
    _record_all(result, run_checks(extra_checks, context))
    return result


def _report_missing_sections(isf: dict[str, Any], result: ValidationResult) -> bool:
    """Record every required top-level section *isf* lacks; whether any was.

    Only a *missing section* stops the rest, since every later check indexes
    into one; an earlier schema failure does not cancel the structural checks.
    """
    missing_sections = [section for section in ISF_TOP_LEVEL_SECTIONS if section not in isf]
    for section in missing_sections:
        _record(
            result,
            Finding(_SECTIONS_CHECK_NAME, Severity.ERROR, f"Missing required section: {section}"),
        )
    return bool(missing_sections)


@_builtin("isf.pointer-base-type")
def _check_pointer_base_type(context: CheckContext) -> Iterator[_Issue]:
    """Check pointer base type."""
    if "pointer" not in context.isf["base_types"]:
        yield Severity.ERROR, "Missing 'pointer' base type (required for arch detection)"


@_builtin("isf.format-version")
def _check_format_version(context: CheckContext) -> Iterator[_Issue]:
    """Check format version."""
    metadata = context.isf.get("metadata", {})
    fmt = metadata.get("format", "")
    if not fmt.startswith("6."):
        yield Severity.WARNING, f"Unexpected format version: {fmt}"


@_builtin("isf.critical-names")
def _check_critical_names(context: CheckContext) -> Iterator[_Issue]:
    """Check critical structs, then critical symbols."""
    for struct_name in CRITICAL_STRUCTS:
        if struct_name not in context.user_types:
            yield Severity.WARNING, f"Missing critical struct: {struct_name}"
    for sym_name in CRITICAL_SYMBOLS:
        if sym_name not in context.symbols:
            yield Severity.WARNING, f"Missing critical symbol: {sym_name}"


@_builtin("isf.printk-group")
def _check_partial_printk_group(context: CheckContext) -> Iterator[_Issue]:
    """Warn about a partial printk answer.

    Some but not all of the legacy trio, with `prb` absent too. Fires only
    once some group name is present; `group_deficit` names the missing part
    of the cheapest answer, so a legacy kernel is never told to find `prb`.
    """
    symbols = context.symbols
    present_printk_names = _PRINTK_GROUP_NAMES & symbols.keys()
    if present_printk_names and not group_is_answered(_PRINTK_GROUP, symbols):
        for sym_name in sorted(group_deficit(_PRINTK_GROUP, symbols)):
            yield Severity.WARNING, f"Missing critical symbol: {sym_name}"


@_builtin("isf.task-struct-fields")
def _check_task_struct_fields(context: CheckContext) -> Iterator[_Issue]:
    """Check task_struct fields.

    Flattened first: a randstruct-style kernel wraps most of task_struct in an
    anonymous member, and Volatility hoists those at load time, so the raw
    field list would report false absences.
    """
    task_fields = flatten_isf_fields(context.user_types, "task_struct")
    for field_name in TASK_STRUCT_ESSENTIAL_FIELDS:
        if field_name not in task_fields:
            yield Severity.WARNING, f"task_struct missing field: {field_name}"


@_builtin("isf.banner-constant-data")
def _check_banner_constant_data(context: CheckContext) -> Iterator[_Issue]:
    """Check linux_banner constant_data.

    Uses the same predicate as the readiness gate
    (`_Profile.constant_data_state`), so the two cannot disagree. Only a
    warning here: whether Volatility will ever select the profile is a question
    for the stacker's contract, not for well-formedness.
    """
    banner_sym = context.symbols.get("linux_banner", {})
    if isinstance(banner_sym, dict) and banner_sym:
        _, banner_deficit = _decode_constant_data(banner_sym)
        if banner_deficit is not None:
            yield (
                Severity.WARNING,
                f"linux_banner symbol has unusable constant_data "
                f"({banner_deficit}) — needed for Vol3 banner matching",
            )


@_builtin("isf.dtb-symbol")
def _check_dtb_symbol_present(context: CheckContext) -> Iterator[_Issue]:
    """Check for at least one DTB symbol."""
    if not set(DTB_SYMBOLS).intersection(context.symbols):
        yield (
            Severity.WARNING,
            "No DTB symbol found (init_top_pgt/init_level4_pgt/swapper_pg_dir) "
            "— Vol3 cannot create translation layer without one",
        )


@_builtin("isf.banner-address")
def _check_banner_address(context: CheckContext) -> Iterator[_Issue]:
    """Record an error when a present ``linux_banner`` carries no usable address.

    An error, not a quality judgement: Volatility 3's aarch64 automagic derives
    the address width from this number -- ``va_bits = (address ^ (2**64 - 1))
    .bit_length() + 1`` -- so zero or a negative address asks for a 65-bit
    layer and the profile never loads. A JSON boolean is refused explicitly
    because `bool` subclasses `int`, and the schema check that would catch it
    is optional. Only ``linux_banner`` is judged this way: it is the one value
    Volatility reads before it has a translation layer; other addresses go to
    `core.symbol_invariants`, which never invalidates. An *absent* banner is
    left to the `CRITICAL_SYMBOLS` warning, since the stacker gate already
    rejects that profile.
    """
    entry = context.symbols.get("linux_banner")
    if entry is None:
        return

    address = entry.get("address") if isinstance(entry, dict) else None
    if not isinstance(address, int) or isinstance(address, bool) or address <= 0:
        yield (
            Severity.ERROR,
            f"linux_banner has no usable address ({address!r}) — Vol3 derives "
            f"aarch64 VA_BITS from it and cannot load a profile without one",
        )


#: How the ISF spells the struct whose size sets the ksymtab stride. The
#: invariants ask BTF for `sizeof(struct kernel_symbol)`; in a finished profile
#: that fact lives here and nowhere else.
_KERNEL_SYMBOL_TYPE = "kernel_symbol"


def _kernel_symbol_size(user_types: Mapping[str, Any]) -> int | None:
    """`sizeof(struct kernel_symbol)` as the profile states it, or None."""
    entry = user_types.get(_KERNEL_SYMBOL_TYPE)
    if not isinstance(entry, dict):
        return None
    size = entry.get("size")
    return size if isinstance(size, int) else None


def _report_symbol_invariants(
    context: CheckContext, invariant: SymbolTableInvariant
) -> Iterator[_Issue]:
    """Warn about each result of *invariant* the finished profile contradicts.

    Diagnostics, never gates: a real crash dump can violate a real invariant,
    so a violation lowers confidence and leaves `ValidationResult.is_valid`
    alone. `check_kallsyms_num_syms` is not run here because neither of the
    counts it compares survives into an ISF.
    """
    # `symbol_addresses` is cached on the context: one map per validation.
    for outcome in invariant(context.symbol_addresses, _kernel_symbol_size(context.user_types)):
        logger.debug("Symbol invariant %s", outcome)
        if outcome.is_violated:
            yield (
                Severity.WARNING,
                f"Symbol invariant '{outcome.name}' violated: {outcome.detail}",
            )


def _symbol_invariant_check(name: str, invariant: SymbolTableInvariant) -> Check:
    """The built-in `Check` reporting one entry of `SYMBOL_TABLE_INVARIANTS`."""
    return _builtin(f"isf.symbol-invariant.{name}")(
        lambda context: _report_symbol_invariants(context, invariant)
    )


# Built-in structural checks, in the order they run and report.
# Adding one: write a function decorated with `_builtin("isf.<name>")`
# and add one line to this tuple.
_BUILTIN_CHECKS: tuple[Check, ...] = (
    _check_pointer_base_type,
    _check_format_version,
    _check_critical_names,
    _check_partial_printk_group,
    _check_task_struct_fields,
    _check_dangling_type_references,
    _check_banner_constant_data,
    _check_banner_address,
    _check_dtb_symbol_present,
    *(_symbol_invariant_check(name, fn) for name, fn in SYMBOL_TABLE_INVARIANTS),
)


# --------------------------------------------------------------------------
# Plugin readiness, as read off the ISF document
#
# `validate_isf` answers "is this a well-formed profile". This section answers
# a narrower question -- "does this document carry the symbols and types each
# Volatility plugin needs" -- by evaluating `core.vol3_contract.PLUGIN_CONTRACTS`
# against a finished ISF. Nothing here opens the memory image; see
# `document_plugin_readiness` for what that costs the answer.
# --------------------------------------------------------------------------


class Verdict(Enum):
    """How well a finished profile serves one plugin.

    Ordered worst-last so a summary can sort by severity without a second
    table: `Verdict.BROKEN` is the only one that means "do not bother running
    this plugin".

    `Verdict.NOT_APPLICABLE` sits outside that ordering and the broken count:
    it is not a judgement of the profile (``linux.check_idt`` on aarch64,
    ``linux.ebpf`` on a pre-eBPF kernel). A `MemberRequirement.config_dependent`
    field the kernel was built without lands here too; such a contract keeps
    its findings (`_ContractCheck._note_config_absence`), so it is the one
    NOT_APPLICABLE that can carry `PluginReadiness.missing`.
    """

    NOT_APPLICABLE = "not_applicable"
    READY = "ready"
    DEGRADED = "degraded"
    BROKEN = "broken"


#: Every requirement kind a `MissingRequirement` can name, spelled once so the
#: CLI, the JSON payload and the tests agree on the words.
KIND_SYMBOL = "symbol"
KIND_SYMBOL_GROUP = "symbols"
KIND_TYPE = "type"
KIND_MEMBER = "member"
KIND_ENUM = "enum"
KIND_ENUMERATOR = "enumerator"
KIND_PRODUCER = "producer"
KIND_CONSTANT_DATA = "constant_data"

#: Appended to a finding raised against a contract whose consumer looks its
#: types up by name only (`PluginContract.types_checked_by_name_only`), so the
#: report says which failure it is: Volatility's ``set_type_class``
#: (``intermed.py``) raises on a missing *name* and inspects no members, so a
#: missing name stops the symbol table from constructing, while a missing
#: member costs nothing until an extension class reads that field.
_NAME_GATE_TYPE_SUFFIX = (
    " -- the missing name is what set_type_class raises on, so the symbol table will not construct"
)
_NAME_GATE_MEMBER_SUFFIX = (
    " -- advisory: the symbol table still constructs, because set_type_class "
    "tests name presence only, but the extension class bound to this type will "
    "fail when it reads the field"
)

#: Appended to a `KIND_CONSTANT_DATA` finding, whose consequence a reader would
#: not guess: the profile still loads and validates, but never matches any image.
_CONSTANT_DATA_DETAIL_SUFFIX = (
    " -- this consumer matches on the symbol's decoded bytes rather than its "
    "address, and LinuxIdentifier.get_identifier (automagic/symbol_cache.py) "
    "rejects a falsy value exactly as it rejects absence, while a truthy value "
    "it cannot base64-decode raises inside get_identifier and is swallowed by "
    "the per-file exception handler in SqliteCache.update, which skips the "
    "file outright; either way the "
    "profile can never be selected for any image"
)


@dataclass(frozen=True)
class MissingRequirement:
    """One thing a plugin asks for that this profile does not supply.

    ``name`` is the precise item (``mod_tree``, ``cred.cap_permitted``,
    ``pid_type.PIDTYPE_PID``). ``detail`` says *how* it is missing, which a
    bare name cannot: a symbol typed ``void`` is present in every listing and
    still fails inside the plugin.
    """

    kind: str
    name: str
    detail: str
    optional: bool = False

    def __str__(self) -> str:
        return f"{self.kind} {self.name}: {self.detail}"


@dataclass(frozen=True)
class PluginReadiness:
    """The verdict on one plugin, and why.

    ``indeterminate`` records checks that were *skipped* rather than passed
    (a release-scoped symbol on a profile whose banner would not parse), kept
    apart from `missing` so ignorance neither makes a plugin BROKEN nor READY.

    ``reason`` says why a NOT_APPLICABLE plugin is out of scope: derived from
    the contract's own window (and `missing` is empty, since nothing ran), or
    the config-gated member's marker wording (and `missing` keeps what the
    checks found). Every other verdict leaves it empty.

    ``expected_absent`` notes absent optional items this kernel predates,
    kept out of `missing` and `verdict`; see `core.vol3_contract.expected_absence`.

    ``upstream_defects`` lists the `core.upstream_defects` entries that can
    bite this plugin on this kernel and image. It is informational and never
    enters `verdict`, which judges only whether *our* profile is sufficient.
    """

    plugin: str
    verdict: Verdict
    missing: tuple[MissingRequirement, ...] = ()
    indeterminate: tuple[str, ...] = ()
    reason: str = ""
    upstream_defects: tuple[UpstreamDefect, ...] = ()
    expected_absent: tuple[str, ...] = ()

    @property
    def required_missing(self) -> tuple[MissingRequirement, ...]:
        """The items whose absence stops the plugin working at all."""
        return tuple(item for item in self.missing if not item.optional)

    @property
    def optional_missing(self) -> tuple[MissingRequirement, ...]:
        """The items whose absence only narrows what the plugin reports."""
        return tuple(item for item in self.missing if item.optional)

    def as_dict(self) -> dict[str, Any]:
        """The JSON shape the CLI emits under ``--json``."""
        return {
            "plugin": self.plugin,
            "verdict": self.verdict.value,
            "missing": [
                {
                    "kind": item.kind,
                    "name": item.name,
                    "detail": item.detail,
                    "optional": item.optional,
                }
                for item in self.missing
            ],
            "indeterminate": list(self.indeterminate),
            "expected_absent": list(self.expected_absent),
            "reason": self.reason,
            "upstream_defects": [defect.as_dict() for defect in self.upstream_defects],
        }


# ---- The Volatility producer gate -----------------------------------------
#
# Several plugins gate on `metadata.producer` rather than on the types they
# need, so a profile can carry every symbol a plugin reads and still be
# refused. That makes the gate part of readiness, not a separate concern.


#: dwarf2json's own name, spelled here rather than imported from
#: `constants.VOL3_PRODUCER_NAME`: Volatility matches the string dwarf2json
#: writes, and our declaring the same string is the compatibility trick.
_DWARF2JSON = "dwarf2json"

#: `VOID_TYPE` as a plain dict, hoisted because `_Profile.symbol_state` compares
#: against it once per symbol and a `MappingProxyType` does not compare equal to
#: the dict an ISF carries.
_VOID_DESCRIPTOR = dict(VOID_TYPE)


def parsed_producer_version(producer: Mapping[str, Any]) -> tuple[int, ...] | None:
    """``symbols.metadata.ProducerMetadata.version``, as Volatility parses it.

    Volatility treats a version string containing anything but digits and
    dots as absent, so the spelling matters as much as the number.
    """
    version = producer.get("version", "")
    if not version or not isinstance(version, str):
        return None
    if all(char in "0123456789." for char in version):
        return tuple(int(part) for part in version.split("."))
    return None


def verify_table_versions(
    tables: Sequence[Mapping[str, Any]],
    producer_name: str,
    validator: Callable[[tuple[int, ...] | None], bool],
) -> bool:
    """`SymbolSpace.verify_table_versions`, reduced to what a profile controls.

    False if some table produced by *producer_name* fails *validator*, True
    otherwise -- including when no table names that producer at all, which
    some plugins read as a *failure* to declare the identity they want.
    """
    for table in tables:
        metadata = table.get("metadata")
        producer = metadata.get("producer") if isinstance(metadata, dict) else None
        if not isinstance(producer, dict):
            continue
        if producer.get("name") != producer_name:
            continue
        if not validator(parsed_producer_version(producer)):
            return False
    return True


def hidden_modules_gate_fails(isf: Mapping[str, Any]) -> bool:
    """Whether `linux.malware.hidden_modules` would raise on this profile.

    The plugin raises when ``verify_table_versions`` returns True, so the
    profile passes only by making some dwarf2json-named table *fail* the
    validator -- that is, by declaring a version >= 0.8.0.
    """
    return verify_table_versions(
        [isf], _DWARF2JSON, lambda version: (not version) or version < (0, 8, 0)
    )


def kmsg_gate_fails(isf: Mapping[str, Any]) -> bool:
    """Whether `linux.kmsg`/`linux.dmesg` would silently emit no rows."""
    return not verify_table_versions(
        [isf], _DWARF2JSON, lambda version: (not version) or version > (0, 4, 1)
    )


#: Plugin -> (predicate, what the user sees when it fires). Only these two
#: plugins read the producer block; everything else is typed out of the profile.
_PRODUCER_GATES: Mapping[str, tuple[Callable[[Mapping[str, Any]], bool], str]] = {
    "linux.hidden_modules.Hidden_modules": (
        hidden_modules_gate_fails,
        "metadata.producer must be dwarf2json >= 0.8.0 or the plugin raises "
        "SymbolSpaceError before reading a single type",
    ),
    "linux.kmsg.Kmsg": (
        kmsg_gate_fails,
        "metadata.producer must be dwarf2json > 0.4.1 or the plugin silently reports nothing",
    ),
}


# ---- Reading the profile's own scope --------------------------------------

_BANNER_RELEASE_RE = re.compile(r"Linux version (\S+)")


def _decode_constant_data(symbol: Mapping[str, Any]) -> tuple[bytes | None, str | None]:
    """A symbol's ``constant_data`` as bytes, or the reason it is unusable.

    Exactly one half is set. The rejections are the values Volatility's
    `LinuxIdentifier.get_identifier` (``automagic/symbol_cache.py``) cannot
    use: absent, not a string, empty, not base64, or decoding to no bytes
    (`base64.b64decode` discards non-alphabet characters, so ``"!!!!"``
    decodes to nothing). One decode path serves both `banner_text` and the
    readiness check, so the warning and the gate cannot disagree.
    """
    if "constant_data" not in symbol:
        return None, "no constant_data"
    data = symbol["constant_data"]
    if not isinstance(data, str):
        return None, "constant_data is not a string"
    if not data:
        return None, "constant_data is empty"
    try:
        raw = base64.b64decode(data)
    except (ValueError, TypeError):
        return None, "constant_data is not valid base64"
    if not raw:
        return None, "constant_data decodes to no bytes"
    return raw, None


def banner_text(isf: Mapping[str, Any]) -> str | None:
    """The kernel banner this profile carries, decoded, or ``None``.

    The banner is the only place a Pakunoda ISF records the release and the
    architecture: ISF 6.2.0 closes ``metadata`` to additional keys. Public so
    `cli` shares this one decode. The text ends at the first NUL; non-ASCII
    bytes are replaced rather than raising; a ``constant_data`` that
    `_decode_constant_data` rejects gives ``None``, never ``""``, because "names
    no kernel" and "names the empty kernel" lead to different refusals in
    ``donor add``.
    """
    symbols = isf.get("symbols")
    symbol = symbols.get("linux_banner") if isinstance(symbols, dict) else None
    if not isinstance(symbol, dict):
        return None
    raw, _ = _decode_constant_data(symbol)
    if raw is None:
        return None
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def _profile_scope(isf: Mapping[str, Any]) -> tuple[Release | None, str | None]:
    """The ``(release, architecture)`` this profile describes, as far as known.

    Either half may be ``None``, and the caller must treat that as ignorance
    rather than as an answer: a scoped requirement whose scope cannot be
    decided is reported as indeterminate, never as missing.
    """
    banner = banner_text(isf)
    if banner is None:
        return None, None
    match = _BANNER_RELEASE_RE.search(banner)
    release: Release | None = None
    if match is not None:
        parsed = parse_kernel_version(match.group(1))
        release = None if parsed == VERSION_UNAVAILABLE else parsed
    arch = detect_arch_from_banner(banner)
    return release, arch.name if arch is not None else None


def _measured_scope(isf: Mapping[str, Any], arch: str | None) -> tuple[Release | None, str | None]:
    """The scope to judge by, preferring the architecture the caller measured.

    A banner may name no architecture (Android GKI), so the caller's *arch*
    fills that half; the release always comes from the banner. On conflict
    the caller wins, its value being `arch.evidence.resolve_architecture`'s
    output, in which the banner is a weaker rung; the conflict is logged.
    """
    banner_release, banner_arch = _profile_scope(isf)
    if arch is not None and banner_arch is not None and arch != banner_arch:
        logger.warning(
            "architecture disagreement: caller says %s, banner says %s -- judging as %s",
            arch,
            banner_arch,
            arch,
        )
    return banner_release, arch if arch is not None else banner_arch


class _Scope(Enum):
    """Whether a scoped requirement is owed, excused, or unknowable here."""

    APPLIES = "applies"
    EXCLUDED = "excluded"
    INDETERMINATE = "indeterminate"


# ---- Evaluating one contract ----------------------------------------------


class _UsableSymbols:
    """Membership test for "*this contract* can actually use this symbol".

    A lazy container: contracts ask about a handful of names, while a profile
    carries far more symbols than that. `constants.group_is_answered` and
    `constants.group_deficit` take any `Container`.

    *address_only* carries `PluginContract.address_only_symbols`: names this
    consumer only takes ``get_symbol(...).address`` of. For those a ``typed
    void`` symbol counts as usable; an ``absent`` one never does. It is keyed
    off the contract, not the name, because ``init_task`` is address-only for
    the stacker and fatal for `linux.pslist.PsList` in the same profile.
    """

    def __init__(self, profile: _Profile, address_only: frozenset[str] = frozenset()) -> None:
        self._profile = profile
        self._address_only = address_only

    def deficit(self, name: str) -> str | None:
        """Why this consumer cannot use *name*, or ``None`` when it can.

        The one place the address-only exemption is applied, so the symbol
        and group checks read the same answer.
        """
        state = self._profile.symbol_state(name)
        if state == "typed void" and name in self._address_only:
            return None
        return state

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.deficit(name) is None


class _Profile:
    """The finished ISF, indexed the way the readiness checks interrogate it.

    Built once per `document_plugin_readiness` call, so the contracts share
    its caches (each type is flattened once).
    """

    def __init__(
        self,
        isf: Mapping[str, Any],
        arch: str | None = None,
        kernel_config: Mapping[str, str] | None = None,
    ) -> None:
        self.isf = isf
        self.kernel_config = kernel_config
        self.symbols: Mapping[str, Any] = isf.get("symbols") or {}
        self.user_types: Mapping[str, Any] = isf.get("user_types") or {}
        self.enums: Mapping[str, Any] = isf.get("enums") or {}
        self.release, self.arch = _measured_scope(isf, arch)
        self.image_features = _image_features(isf)
        self._members: dict[str, dict[str, dict[str, Any]]] = {}
        self._usable = _UsableSymbols(self)

    def members(self, type_name: str) -> dict[str, dict[str, Any]]:
        """A type's members, anonymous aggregates hoisted as Volatility hoists them."""
        cached = self._members.get(type_name)
        if cached is None:
            cached = flatten_isf_fields(self.user_types, type_name)
            self._members[type_name] = cached
        return cached

    def symbol_state(self, name: str) -> str | None:
        """``None`` when the symbol is usable, otherwise why it is not.

        A symbol typed ``void`` passes every ``has_symbol`` guard and then
        fails inside the plugin the moment a member is dereferenced.
        """
        symbol = self.symbols.get(name)
        if not isinstance(symbol, dict):
            return "absent"
        if symbol.get("type") == _VOID_DESCRIPTOR:
            return "typed void"
        return None

    def constant_data_state(self, name: str) -> str | None:
        """``None`` when the symbol's ``constant_data`` is usable, else why not.

        A sibling of `symbol_state`, since few contracts care about bytes.
        ``None`` also when the symbol is *absent*: `_check_symbols` already
        reports that gap, and naming it here would count one defect twice.
        """
        symbol = self.symbols.get(name)
        if not isinstance(symbol, dict):
            return None
        _, reason = _decode_constant_data(symbol)
        return reason

    def usable_symbols(self, address_only: frozenset[str] = frozenset()) -> _UsableSymbols:
        """Which symbol names a consumer can actually use; see `_UsableSymbols`.

        *address_only* is that consumer's `PluginContract.address_only_symbols`;
        with nothing exempt the shared profile-wide instance is returned.
        """
        if not address_only:
            return self._usable
        return _UsableSymbols(self, address_only)

    def scope_of(self, name: str) -> _Scope:
        """Whether this profile's kernel and architecture have *name* at all.

        A symbol the contract does not know is assumed to apply: the contract
        types the symbols it has ground truth for, and silence there is not
        evidence of absence.
        """
        requirement = SYMBOL_REQUIREMENTS.get(name)
        if requirement is None:
            return _Scope.APPLIES
        return self.scope_of_requirement(requirement)

    def scope_of_requirement(self, requirement: ScopedRequirement) -> _Scope:
        """The same question for a symbol, a type or a member alike.

        One reading of "applies" for all three, because a struct member drifts
        between kernels exactly as a global does.
        """
        if not requirement.applies_to(self.release, self.arch):
            return _Scope.EXCLUDED
        # `applies_to` fails *open* on an unknown release or architecture, which
        # is right for typing a symbol and wrong for judging a profile: a bounded
        # scope with unknown context is unknowable, not owed.
        window = requirement.kernel_range
        if self.release is None and (window.introduced is not None or window.removed is not None):
            return _Scope.INDETERMINATE
        if self.arch is None and requirement.arch_scope:
            return _Scope.INDETERMINATE
        return _Scope.APPLIES

    def built_without(self, option: str) -> bool:
        """Whether the recovered kernel config says *option* is explicitly off.

        `arch.kernel_config.parse_config_options` records ``# CONFIG_FOO is not
        set`` as `NOT_SET` and leaves an undefined option absent, so "off" and
        "unknown" stay distinct. False when no config was recovered: this only
        ever makes a verdict kinder, so ignorance must leave it unchanged.
        """
        if self.kernel_config is None:
            return False
        return self.kernel_config.get(option) == NOT_SET

    def out_of_scope_reason(self, requirement: ScopedRequirement) -> str:
        """Why this profile falls outside *requirement*'s window, in one line.

        Derived from the window, so a scope and its explanation cannot
        disagree. Only called once `scope_of_requirement` answered EXCLUDED,
        which guarantees at least one clause.
        """
        clauses: list[str] = []
        window = requirement.kernel_range
        if self.release is not None and not window.contains(self.release):
            if window.introduced is not None and self.release < window.introduced:
                bound = f"needs kernel {spell_release(window.introduced)} or newer"
            else:
                bound = f"gone since kernel {spell_release(window.removed)}"
            clauses.append(f"{bound}, and this profile is {spell_release(self.release)}")
        if (
            requirement.arch_scope
            and self.arch is not None
            and self.arch not in requirement.arch_scope
        ):
            arches = ", ".join(sorted(requirement.arch_scope))
            clauses.append(f"runs only on {arches}, and this profile is {self.arch}")
        return "; ".join(clauses)


class _ContractCheck:
    """Accumulates one plugin's findings, then renders the verdict.

    A class so every ``_check_*`` appends to the same finding lists without
    threading them through as out-parameters.
    """

    def __init__(
        self,
        profile: _Profile,
        contract: PluginContract,
        build: VolBuild = DEFAULT_VOL_BUILD,
    ) -> None:
        self._profile = profile
        self._contract = contract
        self._build = build
        self._usable = profile.usable_symbols(contract.address_only_symbols)
        self._missing: list[MissingRequirement] = []
        self._indeterminate: list[str] = []
        self._config_absent: list[str] = []
        self._expected_absent: list[str] = []

    def run(self) -> PluginReadiness:
        """Every check this contract asks for, then the verdict they add up to.

        Applicability is decided first and short-circuits everything else: a
        plugin this kernel or architecture cannot host has no gaps to report.
        """
        scope = self._profile.scope_of_requirement(self._contract)
        if scope is _Scope.EXCLUDED:
            return self._out_of_scope_readiness()
        if scope is _Scope.INDETERMINATE:
            # Ignorance must not excuse a plugin either: the checks run, and
            # the applicability itself is reported as undecidable.
            self._note_indeterminate(f"plugin {self._contract.plugin}")
        self._run_checks()
        return self._gathered_readiness()

    def _out_of_scope_readiness(self) -> PluginReadiness:
        """The NOT_APPLICABLE report for a plugin this kernel cannot host."""
        return PluginReadiness(
            plugin=self._contract.plugin,
            verdict=Verdict.NOT_APPLICABLE,
            reason=self._profile.out_of_scope_reason(self._contract),
            upstream_defects=self._known_defects(),
        )

    def _run_checks(self) -> None:
        """Every check this contract asks for, in reporting order."""
        self._check_producer_gate()
        self._check_config_gate()
        self._check_symbols(self._contract.symbols, optional=False)
        self._check_symbols(self._contract.optional_symbols, optional=True)
        for group in self._contract.symbol_alternatives:
            self._check_symbol_group(group)
        for group in self._contract.optional_symbol_alternatives:
            self._check_symbol_group(group, optional=True)
        self._check_constant_data()
        # `types_for` and not `types`: the symbol-table constructor's gate
        # differs by Volatility build, and the union would demand of every
        # reader what only one build asks for.
        for type_requirement in self._contract.types_for(self._build):
            self._check_type(type_requirement)
        for enum_requirement in self._contract.enums:
            self._check_enum(enum_requirement)

    def _gathered_readiness(self) -> PluginReadiness:
        """The verdict the gathered findings add up to, with the findings."""
        return PluginReadiness(
            plugin=self._contract.plugin,
            verdict=self._verdict(),
            missing=tuple(self._missing),
            indeterminate=tuple(self._indeterminate),
            reason="; ".join(self._config_absent),
            upstream_defects=self._known_defects(),
            expected_absent=tuple(self._expected_absent),
        )

    def _known_defects(self) -> tuple[UpstreamDefect, ...]:
        """The Volatility bugs that can break this plugin regardless of the profile.

        Attached to NOT_APPLICABLE reports too, so the annotation never
        depends on the verdict it must not influence.
        """
        return defects_for_plugin(
            self._contract.plugin,
            self._profile.release,
            self._profile.arch,
            self._build,
            self._profile.image_features,
        )

    def _note_indeterminate(self, subject: str) -> None:
        """Record a check this profile does not carry the context to decide.

        One sentence for symbols, types, members and enums alike.
        """
        self._indeterminate.append(
            f"{subject} is release- or arch-scoped and this profile's banner "
            f"did not say which kernel it describes"
        )

    def _note_expected_absence(self, subject: str, expected_from: Release | None) -> bool:
        """Note and excuse an absent item this kernel predates; see `expected_absence`."""
        if not expected_absence(expected_from, self._profile.release):
            return False
        self._expected_absent.append(
            f"{subject}: absent, not expected before {spell_release(expected_from)}"
        )
        return True

    def _check_config_gate(self) -> None:
        """Excuse a plugin whose whole subject this kernel was built without.

        Needs both: the profile carries none of the contract's hard symbols
        (`PluginContract.unbuilt_subject`), and the recovered config says the
        option is off; otherwise nothing is excused. Absence is read from the
        profile, not from `_missing`, which omits scope-excluded symbols. The
        findings stay on the report (see `_note_config_absence`).
        """
        option = self._contract.config_option
        if not option or not self._profile.built_without(option):
            return
        present = {
            name for name in self._contract.symbols if self._profile.symbol_state(name) != "absent"
        }
        if not self._contract.unbuilt_subject(present):
            return
        self._config_absent.append(
            f"the kernel this profile describes was built with {option} unset, "
            f"so the symbols this plugin reads are in no profile of it"
        )

    def _note_config_absence(self, type_name: str, requirement: MemberRequirement) -> None:
        """Record a field this kernel was *built* without, not one we lost.

        NOT_APPLICABLE, not DEGRADED: nothing guards the read (``fbdev.py``
        dereferences ``fb_info.dev`` for every row), so the plugin does not
        start. Not BROKEN either: the field is in no profile of this kernel,
        so there is nothing to fix.

        The findings stay. From an ISF alone "built without it" and "failed to
        extract it" look identical, so a misplaced marker could hide a real
        defect. The reason must name a ``CONFIG_`` option
        (`MemberRequirement.__post_init__`), and the caller still appends the
        member to `PluginReadiness.missing`, so ``-v`` shows the excuse beside
        the item. Unlike the whole-contract `_Scope.EXCLUDED` short-circuit in
        `run`, this is found halfway through, when the findings already exist.
        """
        self._config_absent.append(
            f"{type_name}.{requirement.name} is absent from this kernel build: "
            f"{requirement.config_dependent}"
        )

    def _verdict(self) -> Verdict:
        """The worst thing found, except that "cannot apply" outranks "broken".

        A config-gated absence is decided before the gaps are counted: it says
        the plugin has nothing to run against here, whatever the profile says.
        """
        if self._config_absent:
            return Verdict.NOT_APPLICABLE
        if any(not item.optional for item in self._missing):
            return Verdict.BROKEN
        return Verdict.DEGRADED if self._missing else Verdict.READY

    # -- symbols ---------------------------------------------------------

    def _check_constant_data(self) -> None:
        """Symbols this consumer reads for their bytes, not just their address.

        Always a *non-optional* finding, so `_verdict` returns BROKEN: Volatility
        (``symbol_cache.py``) skips a profile whose ``constant_data`` is unusable,
        so no image will ever select it. Deliberately outside the `_Scope`
        machinery: a profile with no readable banner has no known scope, and the
        defect would excuse itself as INDETERMINATE.
        """
        for name in sorted(self._contract.symbols_requiring_constant_data):
            reason = self._profile.constant_data_state(name)
            if reason is None:
                continue
            self._missing.append(
                MissingRequirement(
                    kind=KIND_CONSTANT_DATA,
                    name=name,
                    detail=reason + _CONSTANT_DATA_DETAIL_SUFFIX,
                )
            )

    def _check_symbols(self, names: tuple[str, ...], *, optional: bool) -> None:
        for name in names:
            scope = self._profile.scope_of(name)
            if scope is _Scope.EXCLUDED:
                continue
            # `_UsableSymbols.deficit` applies the address-only exemption.
            state = self._usable.deficit(name)
            if state is None:
                continue
            if self._symbol_absence_excused(name, scope, state, optional=optional):
                continue
            self._record_symbol_deficit(name, state, optional=optional)

    def _symbol_absence_excused(
        self, name: str, scope: _Scope, state: str, *, optional: bool
    ) -> bool:
        """Whether an *absent* symbol is noted elsewhere rather than missing."""
        if scope is _Scope.INDETERMINATE and state == "absent":
            self._note_indeterminate(f"symbol {name}")
            return True
        if optional and state == "absent":
            requirement = SYMBOL_REQUIREMENTS.get(name)
            if self._note_expected_absence(
                f"symbol {name}", requirement.expected_from if requirement else None
            ):
                return True
        return False

    def _record_symbol_deficit(self, name: str, state: str, *, optional: bool) -> None:
        """File a symbol finding; only an *absent* optional one is optional.

        A *present* void-typed symbol is broken whatever its scope or the
        `optional` flag: ``has_symbol`` tests the table, not the type, so it
        passes the guard and fails on the next dereference.
        """
        self._missing.append(
            MissingRequirement(KIND_SYMBOL, name, state, optional and state == "absent")
        )

    def _check_symbol_group(self, group: AlternativeGroup, *, optional: bool = False) -> None:
        """One question with several whole answers, none of them given.

        Answers whose symbols this kernel does not have are dropped first, so
        a 6.x profile is never told to find ``module_addr_min`` -- except where
        `_answered_by_backport` decides the profile leaves nothing else.

        "Given" means usable *to this contract* (`self._usable`): the stacker
        reads all three DTB names only as ``get_symbol(name).address``, so a
        void-typed ``swapper_pg_dir`` does answer the DTB group. The exemption
        is per name, so a mixed group's reported deficit stays true of every
        name in it. The group is satisfied once any one answer is complete;
        otherwise `constants.group_deficit` names the cheapest outstanding
        answer, each name with the reason it failed for this consumer.

        *optional* marks a question the plugin guards, and, as in
        `_check_symbols`, relaxes only the ``absent`` case.
        """
        scoped = self._scoped_answers(group)
        if not scoped:
            return
        if group_is_answered(scoped, self._usable):
            return
        if self._answered_by_backport(group, scoped):
            return
        deficit = sorted(group_deficit(scoped, self._usable))
        # Read back through the container that produced the deficit, so the
        # printed reason cannot disagree with why the name was listed.
        states = {name: self._usable.deficit(name) or "absent" for name in deficit}
        if self._note_indeterminate_group(deficit, states):
            return
        self._record_group_deficit(deficit, states, optional=optional)

    def _scoped_answers(self, group: AlternativeGroup) -> AlternativeGroup:
        """The answers in *group* none of whose symbols this kernel excludes."""
        return tuple(
            answer
            for answer in group
            if all(self._profile.scope_of(name) is not _Scope.EXCLUDED for name in answer)
        )

    def _note_indeterminate_group(self, deficit: list[str], states: dict[str, str]) -> bool:
        """Note a group deficit an unknown kernel excuses; whether it did.

        An unknown kernel excuses an *absent* name and never a present one,
        the rule `_check_symbols` applies per name: nothing would have written
        the name into the profile if the kernel lacked it.
        """
        if not all(
            state == "absent" and self._profile.scope_of(name) is _Scope.INDETERMINATE
            for name, state in states.items()
        ):
            return False
        self._indeterminate.append(
            f"none of {', '.join(deficit)} is usable, and this profile's banner "
            f"did not say which of them its kernel has"
        )
        return True

    def _record_group_deficit(
        self, deficit: list[str], states: dict[str, str], *, optional: bool
    ) -> None:
        """File one finding for a group no whole answer of which is usable."""
        # Names failing the same way are one fact; states are spelled per name
        # only when they differ.
        distinct = set(states.values())
        detail = (
            distinct.pop()
            if len(distinct) == 1
            else "; ".join(f"{name} {state}" for name, state in states.items())
        )
        self._missing.append(
            MissingRequirement(
                KIND_SYMBOL_GROUP,
                ", ".join(deficit),
                f"{detail}, and no alternative answer this kernel has is usable",
                optional and all(state == "absent" for state in states.values()),
            )
        )

    def _answered_by_backport(self, group: AlternativeGroup, scoped: AlternativeGroup) -> bool:
        """Whether a whole answer this kernel is not *supposed* to have is here.

        Scope is a statement about mainline, and enterprise kernels falsify it
        by backporting (a 4.18 kernel carrying the 5.10 ``prb`` ring buffer).
        A complete out-of-scope answer rescues the group only when no name of
        any in-scope answer is in the symbol table at all; once one is present
        the kernel has the in-scope spelling, and stale names (say removed
        ``*_seq_afinfo`` tables) must not silence its real defects.
        """
        if any(
            self._profile.symbol_state(name) != "absent" for answer in scoped for name in answer
        ):
            return False
        return any(
            answer not in scoped and all(name in self._usable for name in answer)
            for answer in group
        )

    # -- types, members, enums -------------------------------------------

    def _check_type(self, requirement: TypeRequirement) -> None:
        defined = next(
            (name for name in requirement.alternatives if name in self._profile.user_types),
            None,
        )
        if defined is None:
            self._report_absent_type(requirement)
            return
        for member_requirement in requirement.members:
            self._check_member(defined, requirement, member_requirement)

    def _report_absent_type(self, requirement: TypeRequirement) -> None:
        """No alternative spelling of a type is defined. Whose fault that is.

        A type this kernel never had is not a gap, and one whose kernel we
        could not read is not evidence of a gap either (``tk_data`` names an
        object that is anonymous before 6.13).
        """
        scope = self._profile.scope_of_requirement(requirement)
        if scope is _Scope.EXCLUDED:
            return
        spellings = ", ".join(requirement.alternatives)
        if scope is _Scope.INDETERMINATE:
            self._note_indeterminate(f"type {spellings}")
            return
        detail = self._absent_type_detail(requirement, spellings)
        self._missing.append(
            MissingRequirement(KIND_TYPE, requirement.name, detail, requirement.optional)
        )

    def _absent_type_detail(self, requirement: TypeRequirement, spellings: str) -> str:
        """Why an absent type is a finding, and whether it stops construction.

        Only a *required* name is a construction failure: optional entries are
        Volatility's `optional_set_type_class`, which swallows the ValueError.
        """
        detail = "no definition" + (
            "" if len(requirement.alternatives) == 1 else f" under any of {spellings}"
        )
        if self._contract.types_checked_by_name_only and not requirement.optional:
            detail += _NAME_GATE_TYPE_SUFFIX
        return detail

    def _check_member(
        self,
        type_name: str,
        owner: TypeRequirement,
        requirement: MemberRequirement,
    ) -> None:
        """One field the plugin reads, satisfied by any spelling this kernel has.

        Satisfaction is tested before scope: a profile that carries an answer
        has answered, whatever the contract believes about which kernels ask.
        A member of an optional type is optional whatever the member says;
        `_record_member_deficit` ORs the flags rather than baking them into the
        shared `MemberRequirement`.
        """
        if requirement.satisfied_by(self._profile.members(type_name)):
            return
        if self._member_absence_excused(type_name, requirement):
            return
        if requirement.config_dependent:
            self._note_config_absence(type_name, requirement)
        self._record_member_deficit(type_name, owner, requirement)

    def _member_absence_excused(self, type_name: str, requirement: MemberRequirement) -> bool:
        """Whether an unanswered field is out of scope, undecidable or expected."""
        scope = self._profile.scope_of_requirement(requirement)
        if scope is _Scope.EXCLUDED:
            return True
        if scope is _Scope.INDETERMINATE:
            spellings = ", ".join(requirement.alternatives)
            self._note_indeterminate(f"member {type_name}.{spellings}")
            return True
        # Presence was judged above; `MemberRequirement` refuses the marker on a
        # non-optional field, so this only excuses a field the plugin guards.
        return self._note_expected_absence(
            f"member {type_name}.{requirement.name}", requirement.expected_from
        )

    def _record_member_deficit(
        self,
        type_name: str,
        owner: TypeRequirement,
        requirement: MemberRequirement,
    ) -> None:
        """File the finding for a field no spelling of which is carried."""
        spellings = ", ".join(requirement.alternatives)
        detail = (
            "not a member of the definition this profile carries"
            if len(requirement.alternatives) == 1
            else f"the definition this profile carries spells none of {spellings}"
        )
        advisory = self._contract.types_checked_by_name_only
        if advisory:
            detail += _NAME_GATE_MEMBER_SUFFIX
        self._missing.append(
            MissingRequirement(
                KIND_MEMBER,
                f"{type_name}.{requirement.name}",
                detail,
                owner.optional or requirement.optional or advisory,
            )
        )

    def _check_enum(self, requirement: EnumRequirement) -> None:
        definition = self._profile.enums.get(requirement.name)
        if not isinstance(definition, dict):
            self._report_absent_enum(requirement)
            return
        constants = definition.get("constants")
        constants = constants if isinstance(constants, dict) else {}
        for enumerator in requirement.enumerators:
            if enumerator not in constants:
                self._missing.append(
                    MissingRequirement(
                        KIND_ENUMERATOR,
                        f"{requirement.name}.{enumerator}",
                        "not an enumerator of the definition this profile carries",
                        requirement.optional,
                    )
                )

    def _report_absent_enum(self, requirement: EnumRequirement) -> None:
        """No definition of an enum: a finding unless this kernel excuses it."""
        scope = self._profile.scope_of_requirement(requirement)
        if scope is _Scope.EXCLUDED:
            return
        if scope is _Scope.INDETERMINATE:
            self._note_indeterminate(f"enum {requirement.name}")
            return
        self._missing.append(
            MissingRequirement(KIND_ENUM, requirement.name, "no definition", requirement.optional)
        )

    # -- the producer block ----------------------------------------------

    def _check_producer_gate(self) -> None:
        gate = _PRODUCER_GATES.get(self._contract.plugin)
        if gate is None:
            return
        fails, reason = gate
        if fails(self._profile.isf):
            self._missing.append(MissingRequirement(KIND_PRODUCER, "metadata.producer", reason))


def document_plugin_readiness(
    isf: dict[str, Any],
    build: VolBuild = DEFAULT_VOL_BUILD,
    *,
    arch: str | None = None,
    kernel_config: Mapping[str, str] | None = None,
) -> tuple[PluginReadiness, ...]:
    """Judge a finished ISF *document* against every Volatility plugin contract.

    Named for its evidence, not its conclusion: no memory image is opened here
    or anywhere below, so a READY verdict says the document carries every
    symbol and type that plugin looks up, and says nothing about whether those
    entries describe the dump the profile was reconstructed from. A
    wrong-but-complete donor profile scores READY, which is exactly why the
    word "readiness" needed the qualifier -- this is not evidence that
    `linux.pslist` will produce correct rows.

    *arch* narrows *which questions are asked*; it does not widen the evidence.
    It is optional and defaults to what the profile's own banner says. A caller
    that extracted the profile knows the architecture it measured from the
    image, and an Android GKI banner names none -- see `_measured_scope`.
    Supplying one turns a scoped contract from an unanswerable question into a
    stated exemption; it never turns an absent symbol into a present one.

    *kernel_config* is the same kind of context under the same rule: the
    ``CONFIG_`` options recovered from the image, projected to
    `core.vol3_contract.CONFIG_GATED_OPTIONS`. It can excuse only a contract
    whose whole subject the kernel was built without, and only on an option the
    configuration says is explicitly off -- see
    ``_ContractCheck._check_config_gate``. No configuration excuses nothing.

    One `PluginReadiness` per entry in `core.vol3_contract.PLUGIN_CONTRACTS`,
    in contract order, so the two pseudo-contracts that gate *every* plugin --
    the symbol-table constructor and the automagic stacker -- come first and a
    reader sees the profile-wide failure before its thirty consequences.

    Takes a finished ISF rather than a `core.type_store.TypeStore`: the thing
    being judged is the document Volatility will load, including the metadata
    the generator stamps on at the very end, and half these checks read that
    metadata.

    *build* is the Volatility release the answer is for, defaulting to
    `core.vol3_contract.DEFAULT_VOL_BUILD`. Only the type-class gate reads it
    today -- that contract is 22, 23 or 24 mandatory types depending on the
    build -- but the parameter is on the public entry point rather than buried,
    because a reader running pip 2.27.0 gets a different and equally correct
    answer, and there is no way to infer which build they will use from the
    profile.
    """
    profile = _Profile(isf, arch, kernel_config)
    return tuple(
        _ContractCheck(profile, contract, build).run() for contract in PLUGIN_CONTRACTS.values()
    )


def readiness_summary(reports: Sequence[PluginReadiness]) -> dict[str, int]:
    """How many plugins landed in each verdict, keyed by verdict value."""
    counts = {verdict.value: 0 for verdict in Verdict}
    for report in reports:
        counts[report.verdict.value] += 1
    return counts
