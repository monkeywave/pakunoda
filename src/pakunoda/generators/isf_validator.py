"""ISF JSON validation against Volatility 3 schema 6.2.0."""

from __future__ import annotations

import base64
import copy
import json
import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

from pakunoda.arch.detection import detect_arch_from_banner
from pakunoda.arch.kernel_config import NOT_SET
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
from pakunoda.core.symbol_invariants import check_symbol_invariants, isf_symbol_addresses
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

    Cached: the file is fixed for the life of the process, and the fallback path
    used to re-read and re-parse it on every call.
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

    ``jsonschema`` interprets the ISF schema at run time, re-resolving its
    recursive ``oneOf``/``$ref`` graph for every one of the ~90k symbols and
    ~9k types in a typical profile.  That costs tens of seconds and dominates
    total pipeline runtime.  ``fastjsonschema`` compiles the same schema once
    into Python source, giving an order-of-magnitude speed-up with identical
    accept/reject behaviour (verified across the evaluation corpus).

    The compiled validator is cached process-wide: compilation costs ~20 ms and
    the schema is fixed.  Returns ``None`` when ``fastjsonschema`` is not
    installed or the schema cannot be compiled, in which case the caller falls
    back to ``jsonschema``.

    ``use_formats=False`` is one of the two things that make the backends agree.
    ``fastjsonschema`` checks ``format`` keywords by default, whereas
    ``jsonschema`` ignores them unless a ``format_checker`` is passed -- and
    Volatility 3, the profile's actual consumer, builds its validator without one
    (``volatility3/schemas/__init__.py``).  The ISF schema declares
    ``format: date-time`` on ``metadata.producer.datetime``, so leaving format
    checking on would reject profiles that both ``jsonschema`` and Volatility
    accept, making the verdict depend on whether an accelerator happens to be
    installed.

    The other is the *draft*, and it is not chosen by us: the vendored schema's
    ``$schema`` is the version-less ``http://json-schema.org/schema#``, so each
    library falls back to its own newest generator -- Draft 2019-09 here, Draft
    2020-12 in ``jsonschema``.  That is invisible today because the ISF schema
    uses only ``type``/``enum``/``oneOf``/``$ref``/``additionalProperties``, which
    behave identically across drafts, but nothing about it is guaranteed, so
    ``tests/unit/test_isf_validator_backends.py`` pins both resolved drafts.
    """
    schema = _load_isf_schema()
    if schema is None:
        return None
    try:
        import fastjsonschema  # noqa: PLC0415

        # compile() may mutate the schema dict in place; give it a private copy
        # so the jsonschema fallback path keeps an unmodified schema.
        return fastjsonschema.compile(  # type: ignore[no-any-return]
            copy.deepcopy(schema), use_formats=False
        )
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
    the fallback path's verdicts are the consumer's verdicts by construction
    rather than by coincidence.

    The failure *reason* travels out with the failure instead of only reaching a
    debug log, because this is the last backend: when it cannot be built there is
    no validator at all, and a schema check the caller asked for must then be
    reported as unperformed rather than as passed. That is not hypothetical —
    ``validator_for`` is what emits ``DeprecationWarning: The metaschema
    specified by $schema was not found``, so under ``PYTHONWARNINGS=error``, or
    once ``jsonschema`` promotes that warning as it says it will, construction
    raises here.

    Caching matters more than it looks: ``jsonschema.validate`` is a one-shot
    convenience API that re-resolves the schema, re-validates it against its
    metaschema and constructs a fresh validator on *every* call -- measured at
    17.8 ms against 0.11 ms for a retained instance, a ~160x difference on the
    per-call overhead alone.

    The deliberate non-choice: ``validator_for`` is left to pick the draft rather
    than pinning one. Pinning would silence ``jsonschema``'s warning about the
    schema's unresolvable ``$schema``, but it would also make Pakunoda outlive
    the consumer -- when that warning becomes an error, Volatility fails to load
    the profile while a pinned validator would still call it valid. Certifying
    profiles the consumer rejects is the failure this function exists to avoid.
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
    "task_struct", "mm_struct", "vm_area_struct", "file", "dentry",
    "inode", "super_block", "cred", "nsproxy", "pid_namespace",
    "mount", "socket", "sock", "inet_sock", "module", "list_head",
    "rb_node",
)

# Vol3-required symbols that cannot be asked for unconditionally. The validator
# is handed an ISF, not an architecture and not a kernel release, so a symbol
# whose presence depends on either would warn on profiles that are entirely
# correct. Everything not excluded here is critical, which keeps the two lists
# defined in terms of each other rather than maintained separately -- the same
# arrangement TASK_STRUCT_ESSENTIAL_FIELDS uses above.

#: Volatility needs one of these, not all three, and the check for that is
#: already below.
#:
#: Deliberately left as a flat, unconditional exclusion rather than converged
#: onto `core.constants.SYMBOL_ALTERNATIVE_GROUPS` the way `_PRINTK_ALTERNATIVES`
#: below was (R36). Measured across the 16 ground-truth ISFs in
#: `experiments/dumps/acquired/*.gt.isf.json`, DTB presence is perfectly
#: complementary by architecture: all 4 ARM64 profiles carry `swapper_pg_dir`
#: and neither x86 name, and all 12 x86_64 profiles carry `init_top_pgt` (11)
#: or `init_level4_pgt` (1, centos-7) and never `swapper_pg_dir`. Making
#: `swapper_pg_dir` critical the way the printk fix makes a partial legacy
#: trio critical would emit a false warning on 12 of 16 entirely correct
#: profiles, because `validate_isf` is handed an ISF with no `ArchDefinition`
#: -- it validates an arbitrary profile off disk, so it cannot tell an
#: ARM64 profile's genuine absence of `init_top_pgt` from an x86_64 profile's.
#: This is a deliberate divergence from `unsatisfied_required_symbols`, which
#: keeps `swapper_pg_dir` always-required for the scan-cost gate: over-reporting
#: there costs a wasted recovery attempt (the safe direction for a cost gate),
#: while over-reporting here would be a wrong quality warning on most correct
#: profiles (not the safe direction for a quality warning). Leave this as is.
_DTB_ALTERNATIVES = frozenset(DTB_SYMBOLS)

#: x86_64 memory-layout symbols. An ARM64 kernel has no such variables.
_ARCH_SPECIFIC_SYMBOLS = frozenset({
    "page_offset_base", "vmemmap_base", "vmalloc_base", "idt_table",
})

#: The printk ring buffer replaced the log_buf cursors in 5.10, so a kernel
#: carries `prb` or the legacy five and never both.
#:
#: This flat exclusion only decides whether a name is *ever* required
#: (`CRITICAL_SYMBOLS`, static, computed once). Whether an absent name from
#: this set should actually warn on a given ISF is a per-profile question --
#: a partial legacy trio (say `log_first_idx` present, `log_next_idx` missing)
#: is a real defect that `unsatisfied_required_symbols` already catches and
#: this flat set used to hide -- so that decision is made dynamically in
#: `_validate_isf_structure`, against `SYMBOL_ALTERNATIVE_GROUPS`, using the
#: same "a whole answer, not a partial one" rule (R36).
#:
#: `log_buf` and `log_buf_len` are excluded from that dynamic check, not part
#: of it: measured across the 16 ground-truth ISFs in
#: `experiments/dumps/acquired/*.gt.isf.json`, both are present in all 16 and
#: appear in no `SYMBOL_ALTERNATIVE_GROUPS` entry -- they are not actually
#: alternatives to anything, just two names that happen to live in this set.
#: Excusing a universally-present name is inert, so they stay excused
#: unconditionally rather than being made to participate in an alternation
#: that does not exist.
_PRINTK_ALTERNATIVES = frozenset({
    "log_buf", "log_buf_len", "log_first_idx", "log_next_idx", "clear_idx",
    "prb",
})

#: The subset of `_PRINTK_ALTERNATIVES` that genuinely alternates (excludes
#: `log_buf`/`log_buf_len`; see the comment above). Derived from
#: `SYMBOL_ALTERNATIVE_GROUPS` rather than restated, so the two cannot list
#: different names for the same group.
_PRINTK_GROUP = next(
    g for g in SYMBOL_ALTERNATIVE_GROUPS if any("prb" in answer for answer in g)
)
_PRINTK_GROUP_NAMES = frozenset().union(*_PRINTK_GROUP)

#: Every name whose existence `SYMBOL_RELEASE_RANGES` ties to a release --
#: both sides of a boundary at once, because every entry in that table has at
#: least one non-`None` bound and the two derived halves therefore reunite to
#: exactly its key set. Taking the key set directly says that in one line
#: instead of computing the same answer twice.
#:
#: The removed side: `vmap_area_list` went in 6.9 and the four
#: ``*_seq_afinfo`` tables in 4.18, so a modern profile correctly lacks them.
#: The introduced side: `vmap_nodes`/`nr_vmap_nodes` arrived in 6.9, so every
#: one of the 16 ground-truth ISFs predating it correctly lacks *those* --
#: the same false-warning-on-a-correct-profile failure `_DTB_ALTERNATIVES`
#: avoids, just from the other side of the boundary.
#:
#: The releases themselves are not restated here, because the shape of the
#: check differs rather than the facts: `unsatisfied_required_symbols` is given
#: the dump's own banner and can ask "does *this* kernel have the symbol",
#: while `validate_isf` is handed an arbitrary ISF off disk and does not
#: currently derive a release from the banner it already reads, so it stays
#: release-blind and excuses these names unconditionally. Deriving one (the
#: `constant_data` of ``symbols["linux_banner"]`` is right there, and
#: `_validate_isf_structure` already reads it) would collapse this
#: unconditional exclusion into the same window check
#: `unsatisfied_required_symbols` uses -- worth doing rather than arguing
#: away. Until then this is the same asymmetry `_DTB_ALTERNATIVES` documents
#: at :184-201 -- over-reporting is the safe direction for a cost gate and the
#: wrong direction for a quality warning.
#:
#: Derived rather than restated so the two cannot come to name different
#: symbols: the earlier literal already had to be edited in lockstep with the
#: gate, and a `vmap_area_list` added to one and not the other would have
#: reinstated the false warning this exclusion exists to suppress.
#:
#: WARNING: this makes `SYMBOL_RELEASE_RANGES` a lever on `CRITICAL_SYMBOLS`.
#: Any name added to that table is silently demoted out of `CRITICAL_SYMBOLS`
#: and the validator goes quiet about it -- a purely documentary entry like
#: ``"init_task": ((2, 6), None)`` would be inert in the window check and
#: would still mute the single most important symbol here. Only add a name
#: whose existence genuinely depends on the release.
_RELEASE_SCOPED = frozenset(SYMBOL_RELEASE_RANGES)

_NON_CRITICAL_SYMBOLS = (
    _DTB_ALTERNATIVES
    | _ARCH_SPECIFIC_SYMBOLS
    | _PRINTK_ALTERNATIVES
    | _RELEASE_SCOPED
)

#: Symbols whose absence is a plugin failure attributable to the profile. This
#: held four names while `VOL3_REQUIRED_SYMBOLS` held thirty-six, so a profile
#: could lose `init_mm` -- one of the symbols the "N of 36" figures are counted
#: over -- and the validator would say nothing about it.
CRITICAL_SYMBOLS: tuple[str, ...] = tuple(
    name for name in VOL3_REQUIRED_SYMBOLS if name not in _NON_CRITICAL_SYMBOLS
)

# Fields without which process enumeration cannot work at all: the structural
# probe treats their absence as disqualifying.
TASK_STRUCT_REQUIRED_FIELDS: tuple[str, ...] = (
    "comm", "pid", "tasks", "mm",
)

# Everything a well-formed profile should carry. tgid is checked but not
# required, so the two lists are defined in terms of each other rather than
# maintained separately -- otherwise a profile can satisfy the probe while the
# validator warns about the same struct in the same run.
TASK_STRUCT_ESSENTIAL_FIELDS: tuple[str, ...] = (
    *TASK_STRUCT_REQUIRED_FIELDS, "tgid",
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


def validate_isf(isf: dict[str, Any], *, check_schema: bool = True) -> ValidationResult:
    """Validate an ISF dict for Volatility 3 compatibility.

    Checks:
    1. JSON schema conformance (skippable, and by far the most expensive)
    2. Required top-level sections exist
    3. Pointer base type exists (critical for arch detection)
    4. Critical structs and symbols are present
    5. task_struct has essential fields
    6. Every type descriptor resolves to a definition in the same profile

    Pass ``check_schema=False`` for profiles whose schema conformance is already
    established -- a borrowed dwarf2json profile, say -- where only the
    structural checks carry information. Schema validation costs seconds on a
    full profile (tens of seconds without ``fastjsonschema``) while the
    structural checks cost milliseconds.

    A requested schema check that *cannot run* is an error, never a pass: see
    ``_check_isf_schema``.
    """
    result = ValidationResult(is_valid=True)

    if check_schema:
        _check_isf_schema(isf, result)

    return _validate_isf_structure(isf, result)


def _record_schema_error(result: ValidationResult, message: str) -> None:
    """Attach a schema-check failure to the result and invalidate it."""
    result.errors.append(message)
    result.is_valid = False


def _check_isf_schema(isf: dict[str, Any], result: ValidationResult) -> None:
    """Record any JSON schema violation, or why none could be looked for.

    Prefers the compiled validator: identical verdicts, ~10x faster, and schema
    validation otherwise dominates total pipeline runtime. ``fastjsonschema`` is
    optional, so its absence is a normal fallback and not reported.

    An *unrunnable* check is reported as an error rather than skipped. Silently
    treating "no validator" as "nothing to check" made a schema-violating profile
    read as clean whenever the interpreted backend failed to build -- a
    confidently wrong answer, which this project holds to be worse than an
    admitted failure. Extraction is unaffected either way: the pipeline records
    validation errors alongside the profile it still emits.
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
        _record_schema_error(
            result, f"{SCHEMA_UNCHECKED_ERROR_PREFIX}: {unavailable_reason}"
        )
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
    # ``context`` to name the offending field. Without it, a bad
    # ``metadata.linux.symbols[0].kind`` -- a section Pakunoda generates itself --
    # reports only that the whole ``metadata`` blob "is not valid under any of the
    # given schemas". This is what ``jsonschema.validate`` used to raise.
    violation = jsonschema.exceptions.best_match(interpreted.iter_errors(isf))
    if violation is None:
        logger.debug("ISF passed JSON schema validation")
        return
    _record_schema_error(result, f"JSON schema violation: {violation.message}")


#: Which ISF section a terminal type descriptor's ``name`` must be a key of.
#: Aliased to the shared grammar in `core.isf_descriptors`, which the emitter
#: reads from the same place so that what it refuses to write and what this
#: module refuses to accept cannot drift apart.
_DESCRIPTOR_SECTIONS = DESCRIPTOR_SECTIONS

#: Descriptor nesting the walk will follow. Aliased to -- not merely equal to --
#: `isf_generator.MAX_RESOLVE_DEPTH`, which is the depth the emitter itself
#: stops building at, so nothing Pakunoda writes can be deeper than this.
#: A donor profile is not bound by that, hence the cap is a guard against
#: unbounded walking on a hostile or cyclic descriptor, not a correctness knob.
#: Restating the literal here let the two drift; the local name is kept because
#: the rationale above is the validator's, not the emitter's.
_MAX_DESCRIPTOR_DEPTH = MAX_RESOLVE_DEPTH

#: How many missing target names the single inherited-dangle warning names
#: before it elides the rest. Donor profiles carry up to 97, and one warning
#: per dangle would bury every other diagnostic in the result.
_DANGLING_WARNING_LIMIT = 10

#: Base-type names excused from resolution; see `core.isf_descriptors` for why.
_ALWAYS_RESOLVABLE_BASE_TYPES = ALWAYS_RESOLVABLE_BASE_TYPES

#: The key inside the `PAKUNODA_PROVENANCE_KEY` block beneath which
#: `pipeline.stamp_selected_donor_provenance` nests the donor's own producer
#: block. Kept in step with `pipeline.DONOR_PROVENANCE_KEY` by
#: `test_isf_validator_dangling_types.py`, which asserts the two are equal.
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
    #: Who produced this profile, as `_producer_name` resolves it: Pakunoda's
    #: nested name on anything Pakunoda emitted, otherwise the outer
    #: `metadata.producer.name`. Never the `VOL3_PRODUCER_NAME` compatibility
    #: identity that sits in the outer slot on our own emissions. On an emitted
    #: donor profile this still reads `pakunoda` -- see `donor_producer` for
    #: whose the *types* are.
    producer: str | None = None
    #: The donor's *own* producer name, recorded only when this profile was
    #: stamped as a selected donor. Whoever this names is who the `inherited`
    #: dangles belong to, so the summary warning quotes it in preference to
    #: `producer` above.
    donor_producer: str | None = None


#: The shared descriptor walk. Local names are kept so this module's own call
#: sites (and the tests that pin the grammar) read unchanged after the walk
#: moved to `core.isf_descriptors` to break the import cycle with the emitter.
_descriptor_targets = descriptor_targets
_missing_targets = missing_targets


def _nested(root: Any, *keys: str) -> Any:
    """Follow *keys* through nested dicts, yielding whatever is there or ``None``.

    Every metadata read below has to tolerate a malformed document at each
    level, and spelling that tolerance out once per accessor is exactly what
    lets two readers of the same block drift apart.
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
    record = _nested(
        isf, "metadata", "producer", PAKUNODA_PROVENANCE_KEY, PAGING_LEVELS_KEY
    )
    return image_features(record)


def _pakunoda_field(isf: Mapping[str, Any], key: str) -> str | None:
    """One string out of Pakunoda's nested provenance block, or ``None``.

    Serves both Pakunoda's own *name* and the *mode*, which decides severity.
    Reading them through one accessor keeps the two from drifting apart on the
    malformed-metadata paths every branch here has to tolerate.

    Deliberately not ``metadata.producer.<key>``. Pakunoda writes
    `constants.VOL3_PRODUCER_NAME` -- ``dwarf2json`` -- into the outer slot on
    every path it emits, because several Volatility plugins refuse to run
    against any other producer name. That name is a compatibility identity and
    says nothing about who wrote the types, so every attribution decision in
    this module reads the nested block instead.
    """
    return _nested_str(isf, "metadata", "producer", PAKUNODA_PROVENANCE_KEY, key)


def _producer_name(isf: Mapping[str, Any]) -> str | None:
    """Who to name as this profile's producer in a diagnostic.

    Prefers Pakunoda's nested name, so a profile Pakunoda emitted reads
    ``pakunoda`` rather than the ``dwarf2json`` compatibility identity sitting
    in the outer slot. Falls back to the outer name, which is what a profile
    Pakunoda never touched -- a raw dwarf2json file -- carries.
    """
    return _pakunoda_field(isf, "name") or _nested_str(
        isf, "metadata", "producer", "name"
    )


def _donor_producer_name(isf: Mapping[str, Any]) -> str | None:
    """The donor's *own* producer name, when this ISF was stamped as selected.

    `pipeline.stamp_selected_donor_provenance` nests a copy of the donor's
    original producer block here. The outer slot happens to carry the donor's
    own block too on that path, but it carries the `VOL3_PRODUCER_NAME`
    compatibility identity on every *other* path, so it cannot be read as an
    origin. Naming the wrong party as the origin of an inherited dangle tells
    the reader the opposite of the truth, so the summary prefers this when it
    is recorded.

    The key is restated rather than imported from `pipeline`: `pipeline`
    imports `validate_isf` from this module, and the dependency runs one way.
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

    Two ways to be sure: the whole profile was *reconstructed* by us, or the
    emitted descriptor is byte-identical to the curated entry in
    `KNOWN_SYMBOL_TYPES`. The comparison is against what the ISF *actually
    carries*, never against what the curated map would have produced --
    `profile_selector` keeps a donor's own non-void spelling in preference to
    ours, and re-deriving would call `centos-7`'s perfectly resolvable
    `gate_desc` a defect merely because the curated map says `gate_struct`.

    The first test keys on the profile *mode*, not on the producer name, and
    that distinction is the whole correctness of this function. The outer
    `metadata.producer.name` has never answered it: it was `pakunoda` on both
    paths before, because a selected donor is still a Pakunoda emission and is
    stamped as one, and it is now `dwarf2json` on both paths, because several
    Volatility plugins refuse any other producer name. Reading it therefore
    says "ours" about a profile whose types are overwhelmingly dwarf2json's --
    and, since the compatibility identity landed, would say "theirs" about a
    profile we reconstructed from BTF alone. The first of those is the
    measured one: it turned the donor's own long-standing dangling references
    into errors against the pre-BTF leg. Measured before this was separated
    out: `centos-7` produced 14 such errors and `is_valid=False`, for
    references like
    `__key_reference_with_attributes` that are present identically in the donor
    and in the dwarf2json ground truth. Only `PROFILE_MODE_RECONSTRUCTED` means
    every type in the document came from the dump's own metadata.

    A profile carrying no mode at all is treated as not-reconstructed. That is
    the fail-open direction on purpose: the key's absence is ambiguous between
    "reconstructed" and "written by a Pakunoda predating the stamp", and a
    missed error costs coverage while a false one costs the donor path.
    """
    if mode == PROFILE_MODE_RECONSTRUCTED:
        return True
    curated = KNOWN_SYMBOL_TYPES.get(sym_name)
    return curated is not None and desc == curated


def dangling_type_references(isf: dict[str, Any]) -> DanglingReport:
    """Find type references in ``isf`` that no definition in ``isf`` satisfies.

    Walks every symbol's descriptor and every `user_types` field descriptor.
    Field-position dangles are always inherited: no field descriptor comes from
    `KNOWN_SYMBOL_TYPES`, which types symbols only.
    """
    sections: dict[str, Any] = {
        name: isf.get(name) or {} for name in SECTION_NAMES
    }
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


def _check_dangling_type_references(
    isf: dict[str, Any], result: ValidationResult
) -> None:
    """Record dangling type references, severity split by attribution.

    Every type descriptor must resolve inside this same profile. Called from
    `_validate_isf_structure` rather than from the pipeline so it covers both
    the BTF branch and the donor branch without either having to ask for it.
    """
    report = dangling_type_references(isf)
    for sym_name, missing in sorted(report.authored.items()):
        result.errors.append(
            f"Symbol '{sym_name}' is typed against undefined type(s): "
            f"{', '.join(missing)}"
        )
        result.is_valid = False
    if report.inherited:
        result.warnings.append(_summarise_inherited(report))


def _validate_isf_structure(
    isf: dict[str, Any], result: ValidationResult
) -> ValidationResult:
    """Structural checks: sections, pointer type, critical types and symbols."""
    if _report_missing_sections(isf, result):
        return result

    _check_pointer_base_type(isf, result)
    _check_format_version(isf, result)
    user_types = isf.get("user_types", {})
    symbols = isf.get("symbols", {})
    _check_critical_names(user_types, symbols, result)
    _check_partial_printk_group(symbols, result)
    _check_task_struct_fields(user_types, result)
    _check_dangling_type_references(isf, result)
    _check_banner_constant_data(symbols, result)
    _check_banner_address(symbols, result)
    _check_dtb_symbol_present(symbols, result)
    _report_symbol_invariants(symbols, user_types, result)

    return result


def _report_missing_sections(isf: dict[str, Any], result: ValidationResult) -> bool:
    """Record every required top-level section *isf* lacks; whether any was.

    Only a *missing section* stops the rest: everything after it indexes into
    one. Keying this on ``result.is_valid`` instead made an earlier failure --
    a schema violation, or a schema check that could not run -- silently
    cancel the cheap structural diagnostics, which are exactly what remains
    useful in that case.
    """
    missing_sections = [
        section
        for section in ISF_TOP_LEVEL_SECTIONS
        if section not in isf
    ]
    for section in missing_sections:
        result.errors.append(f"Missing required section: {section}")
        result.is_valid = False
    return bool(missing_sections)


def _check_pointer_base_type(isf: dict[str, Any], result: ValidationResult) -> None:
    """Check pointer base type."""
    if "pointer" not in isf["base_types"]:
        result.errors.append("Missing 'pointer' base type (required for arch detection)")
        result.is_valid = False


def _check_format_version(isf: dict[str, Any], result: ValidationResult) -> None:
    """Check format version."""
    metadata = isf.get("metadata", {})
    fmt = metadata.get("format", "")
    if not fmt.startswith("6."):
        result.warnings.append(f"Unexpected format version: {fmt}")


def _check_critical_names(
    user_types: Mapping[str, Any],
    symbols: Mapping[str, Any],
    result: ValidationResult,
) -> None:
    """Check critical structs, then critical symbols."""
    for struct_name in CRITICAL_STRUCTS:
        if struct_name not in user_types:
            result.warnings.append(f"Missing critical struct: {struct_name}")
    for sym_name in CRITICAL_SYMBOLS:
        if sym_name not in symbols:
            result.warnings.append(f"Missing critical symbol: {sym_name}")


def _check_partial_printk_group(symbols: Mapping[str, Any], result: ValidationResult) -> None:
    """Warn about a partial printk answer.

    A partial printk answer -- some but not all of the legacy trio, with
    `prb` absent too -- is excused by neither CRITICAL_SYMBOLS (it excludes
    the whole set unconditionally) nor `unsatisfied_required_symbols` (which
    correctly flags it). This is the per-ISF half of that check: it only
    fires once *some* name from the group is already present, so a profile
    that carries none of them at all (nothing attempted, nothing to judge)
    is unaffected -- exactly the CRITICAL_SYMBOLS-only case
    `test_present_symbols_are_not_warned_about` pins.

    `group_deficit`, not a flat `_PRINTK_GROUP_NAMES - present_printk_names`,
    because the group's two answers are different sizes: a flat difference
    named `prb` as "missing" even when the trio's presence is evidence the
    kernel predates the ring buffer and was never going to have it. See
    `group_deficit`'s docstring for the full argument.
    """
    present_printk_names = _PRINTK_GROUP_NAMES & symbols.keys()
    if present_printk_names and not group_is_answered(_PRINTK_GROUP, symbols):
        for sym_name in sorted(group_deficit(_PRINTK_GROUP, symbols)):
            result.warnings.append(f"Missing critical symbol: {sym_name}")


def _check_task_struct_fields(user_types: Mapping[str, Any], result: ValidationResult) -> None:
    """Check task_struct fields.

    Flattened first: a randstruct-style kernel wraps most of task_struct in an
    anonymous member, and Volatility hoists those at load time, so the raw
    field list would report false absences.
    """
    task_fields = flatten_isf_fields(user_types, "task_struct")
    for field_name in TASK_STRUCT_ESSENTIAL_FIELDS:
        if field_name not in task_fields:
            result.warnings.append(f"task_struct missing field: {field_name}")


def _check_banner_constant_data(symbols: Mapping[str, Any], result: ValidationResult) -> None:
    """Check linux_banner constant_data.

    The same present-and-usable predicate the readiness check applies
    (`_Profile.constant_data_state`), so this warning and that hard gate
    cannot come to disagree about one profile. Kept as a warning here because
    `validate_isf` has no contract context: it says whether the document is
    well-formed, and "Volatility will never select it" is a question only the
    stacker's contract can ask.
    """
    banner_sym = symbols.get("linux_banner", {})
    if isinstance(banner_sym, dict) and banner_sym:
        _, banner_deficit = _decode_constant_data(banner_sym)
        if banner_deficit is not None:
            result.warnings.append(
                f"linux_banner symbol has unusable constant_data "
                f"({banner_deficit}) — needed for Vol3 banner matching"
            )


def _check_dtb_symbol_present(symbols: Mapping[str, Any], result: ValidationResult) -> None:
    """Check for at least one DTB symbol."""
    if not set(DTB_SYMBOLS).intersection(symbols):
        result.warnings.append(
            "No DTB symbol found (init_top_pgt/init_level4_pgt/swapper_pg_dir) "
            "— Vol3 cannot create translation layer without one"
        )


def _check_banner_address(symbols: Mapping[str, Any], result: ValidationResult) -> None:
    """Record an error when a present ``linux_banner`` carries no usable address.

    An error rather than a warning, unlike every other symbol finding above,
    because this one is not a quality judgement: Volatility 3's aarch64
    automagic derives the address width straight from this number --
    ``va_bits = (address ^ (2**64 - 1)).bit_length() + 1`` -- so an address of
    zero asks it to build a 65-bit translation layer and the profile never
    loads. A document that states an address no kernel could have put a symbol
    at contradicts itself, which is a well-formedness question and so belongs
    here rather than in a contract gate.

    Measured before this existed: a profile whose ``linux_banner`` had
    ``"address": 0`` came back ``is_valid=True`` with no error and no warning,
    because `CRITICAL_SYMBOLS` only asks whether the *name* is present and the
    banner check beside it only reads ``constant_data``.
    `pipeline.assess_vol3_loadability` did not cover it either -- the stacker
    contract asks for the name and the ``constant_data``, and a zero satisfies
    both -- so a profile Volatility can never load was reported loadable.

    An *absent* ``linux_banner`` is deliberately not an error here. Measured on
    the same corpus profile: deleting the symbol breaks the stacker gate, so
    `Vol3Loadability.loadable` is already False and the CLI already exits 3.
    Adding a second, redundant verdict for it would also reclassify every
    minimal synthetic profile in the suite -- 16 tests, five files, most of
    them asserting things about schema conformance or dangling types that have
    nothing to do with the banner. The absence keeps its existing
    `CRITICAL_SYMBOLS` warning.

    Only ``linux_banner`` is checked this way, and deliberately so. It is the
    one symbol whose *value* Volatility reads before it has a translation
    layer to sanity-check it against; every other address in the profile is
    judged by `core.symbol_invariants`, which reports and never invalidates.

    "Usable" is three refusals, and each is the same aarch64 formula failing.
    A JSON boolean has to be named separately because `bool` is a subclass of
    `int` in Python, so ``True`` satisfies `isinstance` and is not ``0`` --
    measured: ``{"address": true}`` passed this check unchanged, and the
    schema's ``"number"`` type only catches it on the `check_schema` path,
    which callers can and do turn off. A *negative* address fails the formula
    identically: ``(-1) ^ (2**64 - 1)`` has a 64-bit magnitude, so it asks for
    the same impossible 65-bit layer that zero does, and the vendored schema
    puts no ``minimum`` on the field to stop it.
    """
    entry = symbols.get("linux_banner")
    if entry is None:
        return

    address = entry.get("address") if isinstance(entry, dict) else None
    if not isinstance(address, int) or isinstance(address, bool) or address <= 0:
        result.errors.append(
            f"linux_banner has no usable address ({address!r}) — Vol3 derives "
            f"aarch64 VA_BITS from it and cannot load a profile without one"
        )
        result.is_valid = False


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
    symbols: Mapping[str, Any],
    user_types: Mapping[str, Any],
    result: ValidationResult,
) -> None:
    """Warn about each cross-source invariant the finished profile contradicts.

    These are diagnostics, never gates. `core.symbol_invariants` exists because
    a profile can be internally consistent and still wrong, and the same module
    records why a violation must not withdraw a profile: the `list_head`
    precedent is that a real crash dump violates a real invariant. So a
    violation lowers confidence and is reported as a warning, exactly like the
    ``linux_banner`` and DTB findings above, and `ValidationResult.is_valid` is
    left alone.

    `check_kallsyms_num_syms` is deliberately not run here. It compares the
    count the kernel stored *in the dump* against the count the decoder
    produced, and neither number survives into an ISF; its call site is the
    kallsyms scanner, which holds both.
    """
    invariants = check_symbol_invariants(
        isf_symbol_addresses(symbols), _kernel_symbol_size(user_types)
    )
    for invariant in invariants:
        logger.debug("Symbol invariant %s", invariant)
        if invariant.is_violated:
            result.warnings.append(
                f"Symbol invariant '{invariant.name}' violated: {invariant.detail}"
            )


# --------------------------------------------------------------------------
# Plugin readiness, as read off the ISF document
#
# `validate_isf` answers "is this a well-formed profile". This section answers
# a narrower question -- "does this document carry the symbols and types each
# Volatility plugin needs" -- by evaluating `core.vol3_contract.PLUGIN_CONTRACTS`
# against a finished ISF. Until it existed the only way to find out was to run
# Volatility and read `AttributeError: Unable to find addr_min for type Void`
# out of a traceback. Nothing here opens the memory image; see
# `document_plugin_readiness` for what that costs the answer.
# --------------------------------------------------------------------------


class Verdict(Enum):
    """How well a finished profile serves one plugin.

    Ordered worst-last so a summary can sort by severity without a second
    table: `Verdict.BROKEN` is the only one that means "do not bother running
    this plugin".

    `Verdict.NOT_APPLICABLE` sits outside that ordering because it is not a
    judgement of the profile at all. ``linux.check_idt`` reads an x86
    interrupt descriptor table and ``linux.ebpf`` reads a pre-eBPF kernel's
    missing program IDR: an aarch64 profile and a 3.10 profile are *right* to
    carry neither, and grading either BROKEN blamed a correct profile for a
    plugin that could never have run on that kernel. It is excluded from the
    broken count for the same reason.

    A `core.vol3_contract.MemberRequirement.config_dependent` field the kernel
    was built without lands here too, and it is the same fact one level down:
    ``linux.graphics.fbdev`` dereferences ``fb_info.dev`` on a kernel built
    without ``CONFIG_FB_DEVICE``. Such a contract keeps every finding it
    gathered -- see `_ContractCheck._note_config_absence` -- so this is the one
    NOT_APPLICABLE that can carry `PluginReadiness.missing` alongside its
    reason.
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
#: report says which of the two failures the reader is looking at. The
#: distinction is not cosmetic: `intermed.py:442-447` is
#: ``if name not in self.types: raise ValueError(...)`` and inspects no
#: members, so a missing *name* stops the symbol table from constructing and
#: takes every plugin down with it, while a missing *member* of a name that is
#: present costs nothing until some extension class reaches for that field.
_NAME_GATE_TYPE_SUFFIX = (
    " -- the missing name is what set_type_class raises on, so the symbol "
    "table will not construct"
)
_NAME_GATE_MEMBER_SUFFIX = (
    " -- advisory: the symbol table still constructs, because set_type_class "
    "tests name presence only, but the extension class bound to this type will "
    "fail when it reads the field"
)

#: Appended to a `KIND_CONSTANT_DATA` finding. The consequence is the whole
#: point of the finding and it is not one a reader would guess from the bare
#: reason: the profile still loads, still validates, and simply never matches
#: any image.
_CONSTANT_DATA_DETAIL_SUFFIX = (
    " -- this consumer matches on the symbol's decoded bytes rather than its "
    "address, and symbol_cache.py:87-93 rejects a falsy value exactly as it "
    "rejects absence, while a truthy value it cannot base64-decode raises "
    "inside get_identifier and is swallowed by the per-file handler at "
    "symbol_cache.py:430, which skips the file outright; either way the "
    "profile can never be selected for any image"
)


@dataclass(frozen=True)
class MissingRequirement:
    """One thing a plugin asks for that this profile does not supply.

    ``name`` is the precise item -- ``mod_tree``, ``cred.cap_permitted``,
    ``pid_type.PIDTYPE_PID`` -- because "the profile is incomplete" is exactly
    the message users already get from Volatility and it is what sent them
    here. ``detail`` says *how* it is missing, which is the half a bare name
    cannot carry: a symbol typed ``void`` is present in every listing and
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

    ``indeterminate`` records checks that were *skipped* rather than passed --
    a release-scoped symbol on a profile whose banner would not parse. Those
    are reported separately from `missing` on purpose: reporting them as gaps
    would manufacture a BROKEN verdict out of our own ignorance, and dropping
    them silently would let a profile look READY on evidence nobody gathered.

    ``reason`` carries the one thing a NOT_APPLICABLE row cannot say through
    `missing`: *why* the plugin is out of scope here. Where the whole contract
    is out of scope it is derived from that contract's own window rather than
    written out per plugin, so it cannot disagree with the scope it explains,
    and `missing` is empty because no check was run. Where a single
    config-gated member is what the kernel was built without, the checks did
    run and `missing` keeps what they found; the reason is the marker's own
    wording. Every verdict other than NOT_APPLICABLE leaves ``reason`` empty.

    ``expected_absent`` notes absent optional items this kernel predates,
    kept out of `missing` and `verdict`; see `core.vol3_contract.expected_absence`.

    ``upstream_defects`` is informational and nothing else. It lists the
    `core.upstream_defects` entries that can bite this plugin on this kernel
    and image (the image's features read from the profile's own paging
    provenance; unknown features keep a conditional entry), and it does not
    enter `verdict` in any way: a plugin with a known Volatility bug still
    reports READY when the profile is complete, because
    the question this class answers is whether *our* profile is sufficient. A
    verdict that softened on someone else's bug would hide our own.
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


#: dwarf2json's own name, spelled as another tool's identifier rather than
#: imported from `constants.VOL3_PRODUCER_NAME`, because what Volatility
#: matches on is the string dwarf2json writes -- that we happen to declare the
#: same string is the compatibility trick, not the definition.
_DWARF2JSON = "dwarf2json"

#: `VOID_TYPE` as a plain dict, hoisted because `_Profile.symbol_state` compares
#: against it once per symbol and a `MappingProxyType` does not compare equal to
#: the dict an ISF carries.
_VOID_DESCRIPTOR = dict(VOID_TYPE)


def parsed_producer_version(producer: Mapping[str, Any]) -> tuple[int, ...] | None:
    """``symbols.metadata.ProducerMetadata.version``, as Volatility parses it.

    Volatility refuses to parse a version string containing anything but
    digits and dots and treats an unparseable one as absent -- which is the
    same as declaring nothing at all, so the spelling matters as much as the
    number.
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
    otherwise -- including when no table names that producer at all, which is
    the trap: "no invalid table found" is what the plugins read as a *failure*
    to declare the identity they want.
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
#: plugins read the producer block; everything else is typed out of the
#: profile. Kept as a table rather than as branches so adding the next
#: producer-gated plugin is a line, not a control-flow change.
_PRODUCER_GATES: Mapping[str, tuple[Callable[[Mapping[str, Any]], bool], str]] = {
    "linux.hidden_modules.Hidden_modules": (
        hidden_modules_gate_fails,
        "metadata.producer must be dwarf2json >= 0.8.0 or the plugin raises "
        "SymbolSpaceError before reading a single type",
    ),
    "linux.kmsg.Kmsg": (
        kmsg_gate_fails,
        "metadata.producer must be dwarf2json > 0.4.1 or the plugin silently "
        "reports nothing",
    ),
}


# ---- Reading the profile's own scope --------------------------------------

_BANNER_RELEASE_RE = re.compile(r"Linux version (\S+)")


def _decode_constant_data(symbol: Mapping[str, Any]) -> tuple[bytes | None, str | None]:
    """A symbol's ``constant_data`` as bytes, or the reason it is unusable.

    Exactly one of the two halves is ever set. The five rejected spellings are
    the five Volatility's `LinuxIdentifier.get_identifier`
    (``automagic/symbol_cache.py:87-93``) cannot use: the field absent, the
    field present but not a string, the field present and empty -- ``if
    linux_banner:`` makes ``""`` as fatal as absence -- a value that will not
    base64-decode, and a value that decodes to nothing, which is its own case
    because `base64.b64decode` discards non-alphabet characters and so turns
    a non-empty ``"!!!!"`` into no bytes at all. One function rather than two
    because `banner_text` wants the decoded bytes and the readiness check
    wants the reason, and two decode paths are two chances for the warning and
    the hard gate to disagree about the same profile.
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
    architecture: ISF 6.2.0 closes ``metadata`` to additional keys, so there is
    nowhere else to put them.

    Public because it answers the same question for `cli`, which decoded
    ``constant_data`` a second time until the two drifted: that copy stripped
    NUL padding from the right while this one stops at the first NUL, so a
    value with an embedded NUL made ``info`` and ``validate`` report different
    kernels for one file. One decode, one answer.

    Three details the two callers have to agree on, carried over from that
    copy. The text **ends at the first NUL**, so everything from it onward is
    dropped rather than only the run of NULs at the end -- which is what an
    embedded NUL makes visible. A byte that is not ASCII is replaced rather
    than raising. And a value that will not decode at all is ``None`` rather
    than ``""`` -- because "this profile names no kernel" and "this profile
    names the empty kernel" lead to different refusals in ``donor add``.
    `_decode_constant_data` is what supplies the third, and it rejects two
    spellings the `cli` copy accepted -- ``constant_data`` present but empty,
    and one that decodes to zero bytes -- both of which are fatal to
    Volatility's identifier.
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


def _measured_scope(
    isf: Mapping[str, Any], arch: str | None
) -> tuple[Release | None, str | None]:
    """The scope to judge by, preferring the architecture the caller measured.

    `_profile_scope` reads the banner, which is the only scope a bare document
    carries -- and on a kernel whose banner names no architecture at all it
    returns ``None`` for that half. An Android GKI banner is exactly that case:
    it is built by clang and carries no target triple, so a correct aarch64
    profile was reported BROKEN for lacking an x86 interrupt descriptor table.

    Only the architecture is taken from the caller. The release half stays the
    banner's because the banner has never failed to give it -- it is the one
    thing every Linux banner states in the same place -- so a second parameter
    would be plumbing with no caller to keep it honest.

    The caller wins where the two disagree, and that is this project's own rule
    rather than a new one: `arch.evidence.resolve_architecture` ranks by
    strength and the banner is one rung inside it, so what a caller passes here
    is the *output* of a cascade the banner already lost. Abstaining would
    discard the stronger reading for nothing. It is logged, because a profile
    whose banner contradicts the image it was reconstructed from is worth
    saying out loud.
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

    A lazy container rather than a set of names. Ten contracts ask this
    question, but between them they ask it of about fifteen names, while a real
    profile carries upwards of a hundred thousand symbols -- materialising
    every usable name to answer fifteen lookups walked the whole table for
    nothing. `constants.group_is_answered` and `constants.group_deficit` both
    take a `Container`, so nothing downstream can tell the difference.

    *address_only* carries `PluginContract.address_only_symbols`: the names
    this particular consumer reads with ``get_symbol(...).address`` and never
    dereferences. For those, and only those, a ``void`` type costs the consumer
    nothing and the symbol counts as usable. The relaxation is deliberately
    narrow in both directions. It covers ``typed void`` and never ``absent``,
    because a symbol that is not in the table has no address either. And it is
    keyed off the contract rather than off the name, because ``init_task`` is
    address-only for the stacker and genuinely fatal for `linux.pslist.PsList`
    in the very same profile -- see `PluginContract.address_only_symbols` for
    the measurement.
    """

    def __init__(
        self, profile: _Profile, address_only: frozenset[str] = frozenset()
    ) -> None:
        self._profile = profile
        self._address_only = address_only

    def deficit(self, name: str) -> str | None:
        """Why this consumer cannot use *name*, or ``None`` when it can.

        The one place the address-only exemption is applied, so the symbol
        check, the group check and the wording of both read the same answer.
        """
        state = self._profile.symbol_state(name)
        if state == "typed void" and name in self._address_only:
            return None
        return state

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.deficit(name) is None


class _Profile:
    """The finished ISF, indexed the way the readiness checks interrogate it.

    Built once per `document_plugin_readiness` call because thirty contracts
    ask the same questions of the same document: flattening ``task_struct``
    once rather than seven times is the difference between one walk and seven.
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

        A symbol typed ``void`` is the case this whole feature exists for: it
        is present in every listing, satisfies every ``has_symbol`` guard, and
        then fails inside the plugin the moment a member is dereferenced.
        """
        symbol = self.symbols.get(name)
        if not isinstance(symbol, dict):
            return "absent"
        if symbol.get("type") == _VOID_DESCRIPTOR:
            return "typed void"
        return None

    def constant_data_state(self, name: str) -> str | None:
        """``None`` when the symbol's ``constant_data`` is usable, else why not.

        A sibling of `symbol_state` rather than a clause inside it. Thirty-odd
        contracts read `symbol_state`, and only one of them cares whether any
        symbol carries bytes, so folding a symbol-name-specific rule into the
        generic accessor would make every other contract pay for it.

        ``None`` also when the symbol is *absent* entirely. That gap is already
        reported by `_check_symbols` through `_UsableSymbols.deficit`, and
        naming it here as well would count one defect twice.
        """
        symbol = self.symbols.get(name)
        if not isinstance(symbol, dict):
            return None
        _, reason = _decode_constant_data(symbol)
        return reason

    def usable_symbols(
        self, address_only: frozenset[str] = frozenset()
    ) -> _UsableSymbols:
        """Which symbol names a consumer can actually use; see `_UsableSymbols`.

        *address_only* is that consumer's `PluginContract.address_only_symbols`.
        The default -- nothing exempt -- is the profile-wide reading and is the
        one instance built per profile, because most contracts name no
        address-only symbol at all and a shared container is one fewer object
        per contract.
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
        between kernels exactly as a global does and a checker that judged the
        two differently would be wrong about one of them.
        """
        if not requirement.applies_to(self.release, self.arch):
            return _Scope.EXCLUDED
        # `applies_to` fails *open* on an unknown release or architecture, which
        # is right for typing a symbol and wrong for judging a profile: it would
        # report a 4.x-only name as missing from a 6.x profile whose banner we
        # simply could not read. Bounded scope plus unknown context is therefore
        # reported as unknowable rather than as owed.
        window = requirement.kernel_range
        if self.release is None and (
            window.introduced is not None or window.removed is not None
        ):
            return _Scope.INDETERMINATE
        if self.arch is None and requirement.arch_scope:
            return _Scope.INDETERMINATE
        return _Scope.APPLIES

    def built_without(self, option: str) -> bool:
        """Whether the recovered kernel config says *option* is explicitly off.

        Three states, and only one of them answers yes.
        `arch.kernel_config.parse_config_options` records
        ``# CONFIG_FOO is not set`` as `NOT_SET` and leaves an option the build
        never defined absent entirely, so "off" and "unknown" stay
        distinguishable -- which is the whole reason this reads a parsed
        mapping rather than grepping the blob.

        False when no config was recovered at all. That is the honest answer
        and the conservative one: this predicate exists only to make a verdict
        kinder, so ignorance must leave the contract judged exactly as it would
        be if the field had never been set.

        Not guarded against an empty *option*: the only caller returns before
        reaching here, and `PluginContract.__post_init__` refuses to store a
        string that is not a ``CONFIG_`` name, so there is no such option to
        pass.
        """
        if self.kernel_config is None:
            return False
        return self.kernel_config.get(option) == NOT_SET

    def out_of_scope_reason(self, requirement: ScopedRequirement) -> str:
        """Why this profile falls outside *requirement*'s window, in one line.

        Derived from the window rather than written out beside it, so a scope
        and the sentence explaining it cannot come to disagree. Only called
        once `scope_of_requirement` has answered EXCLUDED, which is exactly
        the condition under which at least one clause below fires.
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

    A class rather than a function with six out-parameters: each ``check_*``
    below appends to the same two lists, and threading them through as
    arguments is how a check comes to report into the wrong one.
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

        Applicability is decided first and short-circuits everything else. A
        plugin this kernel or this architecture cannot host has no gaps to
        report -- every requirement it names is legitimately absent, and
        running the checks anyway is precisely how ``linux.check_idt`` came to
        be reported BROKEN against a correct aarch64 profile.
        """
        scope = self._profile.scope_of_requirement(self._contract)
        if scope is _Scope.EXCLUDED:
            return self._out_of_scope_readiness()
        if scope is _Scope.INDETERMINATE:
            # Ignorance about the kernel must not excuse a plugin either: the
            # checks run, and the reader is told the applicability itself was
            # undecidable. That keeps an unreadable banner from silently
            # turning half the plugin set into "n/a".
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
        # `types_for` and not `types`: the symbol-table constructor's gate is
        # 22, 23 or 24 types depending on which Volatility build will load this
        # profile, and judging it against the union would demand of every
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

        Read from the registry at every return site, including the
        NOT_APPLICABLE one: a plugin can be both out of scope for this kernel
        and defective on the kernels it does serve, and suppressing the note
        there would make the annotation depend on the verdict it must not
        influence.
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

        One sentence for symbols, types, members and enums alike: the reader's
        question is the same in all four cases, and three spellings of it were
        three places for the wording to drift.
        """
        self._indeterminate.append(
            f"{subject} is release- or arch-scoped and this profile's banner "
            f"did not say which kernel it describes"
        )

    def _note_expected_absence(
        self, subject: str, expected_from: Release | None
    ) -> bool:
        """Note and excuse an absent item this kernel predates; see `expected_absence`."""
        if not expected_absence(expected_from, self._profile.release):
            return False
        self._expected_absent.append(
            f"{subject}: absent, not expected before {spell_release(expected_from)}"
        )
        return True

    def _check_config_gate(self) -> None:
        """Excuse a plugin whose whole subject this kernel was built without.

        Two independent conditions, and both are needed. The profile must carry
        none of the contract's hard symbols -- see
        `core.vol3_contract.PluginContract.unbuilt_subject` for why all-or-
        nothing, which is what ``CONFIG_x=n`` produces and what a half-failed
        decode does not. And the kernel's own recovered configuration must say
        the option is off. An option that is *set* leaves the contract BROKEN,
        which is the escape the member-level marker has never had: on a kernel
        that really does carry ``CONFIG_FB``, a missing ``registered_fb`` is an
        extraction defect and is still reported as one. A run that recovered no
        configuration is in the same position -- ignorance is not evidence of
        absence, so nothing is excused.

        Absence is read from the profile rather than from this pass's own
        findings. Scraping `_missing` for ``detail == "absent"`` was the shorter
        spelling and the wrong one: `_check_symbols` never files a finding for a
        symbol its scope excludes, so a contract that later gained a scoped
        symbol would find that name silently missing from the set and stop
        firing, for a reason nobody would trace. It also made this check
        order-dependent on a sibling.

        The findings stay on the report. `_note_config_absence` explains why at
        length, and the reasoning is identical here: this is the one thing that
        makes a verdict kinder, so the item it excuses has to remain visible
        underneath the excuse.
        """
        option = self._contract.config_option
        if not option or not self._profile.built_without(option):
            return
        present = {
            name
            for name in self._contract.symbols
            if self._profile.symbol_state(name) != "absent"
        }
        if not self._contract.unbuilt_subject(present):
            return
        self._config_absent.append(
            f"the kernel this profile describes was built with {option} unset, "
            f"so the symbols this plugin reads are in no profile of it"
        )

    def _note_config_absence(
        self, type_name: str, requirement: MemberRequirement
    ) -> None:
        """Record a field this kernel was *built* without, not one we lost.

        Why NOT_APPLICABLE and not DEGRADED. DEGRADED says the plugin runs and
        reports less, which is what `MemberRequirement.optional` marks and what
        a ``has_member`` guard in the plugin would earn. Nothing here is
        guarded: ``fbdev.py:300`` dereferences ``fb_info.dev`` on the way to
        every row it prints, so the plugin does not degrade, it does not start.
        And NOT_APPLICABLE rather than BROKEN because BROKEN is an instruction
        -- go and fix the profile -- and there is nothing to fix: the field is
        not in this kernel, so it is in no profile of this kernel either, ours
        or dwarf2json's. The reader is owed "this plugin cannot run here", not
        "your profile is bad".

        Why the findings stay. This marker is the only thing in the readiness
        report that makes a verdict kinder, and from an ISF alone "the kernel
        was built without it" and "Pakunoda failed to extract it" look
        identical -- so a marker set on the wrong field would hide a real
        extraction defect for good. Three things hold that down. The reason
        must name a ``CONFIG_`` option and is refused otherwise
        (`MemberRequirement.__post_init__`), the use site must carry the
        corpus measurement behind it, and the finding itself is still appended
        to `PluginReadiness.missing` by the caller: ``-v`` prints the reason
        and the missing member together, so the excused item stays on the page
        where someone can disagree with it. Nothing else this contract found is
        dropped either. A profile that is *also* genuinely defective still
        lists those defects under an n/a verdict, because they are still true.

        Deliberately unlike the whole-contract `_Scope.EXCLUDED` short-circuit
        in `run`, which returns before any check runs: that one knows the
        plugin cannot exist before it looks at anything, while this one finds
        out halfway through, by which time the findings are already gathered
        and throwing them away would be a choice rather than an economy.
        """
        self._config_absent.append(
            f"{type_name}.{requirement.name} is absent from this kernel build: "
            f"{requirement.config_dependent}"
        )

    def _verdict(self) -> Verdict:
        """The worst thing found, except that "cannot apply" outranks "broken".

        A config-gated field the kernel was built without is decided before
        the gaps are counted, because it answers a different question than
        they do: the gaps say how good this profile is, and this says the
        plugin has nothing to run against here whatever the profile says.
        """
        if self._config_absent:
            return Verdict.NOT_APPLICABLE
        if any(not item.optional for item in self._missing):
            return Verdict.BROKEN
        return Verdict.DEGRADED if self._missing else Verdict.READY

    # -- symbols ---------------------------------------------------------

    def _check_constant_data(self) -> None:
        """Symbols this consumer reads for their bytes, not just their address.

        Always a *non-optional* finding, so `_verdict` returns BROKEN. Nothing
        guards the read on the other side: `symbol_cache.py:87-93` returns
        ``None`` for a falsy ``constant_data``, the profile never enters the
        banner dictionary, and no image will ever select it -- there is no
        degraded mode to fall back to.

        Deliberately outside the `_Scope` machinery that `_check_symbols`
        consults. A profile with no readable banner has no known release or
        architecture (`_profile_scope`), which weakens every scoped requirement
        to INDETERMINATE; if this check took the same route, the very defect it
        exists to catch would excuse itself.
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
            # `_UsableSymbols.deficit` folds the address-only exemption into
            # the state: a symbol this contract reads only for its address is
            # reported as usable when it is present but typed void, and still
            # as `absent` when it is not there at all.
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

        A *present* symbol typed void is a defect on every kernel that has
        it, so an unknown scope does not excuse it: nothing would have
        written the name into the profile if the kernel lacked it.

        Nor does the contract's `optional` flag excuse it. That flag
        records that the plugin guards the lookup with `has_symbol` --
        and `has_symbol` tests the symbol table, not the type, so a
        void-typed symbol passes the guard and fails on the very next
        dereference. `linux.boottime` is the measured case: `tk_core` is
        optional in the contract and still produced `Unable to find
        offs_real for type Void`. Absent is degraded; present-and-void is
        broken.
        """
        self._missing.append(
            MissingRequirement(KIND_SYMBOL, name, state, optional and state == "absent")
        )

    def _check_symbol_group(
        self, group: AlternativeGroup, *, optional: bool = False
    ) -> None:
        """One question with several whole answers, none of them given.

        Answers whose symbols this kernel does not have are dropped before the
        question is asked, so a 6.x profile is never told to go find
        ``module_addr_min`` -- except where the profile leaves nothing else to
        go on, which `_answered_by_backport` decides.

        "Given" means usable *to this contract*, which is why the group reads
        `self._usable` and not the profile-wide container. The DTB group is the
        case that forced it: all three of ``init_top_pgt``,
        ``init_level4_pgt`` and ``swapper_pg_dir`` are consumed at
        ``automagic/linux.py:89`` as ``get_symbol(name).address``, so a
        reconstructed profile carrying a void-typed ``swapper_pg_dir`` and no
        ``init_top_pgt`` really does hand the stacker a working DTB -- and was
        told instead to go recover ``init_top_pgt``, a symbol its kernel may
        not even have. The exemption is per *name*, not per group, so a group
        that mixed address-only and dereferenced members would relax only the
        former; the deficit a mixed group reports therefore stays literally
        true of every name in it.

        What a group deficit asserts is a joint state -- "no whole answer this
        kernel has is usable" -- so one absent member does not on its own
        produce a finding, and neither does one void member: the group is
        satisfied the moment any single alternative is complete. When nothing
        completes, `constants.group_deficit` names the cheapest answer still
        outstanding, and each name in it is reported with the reason it failed
        for *this* consumer. For an address-only member that reason can only
        ever be ``absent``, because presence is all such a member is asked for.

        *optional* marks a question the plugin guards, exactly as it does on
        `_check_symbols`: no answer at all costs the plugin output rather than
        the run. It relaxes only the ``absent`` case, again as
        `_check_symbols` does -- a *present* name that this consumer cannot use
        is a defect in the profile on any kernel that has it, and an optional
        guard does not make a void type readable.
        """
        scoped = self._scoped_answers(group)
        if not scoped:
            return
        if group_is_answered(scoped, self._usable):
            return
        if self._answered_by_backport(group, scoped):
            return
        deficit = sorted(group_deficit(scoped, self._usable))
        # Read back through the same container that produced the deficit, so
        # the reason printed cannot disagree with the reason the name was
        # listed. An address-only member can only land here as `absent`.
        states = {name: self._usable.deficit(name) or "absent" for name in deficit}
        if self._note_indeterminate_group(deficit, states):
            return
        self._record_group_deficit(deficit, states, optional=optional)

    def _scoped_answers(self, group: AlternativeGroup) -> AlternativeGroup:
        """The answers in *group* none of whose symbols this kernel excludes."""
        return tuple(
            answer
            for answer in group
            if all(
                self._profile.scope_of(name) is not _Scope.EXCLUDED for name in answer
            )
        )

    def _note_indeterminate_group(self, deficit: list[str], states: dict[str, str]) -> bool:
        """Note a group deficit an unknown kernel excuses; whether it did.

        An unknown kernel excuses an *absent* name and never a present one,
        which is the rule `_check_symbols` already applies one name at a
        time: nothing would have written the name into the profile if the
        kernel lacked it, so a symbol that is there and unusable is a defect
        whatever the banner says. Testing the scope alone sent openSUSE Leap
        15.6's void-typed `ia32_sys_call_table` to the indeterminate bucket
        -- a real typing gap, silenced because the profile's banner does not
        name an architecture and the symbol is x86_64-scoped.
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
        # Four symbols all missing the same way is one fact, not four; naming
        # each state separately only when they differ keeps the common case --
        # a whole table of `*_seq_ops` left void together -- on one line.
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

    def _answered_by_backport(
        self, group: AlternativeGroup, scoped: AlternativeGroup
    ) -> bool:
        """Whether a whole answer this kernel is not *supposed* to have is here.

        Scope predicts whether a kernel was asked a question; the symbol table
        proves what it answered. The prediction is a statement about mainline,
        and enterprise distributions falsify it in one direction only, by
        backporting. AlmaLinux 8's 4.18 kernel is the measured case: it carries
        ``prb``, ``printk_rb_static`` and ``_printk_rb_static_descs`` from the
        5.10 lockless ring buffer and none of the
        ``log_first_idx``/``log_next_idx``/``clear_idx`` trio, so dropping the
        ring-buffer answer as out of scope left only the legacy answer, and
        `linux.kmsg` was reported BROKEN against a profile that is exactly
        right. The window stays on the symbol -- ``prb`` really did arrive
        upstream at 5.10, and that is what decides the descriptor to emit -- it
        just does not get the last word over a complete answer in hand.

        Presence alone is deliberately *not* enough, and that is the whole care
        in this method. It rescues the group only when no name in any in-scope
        answer is in the symbol table at all, which is the case where the
        profile offers nothing else to judge and the backported answer is the
        only evidence there is. The moment an in-scope name *is* present, the
        kernel does have the modern spelling and any defect in it is a real
        one: the ``arch`` 6.19 profile carries all four ``*_seq_ops`` typed
        void *and* a full set of stale ``*_seq_afinfo`` symbols removed from
        the kernel at 4.18, and a rule that took mere presence as an answer let
        those four stale names silence a genuine `linux.check_afinfo` finding.
        """
        if any(
            self._profile.symbol_state(name) != "absent"
            for answer in scoped
            for name in answer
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
        could not read is not evidence of a gap either -- ``tk_data`` is the
        measured case both ways round: it is the 6.13 spelling of an object
        that is an anonymous struct on 6.12, so a 6.12 profile is right not to
        carry it and a profile with an unreadable banner cannot be judged.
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

        Only a *required* name is a construction failure. The optional
        entries on this same contract are Volatility's
        `optional_set_type_class`, which swallows the ValueError, so telling
        the reader the table will not construct because `bpf_prog` is absent
        would be the same class of lie this fix exists to remove.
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

        Satisfaction is tested before scope on purpose: a profile that carries
        an answer has answered, whatever the contract believes about which
        kernels ask the question. Only an *unanswered* field is worth deciding
        whether this kernel was ever owed it.

        A member of an optional type is optional whatever the member itself
        says -- a plugin that guards the whole struct cannot be broken by one
        of its fields -- so the two flags are OR-ed here rather than baked into
        the `MemberRequirement`, which several contracts share.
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
            self._missing.append(
                MissingRequirement(KIND_PRODUCER, "metadata.producer", reason)
            )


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
        _ContractCheck(profile, contract, build).run()
        for contract in PLUGIN_CONTRACTS.values()
    )


def readiness_summary(reports: Sequence[PluginReadiness]) -> dict[str, int]:
    """How many plugins landed in each verdict, keyed by verdict value."""
    counts = {verdict.value: 0 for verdict in Verdict}
    for report in reports:
        counts[report.verdict.value] += 1
    return counts
