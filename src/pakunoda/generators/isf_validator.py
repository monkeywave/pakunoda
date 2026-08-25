"""ISF JSON validation against Volatility 3 schema 6.2.0."""

from __future__ import annotations

import copy
import json
import logging
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

from pakunoda.core.constants import (
    DTB_SYMBOLS,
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
from pakunoda.generators.known_symbols import KNOWN_SYMBOL_TYPES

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
        try:
            compiled(isf)
            logger.debug("ISF passed JSON schema validation (compiled)")
        except Exception as exc:  # noqa: BLE001 — fastjsonschema raises its own type
            _record_schema_error(result, f"JSON schema violation: {exc}")
        return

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

#: The key under `metadata.producer` beneath which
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
    #: `metadata.producer.name`, when the profile declares one. On an emitted
    #: donor profile this reads `pakunoda`, because Pakunoda takes the producer
    #: slot when it stamps provenance -- see `donor_producer`.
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


def _nested_str(root: Any, *keys: str) -> str | None:
    """Follow *keys* through nested dicts, yielding a string or ``None``.

    Every metadata read below has to tolerate a malformed document at each
    level, and spelling that tolerance out once per accessor is exactly what
    lets two readers of the same block drift apart.
    """
    for key in keys:
        if not isinstance(root, dict):
            return None
        root = root.get(key)
    return root if isinstance(root, str) else None


def _producer_field(isf: Mapping[str, Any], key: str) -> str | None:
    """One string out of ``metadata.producer``, or ``None`` if absent.

    Serves both the producer *name*, which the summary warning quotes so a
    reader can see whose danglers these are, and the *mode*, which decides
    severity. Reading them through one accessor keeps the two from drifting
    apart on the malformed-metadata paths every branch here has to tolerate.
    """
    return _nested_str(isf, "metadata", "producer", key)


def _donor_producer_name(isf: Mapping[str, Any]) -> str | None:
    """The donor's *own* producer name, when this ISF was stamped as selected.

    `pipeline.stamp_selected_donor_provenance` takes the top-level producer
    slot for Pakunoda and nests the donor's original block underneath, so on
    an emitted donor profile `metadata.producer.name` reads `pakunoda` for a
    document whose types are overwhelmingly dwarf2json's. Naming that as the
    origin of an inherited dangle tells the reader the opposite of the truth,
    so the summary prefers this when it is recorded.

    The key is restated rather than imported from `pipeline`: `pipeline`
    imports `validate_isf` from this module, and the dependency runs one way.
    """
    return _nested_str(
        isf, "metadata", "producer", _DONOR_PROVENANCE_KEY, "producer", "name"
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
    that distinction is the whole correctness of this function. Pakunoda stamps
    its own name into `metadata.producer.name` on **both** paths -- a selected
    donor is still a Pakunoda emission and is stamped as one, deliberately, so
    that a run stays auditable. Reading the name alone therefore says "ours"
    about a profile whose types are overwhelmingly dwarf2json's, which turns
    that donor's own long-standing dangling references into errors against the
    pre-BTF leg. Measured before this was separated out: `centos-7` produced 14
    such errors and `is_valid=False`, for references like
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
    producer = _producer_field(isf, "name")
    mode = _producer_field(isf, PROFILE_MODE_KEY)
    authored: dict[str, list[str]] = {}
    inherited: dict[str, list[str]] = {}

    def record_inherited(names: list[str], site: str) -> None:
        for name in names:
            inherited.setdefault(name, []).append(site)

    symbols = isf.get("symbols") or {}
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
            record_inherited(missing, f"symbol {sym_name}")

    for type_name, definition in sections["user_types"].items():
        if not isinstance(definition, dict):
            continue
        for field_name, field_def in (definition.get("fields") or {}).items():
            if not isinstance(field_def, dict):
                continue
            record_inherited(
                _missing_targets(field_def.get("type"), sections),
                f"{type_name}.{field_name}",
            )

    return DanglingReport(
        authored=authored,
        inherited=inherited,
        producer=producer,
        donor_producer=_donor_producer_name(isf),
    )


def _summarise_inherited(report: DanglingReport) -> str:
    """One line for every inherited dangle, naming at most a few of them."""
    names = sorted(report.inherited)
    shown = ", ".join(names[:_DANGLING_WARNING_LIMIT])
    if len(names) > _DANGLING_WARNING_LIMIT:
        shown += ", ..."
    # The donor's name when one is recorded: these references are the donor's,
    # and Pakunoda merely holds the producer slot on a profile it selected.
    # Naming ourselves there sends the reader hunting our own emitter for a
    # defect that is not in it.
    attributable_to = report.donor_producer or report.producer
    origin = repr(attributable_to) if attributable_to else "unknown"
    return (
        f"{len(names)} type references resolve to no definition "
        f"(inherited from producer {origin}): {shown}"
    )


def _check_dangling_type_references(
    isf: dict[str, Any], result: ValidationResult
) -> None:
    """Record dangling type references, severity split by attribution."""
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
    # Check required sections
    missing_sections = [
        section
        for section in ("metadata", "base_types", "user_types", "enums", "symbols")
        if section not in isf
    ]
    for section in missing_sections:
        result.errors.append(f"Missing required section: {section}")
        result.is_valid = False

    # Only a *missing section* stops the rest: everything below indexes into one.
    # Keying this on ``result.is_valid`` instead made an earlier failure -- a schema
    # violation, or a schema check that could not run -- silently cancel the cheap
    # structural diagnostics, which are exactly what remains useful in that case.
    if missing_sections:
        return result

    # Check pointer base type
    if "pointer" not in isf["base_types"]:
        result.errors.append("Missing 'pointer' base type (required for arch detection)")
        result.is_valid = False

    # Check format version
    metadata = isf.get("metadata", {})
    fmt = metadata.get("format", "")
    if not fmt.startswith("6."):
        result.warnings.append(f"Unexpected format version: {fmt}")

    # Check critical structs
    user_types = isf.get("user_types", {})
    for struct_name in CRITICAL_STRUCTS:
        if struct_name not in user_types:
            result.warnings.append(f"Missing critical struct: {struct_name}")

    # Check critical symbols
    symbols = isf.get("symbols", {})
    for sym_name in CRITICAL_SYMBOLS:
        if sym_name not in symbols:
            result.warnings.append(f"Missing critical symbol: {sym_name}")

    # A partial printk answer -- some but not all of the legacy trio, with
    # `prb` absent too -- is excused by neither CRITICAL_SYMBOLS (it excludes
    # the whole set unconditionally) nor `unsatisfied_required_symbols` (which
    # correctly flags it). This is the per-ISF half of that check: it only
    # fires once *some* name from the group is already present, so a profile
    # that carries none of them at all (nothing attempted, nothing to judge)
    # is unaffected -- exactly the CRITICAL_SYMBOLS-only case
    # `test_present_symbols_are_not_warned_about` pins.
    #
    # `group_deficit`, not a flat `_PRINTK_GROUP_NAMES - present_printk_names`,
    # because the group's two answers are different sizes: a flat difference
    # named `prb` as "missing" even when the trio's presence is evidence the
    # kernel predates the ring buffer and was never going to have it. See
    # `group_deficit`'s docstring for the full argument.
    present_printk_names = _PRINTK_GROUP_NAMES & symbols.keys()
    if present_printk_names and not group_is_answered(_PRINTK_GROUP, symbols):
        for sym_name in sorted(group_deficit(_PRINTK_GROUP, symbols)):
            result.warnings.append(f"Missing critical symbol: {sym_name}")

    # Check task_struct fields. Flattened first: a randstruct-style kernel
    # wraps most of task_struct in an anonymous member, and Volatility hoists
    # those at load time, so the raw field list would report false absences.
    task_fields = flatten_isf_fields(user_types, "task_struct")
    for field_name in TASK_STRUCT_ESSENTIAL_FIELDS:
        if field_name not in task_fields:
            result.warnings.append(f"task_struct missing field: {field_name}")

    # Every type descriptor must resolve inside this same profile. Sited here
    # rather than in the pipeline so it covers both the BTF branch and the
    # donor branch without either having to ask for it.
    _check_dangling_type_references(isf, result)

    # Check linux_banner constant_data
    banner_sym = symbols.get("linux_banner", {})
    if banner_sym and "constant_data" not in banner_sym:
        result.warnings.append(
            "linux_banner symbol missing constant_data (needed for Vol3 banner matching)"
        )

    # Check for at least one DTB symbol
    if not set(DTB_SYMBOLS).intersection(symbols):
        result.warnings.append(
            "No DTB symbol found (init_top_pgt/init_level4_pgt/swapper_pg_dir) "
            "— Vol3 cannot create translation layer without one"
        )

    return result
