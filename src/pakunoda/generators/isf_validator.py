"""ISF JSON validation against Volatility 3 schema 6.2.0."""

from __future__ import annotations

import copy
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from pakunoda.core.constants import DTB_SYMBOLS, VOL3_REQUIRED_SYMBOLS
from pakunoda.core.isf_flatten import flatten_isf_fields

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
_DTB_ALTERNATIVES = frozenset(DTB_SYMBOLS)

#: x86_64 memory-layout symbols. An ARM64 kernel has no such variables.
_ARCH_SPECIFIC_SYMBOLS = frozenset({
    "page_offset_base", "vmemmap_base", "vmalloc_base", "idt_table",
})

#: The printk ring buffer replaced the log_buf cursors in 5.10, so a kernel
#: carries `prb` or the legacy five and never both.
_PRINTK_ALTERNATIVES = frozenset({
    "log_buf", "log_buf_len", "log_first_idx", "log_next_idx", "clear_idx",
    "prb",
})

#: Gone from the kernels the corpus covers: the `*_seq_afinfo` tables were
#: removed in 4.18 and `vmap_area_list` in 6.9.
_REMOVED_UPSTREAM = frozenset({
    "tcp4_seq_afinfo", "tcp6_seq_afinfo", "udp4_seq_afinfo", "udp6_seq_afinfo",
    "vmap_area_list",
})

_NON_CRITICAL_SYMBOLS = (
    _DTB_ALTERNATIVES
    | _ARCH_SPECIFIC_SYMBOLS
    | _PRINTK_ALTERNATIVES
    | _REMOVED_UPSTREAM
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

    # Check task_struct fields. Flattened first: a randstruct-style kernel
    # wraps most of task_struct in an anonymous member, and Volatility hoists
    # those at load time, so the raw field list would report false absences.
    task_fields = flatten_isf_fields(user_types, "task_struct")
    for field_name in TASK_STRUCT_ESSENTIAL_FIELDS:
        if field_name not in task_fields:
            result.warnings.append(f"task_struct missing field: {field_name}")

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
