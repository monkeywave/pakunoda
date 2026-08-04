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

from pakunoda.core.constants import DTB_SYMBOLS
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
def _interpreted_schema_validator() -> Any | None:
    """Return a cached ``jsonschema`` validator instance, or ``None``.

    Built exactly the way Volatility 3 builds its own
    (``jsonschema.validators.validator_for(schema)``, no ``format_checker``), so
    the fallback path's verdicts are the consumer's verdicts by construction
    rather than by coincidence.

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
        return None
    try:
        import jsonschema  # noqa: PLC0415

        return jsonschema.validators.validator_for(schema)(schema)
    except ImportError:
        logger.debug("jsonschema not installed — skipping schema validation")
    except Exception as exc:  # noqa: BLE001 — never fail extraction on this
        logger.debug("Could not build jsonschema validator (%s)", exc)
    return None


# Critical types that Volatility 3 Linux plugins need
CRITICAL_STRUCTS: tuple[str, ...] = (
    "task_struct", "mm_struct", "vm_area_struct", "file", "dentry",
    "inode", "super_block", "cred", "nsproxy", "pid_namespace",
    "mount", "socket", "sock", "inet_sock", "module", "list_head",
    "rb_node",
)

CRITICAL_SYMBOLS: tuple[str, ...] = (
    "init_task", "modules", "init_net", "linux_banner",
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
    """
    result = ValidationResult(is_valid=True)

    if not check_schema:
        return _validate_isf_structure(isf, result)

    # JSON Schema validation (best-effort — degrades gracefully).
    # Prefer the compiled validator: identical verdicts, ~10x faster, and
    # schema validation otherwise dominates total pipeline runtime.
    compiled = _compiled_schema_validator()
    if compiled is not None:
        try:
            compiled(isf)
            logger.debug("ISF passed JSON schema validation (compiled)")
        except Exception as exc:  # noqa: BLE001 — fastjsonschema raises its own type
            result.errors.append(f"JSON schema violation: {exc}")
            result.is_valid = False
    else:
        interpreted = _interpreted_schema_validator()
        if interpreted is not None:
            try:
                import jsonschema  # noqa: PLC0415

                interpreted.validate(isf)
                logger.debug("ISF passed JSON schema validation")
            except jsonschema.ValidationError as exc:
                result.errors.append(f"JSON schema violation: {exc.message}")
                result.is_valid = False
            except ImportError:
                logger.debug("jsonschema not installed — skipping schema validation")
        else:
            logger.debug("ISF schema not available — skipping schema validation")

    return _validate_isf_structure(isf, result)


def _validate_isf_structure(
    isf: dict[str, Any], result: ValidationResult
) -> ValidationResult:
    """Structural checks: sections, pointer type, critical types and symbols."""
    # Check required sections
    for section in ("metadata", "base_types", "user_types", "enums", "symbols"):
        if section not in isf:
            result.errors.append(f"Missing required section: {section}")
            result.is_valid = False

    if not result.is_valid:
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
