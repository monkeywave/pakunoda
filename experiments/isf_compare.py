#!/usr/bin/env python3
"""Compare two ISF profiles honestly: classify every difference by mechanism.

Why this exists, and why it is not `isf_agreement.py`
-----------------------------------------------------

`experiments/isf_agreement.py` answers one narrow question -- do Pakunoda's
*field offsets* match the ground truth's, after Volatility's anonymous-member
hoisting -- and it answers it well. It is hardwired to that asymmetry: every
denominator comes from the ground truth, and the result fields are named
`pak_only` / `gt_only`. This module answers a different question, for an
arbitrary pair of profiles: **where do these two profiles disagree, and what
kind of disagreement is each one?**

The distinction matters because a naive ISF diff reports confident nonsense.
Measured on Debian 6.12.48+deb13-amd64 (dwarf2json ground truth versus a
Pakunoda reconstruction of the same kernel), every one of the following is a
real trap that a literal comparison falls into:

* **Anonymous type names are not portable.** Both producers synthesise
  `unnamed_<hex>` names, from different hash inputs, so *not one* anonymous
  name matches literally -- 2,692 on each side, zero overlap. Counting names
  reports 77.2% type coverage where structural matching reports 98.7%. Worse,
  `isf_agreement` excludes such fields from `offset_matches`, so a pure naming
  difference actively *depresses* its `strict_recall`.
* **Anonymous field names are not portable either**, and the indices denote
  different members (`unnamed_field_a` versus `unnamed_field_17`). Comparing
  them by name manufactures offset mismatches that do not exist.
* **Base-type spellings differ.** `long` versus `long int`, `short` versus
  `short int`. Identical `(size, signed, kind)`, different key.
* **Typedef spellings differ.** `atomic64_t` versus `atomic_long_t`, `guid_t`
  versus `efi_guid_t`: byte-identical definitions under two names.
* **Array shapes differ.** DWARF emits `[2][4] u64`, BTF emits the flattened
  `[8] u64`. Same bytes, different descriptor tree.
* **Enum constants differ in signedness, not in value.** `-128` versus
  `18446744073709551488` is the same bit pattern at the enum's own width.
* **Symbol counts are a units error, not a coverage gap.** A raw recall figure
  of 44.8% decomposes into ~61% classes an in-memory symbol table cannot carry
  by construction, ~38% deliberately filtered padding stubs, and ~0.3% pure
  spelling -- the reference's bare `__key` against the candidate's `__key.0`.

So this module never emits a single headline number. It emits a
*decomposition*: for every difference, the mechanism that produced it. A
comparison whose disagreements are all `anonymous_naming` is a comparison of
two profiles that agree. And a difference the comparison cannot adjudicate is
reported as `unresolved_anonymous`, never as a disagreement -- blaming the
profiles for a limitation of the matcher is how a comparison tool earns a
reputation for crying wolf.

Roles are explicit. The first path is the **candidate** (the profile under
evaluation) and the second is the **reference** (what it is measured against).
Recall and precision are different questions and the report names which is
which; passing the arguments the other way round is a different, equally valid
comparison, not a mistake.

`SYMBOL_BUCKETS` is deliberately NOT derived from
`pakunoda.scanners.kallsyms_scanner._JUNK_SYMBOL_RE`, and the two overlap on
``^\\.L``, ``^\\.E_``, ``^__pfx_``, ``^__cfi_``, ``^[0-9]+$`` and ``^.?$``.
They answer different questions: the scanner decides what Pakunoda *emits*, and
is Pakunoda's emission policy; this table explains why *any* reference profile
holds a name *any* candidate lacks, and must stay producer-neutral -- it also
carries `__crc_`, `__kstrtab_`, `__UNIQUE_ID` and `__exitcall`, which the
scanner has no reason to name. Converging them would make one of the two wrong.
The coupling runs one way and is worth knowing: anything the scanner filters is
by construction a reference-only name here, so a rule added there needs a
bucket here or its names land in `other` and render as a real absence.

Reuse: flattening comes from `pakunoda.core.isf_flatten` (which mirrors
Volatility's `Version8Format._reduce_fields`), overlaid with authoritative
offsets from a real Volatility profile when `experiments/isf_flatten.py` can
import the fork. The descriptor grammar comes from
`pakunoda.core.isf_descriptors`, dangling-reference detection and the void
descriptor from `pakunoda.generators.isf_validator` and
`pakunoda.core.vol3_contract`, and the banner parser plus the critical-struct
set from `experiments/isf_agreement.py` -- restating any of them here is how
two definitions of the same thing come to disagree.

Known, deliberately not fixed here (each would mean editing tracked code that
other modules and the paper pipeline depend on):

* Each profile's JSON is parsed twice -- once by `load_isf`, once inside
  Volatility's `IntermediateSymbolTable`, which hard-codes its own read and
  accepts no pre-parsed object. ~18% of wall time. Reaching past that public
  API to save it would cost the guarantee that the flattening cannot drift
  from Volatility's own.
* `_flattening_source` reads `_FlatteningSource._vol3` because the class
  exposes no public accessor for it.
* `load_isf` is the sixth in-tree spelling of an ``.xz``-aware JSON read; the
  natural home is `experiments/_shared.py`.

Usage::

    python3 experiments/isf_compare.py CANDIDATE.json REFERENCE.json
    python3 experiments/isf_compare.py cand.json ref.json --output-dir /tmp/out
    python3 experiments/isf_compare.py cand.json ref.json --brief
    python3 experiments/isf_compare.py cand.json ref.json --fail-under-critical 1.0

Exit codes: ``0`` comparison completed (and any gates passed), ``1`` a
``--fail-under-*`` gate failed, ``2`` the inputs could not be compared.
"""

from __future__ import annotations

import argparse
import json
import lzma
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from dataclasses import field as dataclass_field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from _shared import get_isf_section, git_commit, ratio, sha256_file, utc_timestamp

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from isf_agreement import (  # noqa: E402
    CRITICAL_STRUCT_CRITERION,
    FORENSICALLY_TRAVERSED_STRUCTS,
    _banner_release,
    _FlatteningSource,
)

from pakunoda.core.constants import PAKUNODA_PROVENANCE_KEY, PROFILE_MODE_KEY  # noqa: E402
from pakunoda.core.isf_descriptors import DESCRIPTOR_SECTIONS  # noqa: E402
from pakunoda.core.vol3_contract import VOID_TYPE  # noqa: E402
from pakunoda.generators.isf_validator import dangling_type_references  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence

#: Where the JSON artifact lands unless ``--output-dir`` says otherwise. A
#: fresh directory, so this never collides with `isf_agreement_results/`.
DEFAULT_OUTPUT_DIR = Path("experiments/isf_compare_results")

#: A synthesised name for a type the source language left anonymous. Both
#: dwarf2json and Pakunoda use this shape; the hex payload is a hash over
#: different inputs, so the names never match across producers and must be
#: reconciled structurally instead.
ANON_TYPE_RE = re.compile(r"^unnamed_[0-9A-Fa-f]{4,}$")

#: A synthesised member name inside a hoisted anonymous aggregate. dwarf2json
#: numbers these in hex and Pakunoda in decimal, from different bases, so the
#: index is meaningless across producers -- match on offset instead.
ANON_FIELD_RE = re.compile(r"^unnamed_field_[0-9A-Fa-f]+$")

#: An ARM/assembler mapping symbol (``$a``, ``$d``, ``$x``).
DOLLAR_LOCAL_RE = re.compile(r"^\$[a-z]$")

#: A name that is only digits, which the kernel's own symbol filter drops.
NUMERIC_NAME_RE = re.compile(r"^[0-9]+$")

#: Which descriptor kinds name an aggregate rather than terminating. Derived
#: from the grammar module so this cannot drift from what the emitter writes
#: and the validator checks; note the ISF grammar has no ``class`` kind, so one
#: appearing would surface as ``opaque`` rather than be silently read as a
#: struct.
AGGREGATE_KINDS = frozenset(DESCRIPTOR_SECTIONS) - {"base"}

#: How deep `canonical_shape` walks before it elides. Descriptors are cyclic
#: through pointers, so the walk needs a cap rather than a visited-set: two
#: profiles must elide at the *same* depth for their shapes to compare equal.
#: Deliberately not `isf_descriptors.MAX_RESOLVE_DEPTH`, which bounds a
#: reference walk rather than a cross-profile equality.
MAX_SHAPE_DEPTH = 12

#: How many refinement rounds `match_anonymous_types` runs. Each round can only
#: pair fingerprints that are unique on both sides, and a pairing makes further
#: fingerprints more discriminating, so the process converges. The Debian 6.12
#: pair converges in four; six is headroom, not a target.
MAX_ANON_ROUNDS = 6

#: How many items of a long list survive into the result object, and how many
#: of those the text report prints. Named once because the same list was
#: previously capped at three different values in three places.
MAX_LISTED = 50
MAX_PRINTED = 25
MAX_SAMPLES = 10
MAX_ONLY_LISTED = 200

#: The two verdict classes a `Rung` can carry. ``RECONCILED`` means the rung
#: explains the difference away; ``UNDECIDED`` means it establishes only that
#: no disagreement was demonstrated.
RECONCILED = "reconciled"
UNDECIDED = "undecided"


@dataclass(frozen=True)
class Rung:
    """One step of the relaxation ladder `classify_type_agreement` walks.

    The flags are cumulative down the table, and each rung's ``label`` names
    the mechanism that absorbed the difference. Keeping them in a dataclass
    rather than a positional tuple is what stops a mistyped column from
    silently duplicating a neighbouring rung.
    """

    label: str
    sign_blind: bool
    resolve_anon: bool
    flatten_arrays: bool
    use_typedef: bool
    verdict: str

    @property
    def context_key(self) -> tuple[bool, bool, bool]:
        """Which prebuilt context pair this rung needs."""
        return (self.sign_blind, self.resolve_anon, self.verdict == UNDECIDED)


#: The ladder, weakest equality last. The final rung treats every *unpaired*
#: anonymous name as a wildcard, which cannot demonstrate agreement -- hence
#: its ``UNDECIDED`` verdict. It is a row of this table rather than a
#: hand-written special case so that the renderer can derive the undecided
#: label set instead of hardcoding the string.
SHAPE_RUNGS: tuple[Rung, ...] = (
    Rung("base_alias", False, False, False, False, RECONCILED),
    Rung("base_signedness", True, False, False, False, RECONCILED),
    Rung("anonymous_naming", True, True, False, False, RECONCILED),
    Rung("array_shape", True, True, True, False, RECONCILED),
    Rung("typedef_alias", True, True, True, True, RECONCILED),
    Rung("unresolved_anonymous", True, True, True, True, UNDECIDED),
)

#: Labels that mean "not adjudicated", derived so the renderer and the ladder
#: cannot disagree about which those are.
UNDECIDED_LABELS = frozenset(rung.label for rung in SHAPE_RUNGS if rung.verdict == UNDECIDED)

#: What a reference-only symbol's bucket says about whether the candidate could
#: ever have held it.
UNREACHABLE = "unreachable"
COSMETIC = "cosmetic"
ABSENCE = "absence"


@dataclass(frozen=True)
class SymbolBucket:
    """One rule explaining why the reference holds a name the candidate lacks.

    ``reachability`` travels with the rule rather than in a separate tuple of
    label strings, so a bucket cannot be added without declaring whether it
    counts against the candidate.
    """

    label: str
    reachability: str
    matches: Callable[[str, Mapping[str, Any], set[str]], bool]


def _has_no_address(_name: str, entry: Mapping[str, Any], _stems: set[str]) -> bool:
    """True for a debug-info entry with no runtime location at all."""
    address = entry.get("address")
    return not isinstance(address, int) or address == 0


def _prefixed(*prefixes: str) -> Callable[[str, Mapping[str, Any], set[str]], bool]:
    """A rule matching any of the given name prefixes."""

    def rule(name: str, _entry: Mapping[str, Any], _stems: set[str]) -> bool:
        return name.startswith(prefixes)

    return rule


def _is_assembler_local(name: str, _entry: Mapping[str, Any], _stems: set[str]) -> bool:
    """Local labels and mapping symbols the kernel's own filter drops."""
    if name.startswith((".L", ".E_")):
        return True
    if DOLLAR_LOCAL_RE.match(name) or NUMERIC_NAME_RE.match(name):
        return True
    return len(name) <= 1


def _is_ghost_stem(name: str, _entry: Mapping[str, Any], stems: set[str]) -> bool:
    """The reference's source spelling of a static the candidate holds as ``name.N``."""
    return name in stems


#: Tested in order; a name is attributed to the first rule that claims it, and
#: the earlier rules are the more specific mechanisms. See the module docstring
#: for why this is deliberately not derived from the scanner's own filter.
SYMBOL_BUCKETS: tuple[SymbolBucket, ...] = (
    SymbolBucket("no_address", UNREACHABLE, _has_no_address),
    SymbolBucket("pfx_padding", UNREACHABLE, _prefixed("__pfx_")),
    SymbolBucket("cfi_stub", UNREACHABLE, _prefixed("__cfi_")),
    SymbolBucket(
        "export_bookkeeping", UNREACHABLE, _prefixed("__crc_", "__kstrtab_", "__kstrtabns_")
    ),
    SymbolBucket("unique_id", UNREACHABLE, _prefixed("__UNIQUE_ID")),
    SymbolBucket("assembler_local", UNREACHABLE, _is_assembler_local),
    SymbolBucket("discarded_section", UNREACHABLE, _prefixed("__exitcall")),
    SymbolBucket("ghost_stem", COSMETIC, _is_ghost_stem),
    SymbolBucket("other", ABSENCE, lambda *_: True),
)

#: Derived views, so a bucket's reachability is never classified in two places.
UNREACHABLE_BUCKETS = tuple(b.label for b in SYMBOL_BUCKETS if b.reachability == UNREACHABLE)
COSMETIC_BUCKETS = tuple(b.label for b in SYMBOL_BUCKETS if b.reachability == COSMETIC)
EXCUSED_BUCKETS = frozenset(UNREACHABLE_BUCKETS) | frozenset(COSMETIC_BUCKETS)


# --------------------------------------------------------------------------
# Value objects
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ProfileFacts:
    """What a profile says about itself, before anything is compared."""

    path: str
    sha256: str
    producer: str | None
    profile_mode: str | None
    banner_release: str | None
    base_types: int
    user_types: int
    enums: int
    symbols: int
    real_definitions: int
    hollow_definitions: int
    dangling_total: int
    #: The authored/inherited split is decided from Pakunoda's own
    #: `profile_mode` key, so it is meaningful only for a profile carrying one.
    #: Left `None` otherwise rather than printed as a symmetric column, which
    #: would read as a comparable measurement and is not one.
    dangling_authored: int | None
    dangling_inherited: int | None


@dataclass(frozen=True)
class BaseTypeParity:
    """Base types are few and load-bearing, so every disagreement is listed."""

    shared: int
    only_candidate: tuple[str, ...]
    only_reference: tuple[str, ...]
    disagreements: tuple[tuple[str, str, Any, Any], ...]
    unreferenced_candidate_extras: tuple[str, ...]


@dataclass(frozen=True)
class TypeParity:
    """Named types by name, anonymous types by structure, contents by mechanism."""

    named_shared: int
    named_only_candidate: tuple[str, ...]
    named_only_reference: tuple[str, ...]
    anonymous_candidate: int
    anonymous_reference: int
    anonymous_matched: int
    size_matches: int
    size_total: int
    size_mismatches: tuple[tuple[str, int, int], ...]
    fieldset_matches: int
    offset_matches: int
    offset_total: int
    subtree_classes: dict[str, int]
    subtree_mismatches: tuple[tuple[str, str, str, str], ...]
    bitfield_matches: int
    bitfield_total: int

    @property
    def undecided(self) -> int:
        """Fields the ladder could not adjudicate either way."""
        return sum(self.subtree_classes.get(label, 0) for label in UNDECIDED_LABELS)

    @property
    def type_mismatches(self) -> int:
        """Fields the two profiles genuinely describe differently."""
        return self.subtree_classes.get("mismatch", 0)


@dataclass(frozen=True)
class EnumParity:
    """Enum agreement, with signedness treated as representation, not value."""

    named_shared: int
    named_only_candidate: tuple[str, ...]
    named_only_reference: tuple[str, ...]
    anonymous_matched: int
    size_matches: int
    base_matches: int
    exact_matches: int
    bitpattern_matches: int
    disagreements: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class SymbolParity:
    """Symbol agreement, with the difference decomposed by mechanism."""

    shared: int
    only_candidate: tuple[str, ...]
    only_reference_total: int
    buckets: dict[str, int]
    bucket_samples: dict[str, tuple[str, ...]]
    address_matches: int
    modal_delta: int
    modal_delta_matches: int
    delta_histogram: dict[str, int]
    address_outliers: tuple[tuple[str, int, int], ...]
    candidate_typed: int
    reference_typed: int
    shared_reference_typed: int
    shared_candidate_typed: int
    type_recall_matches: int
    type_precision_matches: int
    fabricated_types: int
    reachable_reference: int


@dataclass(frozen=True)
class CriticalParity:
    """The types a Volatility Linux plugin must get right, reported one by one."""

    criterion: str
    rows: tuple[tuple[str, int | None, int | None, int, int], ...]
    perfect: int
    total: int


@dataclass(frozen=True)
class ComparisonReport:
    """Everything the comparison established, plus how it was established."""

    candidate: ProfileFacts
    reference: ProfileFacts
    same_kernel: bool | None
    flattening_source: str
    base_types: BaseTypeParity
    types: TypeParity
    enums: EnumParity
    symbols: SymbolParity
    critical: CriticalParity


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------


def load_isf(path: Path) -> dict[str, Any]:
    """Read an ISF profile, transparently handling ``.xz`` compression."""
    if path.suffix == ".xz":
        with lzma.open(path, "rt", encoding="utf-8") as handle:
            loaded = json.load(handle)
    else:
        with path.open(encoding="utf-8") as handle:
            loaded = json.load(handle)
    if not isinstance(loaded, dict):
        raise ValueError(f"{path}: ISF root is {type(loaded).__name__}, expected object")
    return loaded


def _producer(isf: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """Return ``(producer name, profile mode)`` from the metadata block.

    Pakunoda writes a Volatility compatibility identity into the outer
    ``producer.name`` slot and keeps its real provenance nested under
    `PAKUNODA_PROVENANCE_KEY`, so the nested name wins and the outer one is the
    fallback -- the same precedence every other reader in the repo uses.
    """
    metadata = isf.get("metadata")
    producer = metadata.get("producer") if isinstance(metadata, dict) else None
    if not isinstance(producer, dict):
        return None, None
    nested = producer.get(PAKUNODA_PROVENANCE_KEY)
    nested = nested if isinstance(nested, dict) else {}
    name = nested.get("name") or producer.get("name")
    mode = nested.get(PROFILE_MODE_KEY)
    return (name if isinstance(name, str) else None, mode if isinstance(mode, str) else None)


def is_hollow(definition: Mapping[str, Any]) -> bool:
    """A tombstone: declared so references resolve, but carrying no layout."""
    return not definition.get("fields") and not definition.get("size")


def profile_facts(path: Path, isf: dict[str, Any]) -> ProfileFacts:
    """Summarise one profile without reference to the other."""
    user_types = get_isf_section(isf, "user_types")
    hollow = sum(1 for d in user_types.values() if isinstance(d, dict) and is_hollow(d))
    producer, mode = _producer(isf)
    dangling = dangling_type_references(isf)
    attributed = mode is not None
    return ProfileFacts(
        path=str(path),
        sha256=sha256_file(path),
        producer=producer,
        profile_mode=mode,
        banner_release=_banner_release(isf),
        base_types=len(get_isf_section(isf, "base_types")),
        user_types=len(user_types),
        enums=len(get_isf_section(isf, "enums")),
        symbols=len(get_isf_section(isf, "symbols")),
        real_definitions=len(user_types) - hollow,
        hollow_definitions=hollow,
        dangling_total=len(dangling.authored) + len(dangling.inherited),
        dangling_authored=len(dangling.authored) if attributed else None,
        dangling_inherited=len(dangling.inherited) if attributed else None,
    )


# --------------------------------------------------------------------------
# Canonical shapes
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ShapeContext:
    """Everything `canonical_shape` needs to canonicalise one profile's names."""

    base_signatures: dict[str, tuple[Any, ...]]
    anon_classes: dict[str, str]
    #: The profile's own ``user_types``, needed only by the ``typedef_alias``
    #: rung, which asks whether two differently-named aggregates have
    #: structurally identical definitions.
    definitions: Mapping[str, Any]
    #: What an anonymous name that `match_anonymous_types` could not pair
    #: reduces to. False keeps its own name, so two unpaired anonymous types
    #: never compare equal -- the right answer when *reporting* whether two
    #: profiles agree. True collapses them to one placeholder, which is the
    #: right answer while *fingerprinting* during matching, where "not yet
    #: resolved" must not be read as "different". Using the reporting policy
    #: during matching starves the refinement; using the matching policy while
    #: reporting claims agreements that were never established.
    anon_wildcard: bool = False
    #: Memo for `_typedef_class`. Non-constructor so every context necessarily
    #: gets a fresh one: a definition's fingerprint depends on how its
    #: anonymous members resolve, so a memo shared across two anon policies
    #: would leak one rung's answer into another's.
    typedef_memo: dict[str, Any] = dataclass_field(
        default_factory=dict, compare=False, repr=False, init=False
    )


def base_signatures(
    base_types: Mapping[str, Any], *, sign_blind: bool
) -> dict[str, tuple[Any, ...]]:
    """Map each base-type spelling to its structural signature.

    Deriving the signature from the profile's own ``base_types`` is what makes
    `long` and `long int` compare equal without a hand-written alias list that
    would rot. ``sign_blind`` additionally absorbs the ``signed`` flag, which
    the two producers disagree about for `char`, `_Bool`, `float` and `double`
    -- a base-type-level disagreement that should be reported once, not once
    per referencing field.
    """
    signatures: dict[str, tuple[Any, ...]] = {}
    for name, definition in base_types.items():
        if not isinstance(definition, dict):
            continue
        parts: tuple[Any, ...] = (definition.get("size"), definition.get("kind"))
        if not sign_blind:
            parts = (*parts, definition.get("signed"))
        signatures[name] = parts
    return signatures


def canonical_member_name(name: str) -> str:
    """Collapse synthesised member names, which are not portable across producers."""
    return "<anon-field>" if ANON_FIELD_RE.match(name) else name


def is_anonymous_type(name: str) -> bool:
    """True for a name the producer synthesised rather than read from source."""
    return bool(ANON_TYPE_RE.match(name))


def _flatten_array(node: Mapping[str, Any]) -> tuple[int, Any]:
    """Collapse a nested array chain to a single ``(count, element)`` pair."""
    count = 1
    inner: Any = node
    while isinstance(inner, dict) and inner.get("kind") == "array":
        raw = inner.get("count")
        count *= int(raw) if isinstance(raw, int) else 0
        inner = inner.get("subtype")
    return count, inner


def canonical_shape(
    node: Any,
    ctx: ShapeContext,
    *,
    flatten_arrays: bool = False,
    use_typedef: bool = False,
    depth: int = MAX_SHAPE_DEPTH,
) -> tuple[Any, ...]:
    """Reduce an ISF type descriptor to a hashable canonical form.

    The grammar followed is the one `pakunoda.core.isf_descriptors` documents:
    the naming kinds terminate, ``pointer``/``array`` delegate via ``subtype``,
    ``bitfield`` delegates via ``type``, ``function`` is terminal. Unknown
    kinds degrade to an opaque marker rather than raising, so a future ISF
    revision reads as "not compared" instead of as a false difference.
    """
    if not isinstance(node, dict):
        return ("absent",)
    kind = node.get("kind")
    if depth <= 0:
        return ("elided", kind)
    if kind == "array":
        return _array_shape(
            node, ctx, flatten_arrays=flatten_arrays, use_typedef=use_typedef, depth=depth
        )
    if kind == "pointer":
        inner = canonical_shape(
            node.get("subtype"),
            ctx,
            flatten_arrays=flatten_arrays,
            use_typedef=use_typedef,
            depth=depth - 1,
        )
        return ("pointer", inner)
    if kind == "bitfield":
        inner = canonical_shape(
            node.get("type"),
            ctx,
            flatten_arrays=flatten_arrays,
            use_typedef=use_typedef,
            depth=depth - 1,
        )
        return ("bitfield", node.get("bit_length"), inner)
    if kind == "base":
        name = node.get("name")
        return ("base", ctx.base_signatures.get(name, name) if isinstance(name, str) else None)
    if kind in AGGREGATE_KINDS:
        return (kind, _resolve_aggregate_name(node.get("name"), ctx, use_typedef=use_typedef))
    if kind == "function":
        return ("function",)
    return ("opaque", kind)


def _array_shape(
    node: Mapping[str, Any],
    ctx: ShapeContext,
    *,
    flatten_arrays: bool,
    use_typedef: bool,
    depth: int,
) -> tuple[Any, ...]:
    """Shape an array, optionally collapsing nested dimensions into one count."""
    if flatten_arrays:
        count, element = _flatten_array(node)
        inner = canonical_shape(
            element, ctx, flatten_arrays=True, use_typedef=use_typedef, depth=depth - 1
        )
        return ("array", count, inner)
    inner = canonical_shape(
        node.get("subtype"), ctx, flatten_arrays=False, use_typedef=use_typedef, depth=depth - 1
    )
    return ("array", node.get("count"), inner)


def _resolve_aggregate_name(name: Any, ctx: ShapeContext, *, use_typedef: bool) -> Any:
    """Map an aggregate name to the class that makes it comparable across profiles.

    Anonymous names are replaced by the cross-profile class `match_anonymous_types`
    assigned. Under ``use_typedef`` a *named* aggregate is additionally replaced by
    its definition's structural fingerprint, so `atomic64_t` and `atomic_long_t`
    -- byte-identical definitions under two spellings -- compare equal.
    """
    if not isinstance(name, str):
        return name
    if is_anonymous_type(name):
        fallback = "<anon-unresolved>" if ctx.anon_wildcard else name
        return ctx.anon_classes.get(name, fallback)
    return _typedef_class(name, ctx) if use_typedef else name


def _typedef_class(name: str, ctx: ShapeContext) -> Any:
    """The structural fingerprint of a named aggregate's definition, memoised."""
    if name not in ctx.typedef_memo:
        definition = ctx.definitions.get(name)
        ctx.typedef_memo[name] = (
            definition_fingerprint(definition, ctx) if isinstance(definition, dict) else name
        )
    return ctx.typedef_memo[name]


# --------------------------------------------------------------------------
# Anonymous type reconciliation
# --------------------------------------------------------------------------


def definition_fingerprint(definition: Mapping[str, Any], ctx: ShapeContext) -> tuple[Any, ...]:
    """A structural fingerprint of a type definition, ignoring its name.

    Members are keyed by offset and by name only where the name is real, so two
    producers that number their synthesised members differently still agree.
    """
    fields = definition.get("fields")
    members: list[tuple[int, str, tuple[Any, ...]]] = []
    if isinstance(fields, dict):
        for name, member in fields.items():
            if not isinstance(member, dict) or not isinstance(name, str):
                continue
            offset = member.get("offset")
            shape = canonical_shape(member.get("type"), ctx, flatten_arrays=True)
            members.append(
                (offset if isinstance(offset, int) else 0, canonical_member_name(name), shape)
            )
    return (definition.get("kind"), definition.get("size"), tuple(sorted(members)))


def match_anonymous_types(
    candidate: Mapping[str, Any],
    reference: Mapping[str, Any],
    cand_ctx: ShapeContext,
    ref_ctx: ShapeContext,
) -> tuple[dict[str, str], dict[str, str]]:
    """Pair anonymous types across profiles by iterated structural refinement.

    Round zero fingerprints every unmatched anonymous type with its references
    to other anonymous types left unresolved. Any fingerprint that is unique on
    *both* sides identifies a pair unambiguously; pairing it makes the next
    round's fingerprints more discriminating, because references to it now
    resolve. Refinement runs to convergence before ties are considered.

    Once no unique pair remains, one tie-breaking pass pairs equal-sized groups
    positionally. That is sound rather than a guess: the members of a group are
    by construction structurally indistinguishable at the current refinement,
    so any bijection between two equal-sized groups is as correct as any other.
    Groups of unequal size are never paired, and an anonymous type that stays
    unmatched is reported as unmatched rather than assumed away.

    Returns one class map per profile, both keyed by that profile's own names
    and valued with a shared class identifier.
    """
    cand_names = {n for n in candidate if is_anonymous_type(n)}
    ref_names = {n for n in reference if is_anonymous_type(n)}
    cand_classes: dict[str, str] = {}
    ref_classes: dict[str, str] = {}
    # The working contexts must hold the *live* class dicts, so that a pairing
    # made this round is visible to next round's fingerprints. Handing the
    # refinement a snapshot is what makes it not refine at all.
    working_cand = ShapeContext(cand_ctx.base_signatures, cand_classes, candidate, True)
    working_ref = ShapeContext(ref_ctx.base_signatures, ref_classes, reference, True)
    tie_break_spent = False
    for _ in range(MAX_ANON_ROUNDS):
        pending_cand = cand_names - cand_classes.keys()
        pending_ref = ref_names - ref_classes.keys()
        if not pending_cand or not pending_ref:
            break
        cand_groups = _group_by_fingerprint(candidate, pending_cand, working_cand)
        ref_groups = _group_by_fingerprint(reference, pending_ref, working_ref)
        paired = _pair_groups(cand_groups, ref_groups, cand_classes, ref_classes, ties=False)
        if not paired:
            if tie_break_spent:
                break
            tie_break_spent = True
            paired = _pair_groups(cand_groups, ref_groups, cand_classes, ref_classes, ties=True)
            if not paired:
                break
    return cand_classes, ref_classes


def _group_by_fingerprint(
    types: Mapping[str, Any],
    names: Iterable[str],
    ctx: ShapeContext,
) -> dict[tuple[Any, ...], list[str]]:
    """Bucket the named type definitions by their structural fingerprint."""
    groups: dict[tuple[Any, ...], list[str]] = defaultdict(list)
    for name in names:
        definition = types.get(name)
        if isinstance(definition, dict):
            groups[definition_fingerprint(definition, ctx)].append(name)
    return groups


def _pair_groups(
    cand_groups: Mapping[tuple[Any, ...], list[str]],
    ref_groups: Mapping[tuple[Any, ...], list[str]],
    cand_classes: dict[str, str],
    ref_classes: dict[str, str],
    *,
    ties: bool,
) -> int:
    """Pair fingerprint groups across the two profiles.

    With ``ties`` false only groups holding exactly one type on each side are
    paired -- an unambiguous identification. With ``ties`` true, any two groups
    of equal size are zipped in sorted order. Iteration is ordered by each
    group's smallest member name, which is unique across groups and cheaper to
    compare than the fingerprint itself, so class numbering is reproducible.
    """
    paired = 0
    for fingerprint, cand_names in sorted(cand_groups.items(), key=lambda item: min(item[1])):
        ref_names = ref_groups.get(fingerprint)
        if not ref_names or len(cand_names) != len(ref_names):
            continue
        if not ties and len(cand_names) != 1:
            continue
        for cand_name, ref_name in zip(sorted(cand_names), sorted(ref_names), strict=True):
            class_id = f"<anon:{len(cand_classes)}>"
            cand_classes[cand_name] = class_id
            ref_classes[ref_name] = class_id
            paired += 1
    return paired


# --------------------------------------------------------------------------
# The relaxation ladder
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class RungContexts:
    """The context pairs the ladder selects between, built once per comparison."""

    pairs: dict[tuple[bool, bool, bool], tuple[ShapeContext, ShapeContext]]
    anon_matched: int

    def for_rung(self, rung: Rung) -> tuple[ShapeContext, ShapeContext]:
        """The context pair one rung's combination of relaxations needs."""
        return self.pairs[rung.context_key]


def classify_type_agreement(cand_node: Any, ref_node: Any, rungs: RungContexts) -> str:
    """Name the weakest relaxation under which two descriptors agree.

    Returns ``exact`` when the raw JSON is equal, otherwise the label of the
    first rung in `SHAPE_RUNGS` that reconciles them, otherwise ``mismatch``.
    The label is the finding: a field classified ``anonymous_naming`` is a
    field the two profiles agree about, one classified ``unresolved_anonymous``
    is one the comparison could not adjudicate, and only ``mismatch`` is a
    disagreement.
    """
    if cand_node == ref_node:
        return "exact"
    for rung in SHAPE_RUNGS:
        left, right = rungs.for_rung(rung)
        cand_shape = canonical_shape(
            cand_node, left, flatten_arrays=rung.flatten_arrays, use_typedef=rung.use_typedef
        )
        ref_shape = canonical_shape(
            ref_node, right, flatten_arrays=rung.flatten_arrays, use_typedef=rung.use_typedef
        )
        if cand_shape == ref_shape:
            return rung.label
    return "mismatch"


# --------------------------------------------------------------------------
# Type comparison
# --------------------------------------------------------------------------


def compare_user_types(
    cand_types: dict[str, Any],
    ref_types: dict[str, Any],
    cand_fields: _FlatteningSource,
    ref_fields: _FlatteningSource,
    rungs: RungContexts,
) -> TypeParity:
    """Compare every type present in both profiles, field by field."""
    cand_named = {n for n in cand_types if not is_anonymous_type(n)}
    ref_named = {n for n in ref_types if not is_anonymous_type(n)}
    shared = sorted(cand_named & ref_named)
    acc = _TypeAccumulator()
    for name in shared:
        acc.add_struct(name, cand_types, ref_types, cand_fields, ref_fields, rungs)
    return acc.finish(
        named_shared=len(shared),
        named_only_candidate=tuple(sorted(cand_named - ref_named)),
        named_only_reference=tuple(sorted(ref_named - cand_named)),
        anonymous_candidate=len(cand_types) - len(cand_named),
        anonymous_reference=len(ref_types) - len(ref_named),
        anonymous_matched=rungs.anon_matched,
    )


class _TypeAccumulator:
    """Running totals for `compare_user_types`, kept out of the loop body."""

    def __init__(self) -> None:
        self.size_matches = 0
        self.size_total = 0
        self.size_mismatches: list[tuple[str, int, int]] = []
        self.fieldset_matches = 0
        self.offset_matches = 0
        self.offset_total = 0
        self.classes: Counter[str] = Counter()
        self.mismatches: list[tuple[str, str, str, str]] = []
        self.bitfield_matches = 0
        self.bitfield_total = 0

    def add_struct(
        self,
        name: str,
        cand_types: dict[str, Any],
        ref_types: dict[str, Any],
        cand_fields: _FlatteningSource,
        ref_fields: _FlatteningSource,
        rungs: RungContexts,
    ) -> None:
        """Fold one shared struct's size, field set and field types into the totals."""
        self._add_size(name, cand_types.get(name), ref_types.get(name))
        left = cand_fields.fields(cand_types, name)
        right = ref_fields.fields(ref_types, name)
        if left.keys() == right.keys():
            self.fieldset_matches += 1
        for field_name in sorted(left.keys() & right.keys()):
            self._add_field(name, field_name, left[field_name], right[field_name], rungs)

    def _add_size(self, name: str, cand: Any, ref: Any) -> None:
        """Record whether the two definitions agree on the struct's byte size."""
        if not isinstance(cand, dict) or not isinstance(ref, dict):
            return
        self.size_total += 1
        cand_size, ref_size = cand.get("size"), ref.get("size")
        if cand_size == ref_size:
            self.size_matches += 1
        elif isinstance(cand_size, int) and isinstance(ref_size, int):
            self.size_mismatches.append((name, cand_size, ref_size))

    def _add_field(
        self,
        struct: str,
        field_name: str,
        cand: Mapping[str, Any],
        ref: Mapping[str, Any],
        rungs: RungContexts,
    ) -> None:
        """Record one shared field's offset agreement and type classification."""
        self.offset_total += 1
        if cand.get("offset") == ref.get("offset"):
            self.offset_matches += 1
        verdict = classify_type_agreement(cand.get("type"), ref.get("type"), rungs)
        self.classes[verdict] += 1
        if verdict == "mismatch" and len(self.mismatches) < MAX_LISTED:
            self.mismatches.append(
                (struct, field_name, _render(cand.get("type")), _render(ref.get("type")))
            )
        self._add_bitfield(cand, ref)

    def _add_bitfield(self, cand: Mapping[str, Any], ref: Mapping[str, Any]) -> None:
        """Compare bit position and width where both sides call the field a bitfield."""
        cand_bits = _bitfield_of(cand)
        ref_bits = _bitfield_of(ref)
        if cand_bits is None or ref_bits is None:
            return
        self.bitfield_total += 1
        if cand_bits == ref_bits:
            self.bitfield_matches += 1

    def finish(
        self,
        *,
        named_shared: int,
        named_only_candidate: tuple[str, ...],
        named_only_reference: tuple[str, ...],
        anonymous_candidate: int,
        anonymous_reference: int,
        anonymous_matched: int,
    ) -> TypeParity:
        """Freeze the accumulated totals into the immutable result."""
        return TypeParity(
            named_shared=named_shared,
            named_only_candidate=named_only_candidate,
            named_only_reference=named_only_reference,
            anonymous_candidate=anonymous_candidate,
            anonymous_reference=anonymous_reference,
            anonymous_matched=anonymous_matched,
            size_matches=self.size_matches,
            size_total=self.size_total,
            size_mismatches=tuple(self.size_mismatches[:MAX_LISTED]),
            fieldset_matches=self.fieldset_matches,
            offset_matches=self.offset_matches,
            offset_total=self.offset_total,
            subtree_classes=dict(sorted(self.classes.items())),
            subtree_mismatches=tuple(self.mismatches),
            bitfield_matches=self.bitfield_matches,
            bitfield_total=self.bitfield_total,
        )


def _bitfield_of(member: Mapping[str, Any]) -> tuple[Any, Any] | None:
    """Return ``(bit_position, bit_length)`` if this member is a bitfield."""
    node = member.get("type")
    if isinstance(node, dict) and node.get("kind") == "bitfield":
        return (node.get("bit_position"), node.get("bit_length"))
    if "bit_position" in member or "bit_length" in member:
        return (member.get("bit_position"), member.get("bit_length"))
    return None


def _render(node: Any) -> str:
    """A short human rendering of a descriptor, for mismatch listings."""
    if not isinstance(node, dict):
        return repr(node)
    kind = node.get("kind")
    if kind in AGGREGATE_KINDS or kind == "base":
        return f"{kind} {node.get('name')}"
    if kind == "pointer":
        return f"*{_render(node.get('subtype'))}"
    if kind == "array":
        return f"[{node.get('count')}]{_render(node.get('subtype'))}"
    if kind == "bitfield":
        return f"bitfield({node.get('bit_length')}) {_render(node.get('type'))}"
    return str(kind)


# --------------------------------------------------------------------------
# Base types and enums
# --------------------------------------------------------------------------


def compare_base_types(
    candidate: Mapping[str, Any],
    reference: Mapping[str, Any],
    referenced: set[str],
) -> BaseTypeParity:
    """Diff the base types field by field, and flag candidate extras nothing uses."""
    shared = sorted(candidate.keys() & reference.keys())
    disagreements: list[tuple[str, str, Any, Any]] = []
    for name in shared:
        cand, ref = candidate[name], reference[name]
        if not isinstance(cand, dict) or not isinstance(ref, dict):
            continue
        for key in sorted(cand.keys() | ref.keys()):
            if cand.get(key) != ref.get(key):
                disagreements.append((name, key, cand.get(key), ref.get(key)))
    extras = tuple(sorted(candidate.keys() - reference.keys()))
    return BaseTypeParity(
        shared=len(shared),
        only_candidate=extras,
        only_reference=tuple(sorted(reference.keys() - candidate.keys())),
        disagreements=tuple(disagreements),
        unreferenced_candidate_extras=tuple(n for n in extras if n not in referenced),
    )


def collect_referenced_base_names(isf: Mapping[str, Any]) -> set[str]:
    """Every base-type name any descriptor in the profile actually refers to."""
    found: set[str] = set()
    for section in ("user_types", "symbols", "enums"):
        for entry in get_isf_section(dict(isf), section).values():
            if isinstance(entry, dict):
                _walk_base_names(entry, found)
    return found


def _walk_base_names(node: Any, found: set[str], depth: int = MAX_SHAPE_DEPTH) -> None:
    """Recursively collect ``kind: base`` names, and enum ``base`` spellings."""
    if depth <= 0 or not isinstance(node, dict):
        return
    if node.get("kind") == "base" and isinstance(node.get("name"), str):
        found.add(node["name"])
    if isinstance(node.get("base"), str):
        found.add(node["base"])
    for key in ("type", "subtype", "fields"):
        child = node.get(key)
        if isinstance(child, dict):
            for value in child.values() if key == "fields" else (child,):
                _walk_base_names(value, found, depth - 1)


def _enum_bitpattern(constants: Mapping[str, Any], size: Any) -> dict[str, int]:
    """Reduce enum constants to bit patterns at the enum's own width.

    ``-128`` and ``18446744073709551488`` are the same eight bytes; which one a
    producer writes is a signedness choice, not a value difference.
    """
    width = (size if isinstance(size, int) and size > 0 else 8) * 8
    mask = (1 << width) - 1
    return {n: v & mask for n, v in constants.items() if isinstance(v, int)}


def compare_enums(
    candidate: Mapping[str, Any],
    reference: Mapping[str, Any],
    anon_matched: int,
) -> EnumParity:
    """Compare enums by size, base spelling, constants, and bit patterns."""
    cand_named = {n for n in candidate if not is_anonymous_type(n)}
    ref_named = {n for n in reference if not is_anonymous_type(n)}
    shared = sorted(cand_named & ref_named)
    tally = Counter[str]()
    disagreements: list[tuple[str, str]] = []
    for name in shared:
        _score_enum(candidate[name], reference[name], name, tally, disagreements)
    return EnumParity(
        named_shared=len(shared),
        named_only_candidate=tuple(sorted(cand_named - ref_named)),
        named_only_reference=tuple(sorted(ref_named - cand_named)),
        anonymous_matched=anon_matched,
        size_matches=tally["size"],
        base_matches=tally["base"],
        exact_matches=tally["exact"],
        bitpattern_matches=tally["bitpattern"],
        disagreements=tuple(disagreements[:MAX_LISTED]),
    )


def _score_enum(
    cand: Any,
    ref: Any,
    name: str,
    tally: Counter[str],
    disagreements: list[tuple[str, str]],
) -> None:
    """Fold one shared enum's four agreement flags into the running tally."""
    if not isinstance(cand, dict) or not isinstance(ref, dict):
        return
    cand_consts = cand.get("constants") or {}
    ref_consts = ref.get("constants") or {}
    size_ok = cand.get("size") == ref.get("size")
    base_ok = cand.get("base") == ref.get("base")
    exact = size_ok and base_ok and cand_consts == ref_consts
    pattern_ok = _enum_bitpattern(cand_consts, cand.get("size")) == _enum_bitpattern(
        ref_consts, ref.get("size")
    )
    tally["size"] += int(size_ok)
    tally["base"] += int(base_ok)
    tally["exact"] += int(exact)
    tally["bitpattern"] += int(pattern_ok)
    if not exact:
        reason = "constants" if not pattern_ok else ("size" if not size_ok else "base_spelling")
        disagreements.append((name, reason))


# --------------------------------------------------------------------------
# Symbols
# --------------------------------------------------------------------------


def candidate_stems(candidate: Iterable[str]) -> set[str]:
    """Every ``X`` for which the candidate holds a compiler-suffixed ``X.N``.

    GCC renames colliding file-statics to ``name.N``; DWARF keeps the source
    spelling. A reference-only ``__key`` whose candidate counterpart is
    ``__key.0`` is a spelling difference, not a missing symbol, and this set is
    what lets `classify_reference_only` say so in constant time.
    """
    stems: set[str] = set()
    for name in candidate:
        stem, separator, suffix = name.rpartition(".")
        if separator and suffix.isdigit() and stem:
            stems.add(stem)
    return stems


def classify_reference_only(name: str, entry: Mapping[str, Any], stems: set[str]) -> str:
    """Attribute a reference-only symbol to the mechanism that explains it.

    The buckets are not cosmetic labels. ``no_address`` entries are debug-info
    artifacts with no runtime location at all; ``export_bookkeeping`` and the
    assembler locals are stripped by ``scripts/mksysmap`` before the kernel's
    own symbol table is built; ``ghost_stem`` is the reference spelling a
    file-static under its source name while the candidate holds the same
    address under the compiler's ``name.N``. Only ``other`` is a real absence.
    """
    for bucket in SYMBOL_BUCKETS:
        if bucket.matches(name, entry, stems):
            return bucket.label
    return "other"


def _is_void(entry: Mapping[str, Any]) -> bool:
    """True when the symbol carries no useful type.

    A missing or non-dict ``type`` counts as void too, which is why this is a
    field-level test against `VOID_TYPE` rather than equality with it.
    """
    node = entry.get("type")
    if not isinstance(node, dict):
        return True
    return bool(node.get("kind") == VOID_TYPE["kind"] and node.get("name") == VOID_TYPE["name"])


def compare_symbols(
    candidate: Mapping[str, Any],
    reference: Mapping[str, Any],
    rungs: RungContexts,
) -> SymbolParity:
    """Compare symbol sets, addresses and typing, decomposing the difference."""
    shared = sorted(candidate.keys() & reference.keys())
    deltas, outliers = _address_deltas(shared, candidate, reference)
    modal_delta = deltas.most_common(1)[0][0] if deltas else 0
    reference_only = sorted(reference.keys() - candidate.keys())
    buckets, samples = _bucket_reference_only(reference_only, reference, candidate)
    typing = _typing_stats(shared, candidate, reference, rungs)
    excused = sum(count for label, count in buckets.items() if label in EXCUSED_BUCKETS)
    return SymbolParity(
        shared=len(shared),
        only_candidate=tuple(sorted(candidate.keys() - reference.keys()))[:MAX_ONLY_LISTED],
        only_reference_total=len(reference_only),
        buckets=dict(sorted(buckets.items())),
        bucket_samples=samples,
        address_matches=deltas.get(0, 0),
        modal_delta=modal_delta,
        modal_delta_matches=deltas.get(modal_delta, 0),
        delta_histogram={str(d): c for d, c in deltas.most_common(8)},
        address_outliers=tuple(outliers[:MAX_LISTED]),
        candidate_typed=sum(
            1 for e in candidate.values() if isinstance(e, dict) and not _is_void(e)
        ),
        reference_typed=sum(
            1 for e in reference.values() if isinstance(e, dict) and not _is_void(e)
        ),
        shared_reference_typed=typing["reference_typed"],
        shared_candidate_typed=typing["candidate_typed"],
        type_recall_matches=typing["both_typed"],
        type_precision_matches=typing["agreeing"],
        fabricated_types=typing["fabricated"],
        reachable_reference=len(reference) - excused,
    )


def _address_deltas(
    shared: Sequence[str],
    candidate: Mapping[str, Any],
    reference: Mapping[str, Any],
) -> tuple[Counter[int], list[tuple[str, int, int]]]:
    """Histogram candidate-minus-reference addresses, collecting the odd ones out."""
    deltas: Counter[int] = Counter()
    pairs: list[tuple[str, int, int]] = []
    for name in shared:
        cand, ref = candidate[name], reference[name]
        if not isinstance(cand, dict) or not isinstance(ref, dict):
            continue
        cand_addr, ref_addr = cand.get("address"), ref.get("address")
        if not isinstance(cand_addr, int) or not isinstance(ref_addr, int):
            continue
        deltas[cand_addr - ref_addr] += 1
        pairs.append((name, cand_addr, ref_addr))
    if not deltas:
        return deltas, []
    modal = deltas.most_common(1)[0][0]
    return deltas, [p for p in pairs if p[1] - p[2] != modal]


def _bucket_reference_only(
    names: Sequence[str],
    reference: Mapping[str, Any],
    candidate: Mapping[str, Any],
) -> tuple[dict[str, int], dict[str, tuple[str, ...]]]:
    """Count, and sample, the reference-only names by mechanism."""
    buckets: Counter[str] = Counter()
    samples: dict[str, list[str]] = defaultdict(list)
    stems = candidate_stems(candidate)
    for name in names:
        entry = reference.get(name)
        bucket = classify_reference_only(name, entry, stems) if isinstance(entry, dict) else "other"
        buckets[bucket] += 1
        if len(samples[bucket]) < MAX_SAMPLES:
            samples[bucket].append(name)
    return dict(buckets), {k: tuple(v) for k, v in sorted(samples.items())}


def _typing_stats(
    shared: Sequence[str],
    candidate: Mapping[str, Any],
    reference: Mapping[str, Any],
    rungs: RungContexts,
) -> dict[str, int]:
    """Count typed symbols and how often the two profiles' types agree.

    Agreement uses the same relaxation ladder as field types, so a symbol typed
    `pglist_data` in one profile and `pg_data_t` in the other counts as
    agreeing here exactly as it would inside a struct.
    """
    keys = ("reference_typed", "candidate_typed", "both_typed", "agreeing", "fabricated")
    stats = dict.fromkeys(keys, 0)
    for name in shared:
        cand, ref = candidate[name], reference[name]
        if not isinstance(cand, dict) or not isinstance(ref, dict):
            continue
        cand_typed, ref_typed = not _is_void(cand), not _is_void(ref)
        stats["candidate_typed"] += int(cand_typed)
        stats["reference_typed"] += int(ref_typed)
        stats["fabricated"] += int(cand_typed and not ref_typed)
        if cand_typed and ref_typed:
            stats["both_typed"] += 1
            verdict = classify_type_agreement(cand.get("type"), ref.get("type"), rungs)
            stats["agreeing"] += int(verdict != "mismatch")
    return stats


# --------------------------------------------------------------------------
# Critical structs
# --------------------------------------------------------------------------


def compare_critical(
    cand_types: dict[str, Any],
    ref_types: dict[str, Any],
    cand_fields: _FlatteningSource,
    ref_fields: _FlatteningSource,
    names: Sequence[str],
) -> CriticalParity:
    """Report the plugin-traversed structs individually, never as an average."""
    rows: list[tuple[str, int | None, int | None, int, int]] = []
    perfect = 0
    for name in names:
        cand, ref = cand_types.get(name), ref_types.get(name)
        cand_size = cand.get("size") if isinstance(cand, dict) else None
        ref_size = ref.get("size") if isinstance(ref, dict) else None
        left = cand_fields.fields(cand_types, name)
        right = ref_fields.fields(ref_types, name)
        common = sorted(left.keys() & right.keys())
        agreeing = sum(1 for f in common if left[f].get("offset") == right[f].get("offset"))
        rows.append((name, cand_size, ref_size, agreeing, len(right)))
        if cand_size == ref_size and agreeing == len(right) and len(right) > 0:
            perfect += 1
    return CriticalParity(
        criterion=CRITICAL_STRUCT_CRITERION, rows=tuple(rows), perfect=perfect, total=len(names)
    )


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------


def compare_profiles(candidate_path: Path, reference_path: Path) -> ComparisonReport:
    """Run the whole comparison for one pair of profiles."""
    cand_isf, ref_isf = load_isf(candidate_path), load_isf(reference_path)
    cand_types = get_isf_section(cand_isf, "user_types")
    ref_types = get_isf_section(ref_isf, "user_types")
    cand_base = get_isf_section(cand_isf, "base_types")
    ref_base = get_isf_section(ref_isf, "base_types")
    cand_enums = get_isf_section(cand_isf, "enums")
    ref_enums = get_isf_section(ref_isf, "enums")
    rungs = _build_contexts(cand_base, ref_base, cand_types, ref_types)
    # Each profile's JSON is parsed a second time inside these two, by
    # Volatility's own loader. See the module docstring.
    cand_fields = _FlatteningSource(candidate_path)
    ref_fields = _FlatteningSource(reference_path)
    cand_facts = profile_facts(candidate_path, cand_isf)
    ref_facts = profile_facts(reference_path, ref_isf)
    return ComparisonReport(
        candidate=cand_facts,
        reference=ref_facts,
        same_kernel=_same_kernel(cand_facts, ref_facts),
        flattening_source=_flattening_source(cand_fields, ref_fields),
        base_types=compare_base_types(cand_base, ref_base, collect_referenced_base_names(cand_isf)),
        types=compare_user_types(cand_types, ref_types, cand_fields, ref_fields, rungs),
        enums=compare_enums(cand_enums, ref_enums, _match_enum_anon(cand_enums, ref_enums)),
        symbols=compare_symbols(
            get_isf_section(cand_isf, "symbols"), get_isf_section(ref_isf, "symbols"), rungs
        ),
        critical=compare_critical(
            cand_types, ref_types, cand_fields, ref_fields, FORENSICALLY_TRAVERSED_STRUCTS
        ),
    )


def _build_contexts(
    cand_base: Mapping[str, Any],
    ref_base: Mapping[str, Any],
    cand_types: dict[str, Any],
    ref_types: dict[str, Any],
) -> RungContexts:
    """Reconcile anonymous types once, then build every context pair the ladder needs."""
    strict_sigs = (
        base_signatures(cand_base, sign_blind=False),
        base_signatures(ref_base, sign_blind=False),
    )
    blind_sigs = (
        base_signatures(cand_base, sign_blind=True),
        base_signatures(ref_base, sign_blind=True),
    )
    cand_classes, ref_classes = match_anonymous_types(
        cand_types,
        ref_types,
        ShapeContext(strict_sigs[0], {}, cand_types, True),
        ShapeContext(strict_sigs[1], {}, ref_types, True),
    )
    classes = (cand_classes, ref_classes)
    definitions = (cand_types, ref_types)
    pairs: dict[tuple[bool, bool, bool], tuple[ShapeContext, ShapeContext]] = {}
    for key in {rung.context_key for rung in SHAPE_RUNGS}:
        sign_blind, resolve_anon, wildcard = key
        sigs = blind_sigs if sign_blind else strict_sigs
        built = [
            ShapeContext(
                sigs[side], classes[side] if resolve_anon else {}, definitions[side], wildcard
            )
            for side in (0, 1)
        ]
        pairs[key] = (built[0], built[1])
    return RungContexts(pairs=pairs, anon_matched=len(cand_classes))


def _match_enum_anon(cand_enums: Mapping[str, Any], ref_enums: Mapping[str, Any]) -> int:
    """Pair anonymous enums structurally, by their width-masked constant maps."""
    left = _group_enum_patterns(cand_enums)
    right = _group_enum_patterns(ref_enums)
    return sum(1 for key, names in left.items() if len(names) == 1 and len(right.get(key, [])) == 1)


def _group_enum_patterns(enums: Mapping[str, Any]) -> dict[tuple[Any, ...], list[str]]:
    """Bucket anonymous enums by their width-masked constant maps."""
    groups: dict[tuple[Any, ...], list[str]] = defaultdict(list)
    for name, definition in enums.items():
        if not is_anonymous_type(name) or not isinstance(definition, dict):
            continue
        patterns = _enum_bitpattern(definition.get("constants") or {}, definition.get("size"))
        groups[(definition.get("size"), tuple(sorted(patterns.items())))].append(name)
    return groups


def _same_kernel(candidate: ProfileFacts, reference: ProfileFacts) -> bool | None:
    """Tri-state: do the two banners name the same kernel release?"""
    if candidate.banner_release is None or reference.banner_release is None:
        return None
    return candidate.banner_release == reference.banner_release


def _flattening_source(candidate: _FlatteningSource, reference: _FlatteningSource) -> str:
    """Say whether real Volatility offsets were available, since it changes the result.

    Reads a private attribute because `_FlatteningSource` exposes no public
    accessor for it; see the module docstring.
    """
    has_vol3 = all(getattr(source, "_vol3", None) is not None for source in (candidate, reference))
    return "volatility3" if has_vol3 else "in-tree (pakunoda.core.isf_flatten)"


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------


def _pct(numerator: int, denominator: int) -> str:
    """Format a ratio as a percentage, or as n/a when the denominator is empty."""
    return f"{ratio(numerator, denominator) * 100:.3f}%" if denominator else "n/a"


def _ratio_cell(numerator: int, denominator: int) -> str:
    """A percentage with its raw counts, so no figure is quoted without its denominator."""
    return f"{_pct(numerator, denominator)} ({numerator}/{denominator})"


def _section(title: str) -> list[str]:
    """The rule/title/rule triple that opens each report section."""
    return ["-" * 78, title, "-" * 78]


def _two_col(label: str, candidate: Any, reference: Any) -> str:
    """One row of the header's candidate-versus-reference table."""
    return f"  {label:22}{str(candidate):>14}{str(reference):>14}"


def _row(label: str, value: str) -> str:
    """One ``label: value`` line of a section body."""
    return f"  {label:23}{value}"


def render_report(report: ComparisonReport, *, brief: bool = False) -> str:
    """Render the human-readable report."""
    lines: list[str] = []
    lines.extend(_render_header(report))
    lines.extend(_render_types(report.types))
    lines.extend(_render_enums(report.enums))
    lines.extend(_render_symbols(report.symbols, report.reference.symbols))
    lines.extend(_render_critical(report.critical))
    if not brief:
        lines.extend(_render_details(report))
    return "\n".join(lines)


def _provenance(facts: ProfileFacts) -> str:
    """One line naming who produced a profile and which kernel it describes."""
    return f"producer={facts.producer} mode={facts.profile_mode} banner={facts.banner_release}"


def _render_header(report: ComparisonReport) -> list[str]:
    """The provenance block: what was compared, and how."""
    cand, ref = report.candidate, report.reference
    kernel = {True: "same kernel", False: "DIFFERENT KERNELS", None: "undeterminable"}[
        report.same_kernel
    ]
    return [
        "=" * 78,
        "ISF COMPARISON",
        "=" * 78,
        f"  candidate : {cand.path}",
        f"              {_provenance(cand)}",
        f"  reference : {ref.path}",
        f"              {_provenance(ref)}",
        f"  kernel    : {kernel}",
        f"  flattening: {report.flattening_source}",
        "",
        _two_col("", "candidate", "reference"),
        _two_col("base_types", cand.base_types, ref.base_types),
        _two_col("user_types", cand.user_types, ref.user_types),
        _two_col("  real definitions", cand.real_definitions, ref.real_definitions),
        _two_col("  hollow tombstones", cand.hollow_definitions, ref.hollow_definitions),
        _two_col("enums", cand.enums, ref.enums),
        _two_col("symbols", cand.symbols, ref.symbols),
        _two_col("dangling type refs", cand.dangling_total, ref.dangling_total),
        "",
    ]


def _render_types(types: TypeParity) -> list[str]:
    """Type parity, with the subtree classification that explains it."""
    total = sum(types.subtree_classes.values())
    decided = total - types.undecided
    reconciled = decided - types.type_mismatches
    lines = [
        *_section("TYPES"),
        _row("named shared", str(types.named_shared)),
        _row("named only candidate", str(len(types.named_only_candidate))),
        _row("named only reference", str(len(types.named_only_reference))),
        _row(
            "anonymous matched",
            f"{types.anonymous_matched} (candidate {types.anonymous_candidate}, "
            f"reference {types.anonymous_reference})",
        ),
        _row("struct size parity", _ratio_cell(types.size_matches, types.size_total)),
        _row("field-set parity", _ratio_cell(types.fieldset_matches, types.named_shared)),
        _row("field offset parity", _ratio_cell(types.offset_matches, types.offset_total)),
        _row(
            "field type parity",
            f"{_ratio_cell(reconciled, decided)} decided; "
            f"{types.undecided} undecided, {types.type_mismatches} differ",
        ),
        _row("bitfield parity", _ratio_cell(types.bitfield_matches, types.bitfield_total)),
        "",
        "  field types by the mechanism that reconciled them:",
    ]
    lines.extend(f"    {label:22}{count:>10}" for label, count in types.subtree_classes.items())
    lines.append("")
    return lines


def _render_enums(enums: EnumParity) -> list[str]:
    """Enum parity, separating value agreement from signedness spelling."""
    return [
        *_section("ENUMS"),
        _row("named shared", str(enums.named_shared)),
        _row("named only candidate", str(len(enums.named_only_candidate))),
        _row("named only reference", str(len(enums.named_only_reference))),
        _row("anonymous matched", str(enums.anonymous_matched)),
        _row("exact (size+base+vals)", _ratio_cell(enums.exact_matches, enums.named_shared)),
        _row("bit-pattern equivalent", _ratio_cell(enums.bitpattern_matches, enums.named_shared)),
        "",
    ]


def _render_symbols(symbols: SymbolParity, reference_total: int) -> list[str]:
    """Symbol parity, with the raw and adjusted denominators side by side."""
    reachability = {b.label: b.reachability for b in SYMBOL_BUCKETS}
    notes = {
        UNREACHABLE: "  <- unreachable",
        COSMETIC: "  <- spelling",
        ABSENCE: "  <- REAL ABSENCE",
    }
    lines = [
        *_section("SYMBOLS"),
        _row("shared", str(symbols.shared)),
        _row("only candidate", str(len(symbols.only_candidate))),
        _row("only reference", str(symbols.only_reference_total)),
        _row("recall (raw)", _ratio_cell(symbols.shared, reference_total)),
        _row("recall (reachable)", _ratio_cell(symbols.shared, symbols.reachable_reference)),
        _row("address agreement", f"{_pct(symbols.address_matches, symbols.shared)} at delta 0"),
        _row(
            "modal delta",
            f"{symbols.modal_delta:#x} "
            f"({_pct(symbols.modal_delta_matches, symbols.shared)} of shared)",
        ),
        _row("address outliers", f"{len(symbols.address_outliers)} listed"),
        _row(
            "type recall", _ratio_cell(symbols.type_recall_matches, symbols.shared_reference_typed)
        ),
        _row(
            "type precision",
            _ratio_cell(symbols.type_precision_matches, symbols.type_recall_matches),
        ),
        _row("fabricated types", str(symbols.fabricated_types)),
        "",
        "  reference-only symbols by mechanism:",
    ]
    for bucket, count in symbols.buckets.items():
        note = notes.get(reachability.get(bucket, ABSENCE), "")
        lines.append(f"    {bucket:22}{count:>10}{note}")
    lines.append("")
    return lines


def _render_critical(critical: CriticalParity) -> list[str]:
    """The plugin-traversed structs, one row each."""
    lines = [
        "-" * 78,
        f"CRITICAL STRUCTS  ({critical.perfect}/{critical.total} in full agreement)",
        "-" * 78,
        f"  {'struct':24}{'cand size':>12}{'ref size':>12}{'offsets':>16}",
    ]
    for name, cand_size, ref_size, agree, total in critical.rows:
        flag = "" if (cand_size == ref_size and agree == total and total) else "   <-- CHECK"
        lines.append(
            f"  {name:24}{str(cand_size):>12}{str(ref_size):>12}{f'{agree}/{total}':>16}{flag}"
        )
    lines.extend(["", f"  criterion: {critical.criterion}", ""])
    return lines


def _render_details(report: ComparisonReport) -> list[str]:
    """The long tail: base-type disagreements, worst mismatches, bucket samples."""
    lines = _section("DETAIL")
    base = report.base_types
    if base.disagreements:
        lines.append("  base_types field disagreements (name, key, candidate, reference):")
        lines.extend(f"    {n:18}{k:10}{c!r:>14}{r!r:>14}" for n, k, c, r in base.disagreements)
    if base.unreferenced_candidate_extras:
        extras = list(base.unreferenced_candidate_extras)
        lines.append(f"  candidate base types nothing references: {extras}")
    lines.extend(_render_dangling(report))
    if report.types.size_mismatches:
        lines.append("  struct size mismatches (name, candidate, reference):")
        lines.extend(f"    {n:32}{c:>10}{r:>10}" for n, c, r in report.types.size_mismatches)
    if report.types.subtree_mismatches:
        lines.append("  field type mismatches (struct.field, candidate, reference):")
        lines.extend(
            f"    {s + '.' + f:44}{c:28}{r}"
            for s, f, c, r in report.types.subtree_mismatches[:MAX_PRINTED]
        )
    if report.symbols.address_outliers:
        lines.append("  address outliers (name, candidate, reference):")
        lines.extend(
            f"    {n:44}{c:#018x}  {r:#018x}"
            for n, c, r in report.symbols.address_outliers[:MAX_PRINTED]
        )
    lines.append("  reference-only samples per bucket:")
    lines.extend(f"    {b:22}{', '.join(s)}" for b, s in report.symbols.bucket_samples.items())
    lines.append("")
    return lines


def _render_dangling(report: ComparisonReport) -> list[str]:
    """The authored/inherited split, for whichever profiles can carry one."""
    lines: list[str] = []
    for role, facts in (("candidate", report.candidate), ("reference", report.reference)):
        if facts.dangling_authored is None:
            continue
        lines.append(
            f"  {role} dangling refs: {facts.dangling_authored} authored, "
            f"{facts.dangling_inherited} inherited"
        )
    return lines


def build_payload(report: ComparisonReport) -> dict[str, Any]:
    """The machine-readable artifact, stamped with provenance."""
    return {
        "timestamp": utc_timestamp(),
        "commit": git_commit(),
        "roles": {"candidate": report.candidate.path, "reference": report.reference.path},
        "comparison": asdict(report),
    }


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse the command line."""
    summary = (__doc__ or "").split("\n")[0]
    parser = argparse.ArgumentParser(description=summary, allow_abbrev=False)
    parser.add_argument("candidate", type=Path, help="profile under evaluation")
    parser.add_argument("reference", type=Path, help="profile it is measured against")
    parser.add_argument(
        "--output-dir", type=Path, default=None, help="where to write the JSON artifact"
    )
    parser.add_argument("--brief", action="store_true", help="omit the detail section")
    parser.add_argument("--no-json", action="store_true", help="print the report but write nothing")
    parser.add_argument(
        "--allow-kernel-mismatch",
        action="store_true",
        help="compare even when the two banners name different kernels",
    )
    parser.add_argument("--fail-under-critical", type=float, default=None, metavar="RATIO")
    parser.add_argument("--fail-under-offset", type=float, default=None, metavar="RATIO")
    return parser.parse_args(argv)


def check_gates(report: ComparisonReport, args: argparse.Namespace) -> list[str]:
    """Evaluate the --fail-under-* gates, returning one message per failure."""
    failures: list[str] = []
    critical = ratio(report.critical.perfect, report.critical.total)
    offset = ratio(report.types.offset_matches, report.types.offset_total)
    if args.fail_under_critical is not None and critical < args.fail_under_critical:
        failures.append(f"critical parity {critical:.4f} < {args.fail_under_critical}")
    if args.fail_under_offset is not None and offset < args.fail_under_offset:
        failures.append(f"offset parity {offset:.4f} < {args.fail_under_offset}")
    return failures


def _write_artifact(report: ComparisonReport, output_dir: Path) -> Path:
    """Write the JSON artifact and return where it landed."""
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = Path(report.candidate.path).stem
    destination = output_dir / f"isf_compare_{stem}.json"
    destination.write_text(json.dumps(build_payload(report), indent=2) + "\n", encoding="utf-8")
    return destination


def main(argv: Sequence[str] | None = None) -> int:
    """Compare two profiles; return a shell exit code."""
    args = parse_args(argv)
    for path in (args.candidate, args.reference):
        if not path.is_file():
            print(f"error: no such file: {path}", file=sys.stderr)
            return 2
    report = compare_profiles(args.candidate, args.reference)
    if report.same_kernel is False and not args.allow_kernel_mismatch:
        print(
            "error: the two profiles describe different kernels "
            f"({report.candidate.banner_release} vs {report.reference.banner_release}); "
            "pass --allow-kernel-mismatch to compare anyway",
            file=sys.stderr,
        )
        return 2
    print(render_report(report, brief=args.brief))
    if not args.no_json:
        destination = _write_artifact(report, args.output_dir or DEFAULT_OUTPUT_DIR)
        print(f"wrote {destination}")
    failures = check_gates(report, args)
    for failure in failures:
        print(f"GATE FAILED: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
