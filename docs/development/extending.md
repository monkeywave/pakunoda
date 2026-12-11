# Extending Pakunoda

This page is for developers who add a recovery, a check or an architecture. Each section says
when to use the extension point, which files to touch, what a minimal change looks like, and
which test or drift guard fails when a step is missed.

Every extension point here is a table in the code. You add a row, and the derived orders,
docs inventories and snapshots follow from it. When a test fails after your change, read it as
the checklist item you skipped, not as noise.

!!! note "Snapshot tests"
    [`tests/unit/test_catalog_snapshot.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_catalog_snapshot.py)
    pins the literal contents of the symbol, rule and docs registries. Almost every change on
    this page makes one of its literals stale. Update the literal in the same change, and only
    for a change you meant. A failure names the stale `EXPECTED_*` constant and prints the
    registry's current value; paste it over the literal and run `ruff format` on the file.

## Add a symbol recovery (no-kallsyms path)

**When.** A kernel global that Volatility 3 reads is missing from the symbol table
(`CONFIG_KALLSYMS_ALL=n`, or no kallsyms at all), and you can find it from memory. The recovery
runs inside the data-symbol synthesis and only fills gaps.

The synthesis runs in phases. Each phase fixes what a step can bind from:

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    T["&lt;translation&gt;"] --> I[IMAGE]
    I --> W["&lt;walker&gt;"]
    W --> N[NAMESPACE]
    N --> R["&lt;readers&gt;, READER"]
    R --> M[MODULE_HEAD]
    M --> L[LATE]
    L --> B["&lt;backstop&gt;"]
```

The chart draws `<readers>` and `READER` as one node. In full, the synthesis runs nine stages:
four markers (`<translation>`, `<walker>`, `<readers>`, `<backstop>`) around the five phases.
`SYNTHESIS_ORDER` lists each phase as the names of its steps, 26 entries today.

`IMAGE` steps run as a fixed chain: their values feed later `IMAGE` steps, the walker and
`NAMESPACE`. `MODULE_HEAD` holds only `modules`, whose head the `LATE` steps bind from. So
[`synthesis.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py)
calls the steps of these two phases by name. `NAMESPACE`, `READER` and `LATE` are gap-fill phases: their step classes are
bound and run generically from the table, and `run` returns nothing. A new recovery almost always
belongs in `LATE`. The names in angle brackets publish nothing of their own.

The `<backstop>` refuses every demanded name that is neither published nor explained, so a
demanded name never goes missing in silence. A step that deliberately does not seek a name (the
table already holds it) calls `out.reporter.excuse(name)`, which files nothing but keeps the
backstop off that name; `ModTreeStep` is the example.

**Step class or static-object route.** Decide this first. A demanded name, and an optional name
in the /proc/net or timekeeping set, is recovered by a step class with a `StepSpec` row. An
optional *static object* that the post-merge tier seeks (`optional_set="static_objects"`, a
global that serves one optional plugin) gets no step class: it gets a route in `_STATIC_OBJECT_ROUTES`
([`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py)),
which the one `StaticObjectsStep` and the static-objects post-merge tier both run. A static
object also needs a BTF config witness (step 3).

**Files to touch.** The list below expands the "How to add a recovery" docstring of
[`symbol_synthesis/families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py),
which does not cover static-object routes. In order:

1. Write the recovery function in `src/pakunoda/recovery/<name>.py`. It must import nothing from
   `families.py`. Return a `(runtime_va, reason)` pair: the VA and `""` on success, `None` and a
   refusal sentence otherwise.
2. For a step class: write it in a `src/pakunoda/symbol_synthesis/` module. It is a frozen
   dataclass with `name: ClassVar[str]`, a classmethod `bind(ctx)` and `run(out)`. `run` calls the
   recovery by its module-global name, so a test can patch it there. Never store the function on
   the step. A static object skips this step.
3. Add one `SymbolFamily` row to `FAMILIES` in `families.py`. Without an `optional_set` the
   family is demanded (`SymbolFamily.demanded`): it opens the caller's demand gate and is swept by
   the refusal backstop. With `optional_set` it joins that existing post-merge tier set instead.

    A BTF witness in `witnesses` (`witnesses=_witnessed(name, struct="...", member=None)`) makes
   the name inapplicable on a build whose BTF lacks that struct or member. An optional name is
   then skipped in silence. A demanded name leaves the demand gate, but its step must still
   refuse it and say why, as `ModTreeStep` does. A static object the tier seeks must
   declare one: without it, `config_gate.static_objects_missing` counts the name
   missing on every BTF kernel built without the object, and the tier always runs. The only
   exceptions are objects every kernel builds, listed with a reason in
   `_STATIC_OBJECTS_WITHOUT_WITNESS` in `tests/unit/test_symbol_families.py`.
4. For a step class: add one `StepSpec(step, phase, families)` row to `STEP_SPECS` in
   `synthesis.py`, in the phase whose context `bind` takes (`_LateInputs` for `Phase.LATE`),
   before the `TableEndStep` tail. An `IMAGE` or `MODULE_HEAD` step must also be called explicitly
   in `synthesis.py`; a bare-function `IMAGE` row also needs its entry in `_FUNCTION_STEPS` in
   `tests/unit/test_data_symbols_registry.py`. For a static object: append a `_Route` to
   `_STATIC_OBJECT_ROUTES` instead.
   A route is the tuple `(family key, route label, recovery)`: the label (`"recovery.<name>"`) is
   recorded per name under the `static_object_provenance` metadata key (under `routes` in
   `static_objects_tier` when the post-merge tier finds the name), and the recovery takes
   one `_StaticObjectInputs` (`btf_table`, `reader`, `bodies`, `is_text`, `data_window`,
   `init_task_va`) and returns the `(found, refused)` pair of dicts. Wrap a single-name
   recovery's `(va | None, reason)` with `_single(name, ...)`, as `_prog_idr_route` does. The
   route's names are its family's, and the `StaticObjectsStep` row derives its families from the
   routes (`STATIC_OBJECT_ROUTE_FAMILIES`), in route order, so `STEP_SPECS` needs no edit.
5. Give **every** name, demanded or optional, a `SYMBOL_REQUIREMENTS` row (a `_sym(...)` entry in
   `_REQUIREMENTS`) in
   [`core/vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py).
   The ISF generator types the symbol from this row first, then from BTF, then as `void`, so an
   optional name without a row is silently typed `void` wherever BTF does not type it.
   `tests/unit/test_symbol_families.py` fails for any family name without a row; the few names
   that need none are listed with a reason in `_NAMES_WITHOUT_CONTRACT_ROW`.
6. Write `docs/no-kallsyms/symbols/<name>.md` from `docs/_tools/templates/symbol_page.md`. A page
   shared by several names is `<docs_slug>.md` and needs a `docs_slug` on the family;
   [`docs/_tools/inventory.py`](https://github.com/monkeywave/pakunoda/blob/main/docs/_tools/inventory.py)
   groups the page from it. Give the page front-matter `technique:` and `arch:` lists and
   `source:`/`tests:` paths that exist, then run `docs/_tools/gen_symbol_index.py`.
7. Update the changed literals in `tests/unit/test_catalog_snapshot.py`:
    - the set the family joins: `EXPECTED_SYNTHESIZABLE_SYMBOLS` (demanded),
      `EXPECTED_PROC_NET_OPTIONAL`, `EXPECTED_TIMEKEEPING_SYMBOLS` or
      `EXPECTED_STATIC_OBJECT_OPTIONAL` (plus `EXPECTED_SCHED_CLASS_SYMBOLS` for a scheduling
      class); an optional name also changes `EXPECTED_OPTIONAL_SYNTHESIZABLE_SYMBOLS`;
    - `EXPECTED_STATIC_OBJECT_TIER_SYMBOLS` for a static object the tier seeks;
    - `EXPECTED_COMPLETION_TARGETS`, always;
    - `EXPECTED_CONFIG_WITNESSES` for a family with `witnesses` (in `FAMILIES` order);
    - `EXPECTED_SYNTHESIS_ORDER` for a new `StepSpec` (a static-object route leaves it alone);
    - `EXPECTED_SYMBOL_PAGES`, always (a new page, or a new member of a shared page).

    A demanded name also changes the literal set in `test_the_set_is_exactly_these_twenty_seven`
    (`tests/unit/test_data_symbols_reporting.py`).

**Sketch.** This mirrors the existing `sysctl_table_root` step
([`symbol_synthesis/sysctl_root.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sysctl_root.py)),
a `LATE` step that scans the shared data window.

```python
# src/pakunoda/symbol_synthesis/my_object.py
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from pakunoda.recovery.my_object import recover_my_object  # called by this global name
from pakunoda.symbol_synthesis.windows import DATA_WINDOW_UNAVAILABLE_WARNING

if TYPE_CHECKING:
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.context import _LateInputs
    from pakunoda.symbol_synthesis.phases import _SharedReads
    from pakunoda.symbol_synthesis.reporting import _Publication


@dataclass(frozen=True)
class MyObjectStep:
    """``my_object``: found by <rule> in the data window."""

    name: ClassVar[str] = "my_object"
    btf_table: BTFTypeTable
    reads: _SharedReads

    @classmethod
    def bind(cls, ctx: _LateInputs) -> MyObjectStep:
        return cls(ctx.run.btf_table, ctx.phases.reads)

    def run(self, out: _Publication) -> None:
        window = self.reads.data_window
        if window is None:
            out.one("my_object", None,
                    f"'my_object' was not recovered: {DATA_WINDOW_UNAVAILABLE_WARNING}")
            return
        out.one("my_object", *recover_my_object(window=window, reader=self.reads.reader))
```

```python
# families.py
SymbolFamily("my_object", frozenset({"my_object"})),  # demanded: no optional_set
# synthesis.py, inside STEP_SPECS, before TableEndStep
StepSpec(MyObjectStep, Phase.LATE, ("my_object",)),
```

`out.one(name, runtime_va, refusal)` publishes a runtime VA, which the publication de-shifts into
the link frame, or files the refusal when the VA is `None`. A non-empty refusal beside an address
is logged as a note, not a refusal. `TableEndStep` is the fixed tail of `STEP_SPECS`: it must see
every address the synthesis published, and `test_symbol_families.py` fails if anything follows it.

**What enforces it.**

| Guard | Catches |
|---|---|
| `tests/unit/test_symbol_families.py` | a family no step publishes, a step naming an unknown family, a step after `TableEndStep`, static-object routes that differ from the static-object families the tier seeks, an optional set without exactly one post-merge tier, phases out of run order, a family without `docs_slug` whose name the inventory files on a shared page, a family name (demanded or optional) with no `SYMBOL_REQUIREMENTS` row, a sought static object with no BTF witness |
| `tests/unit/test_data_symbols_reporting.py` | a demanded name with no `SYMBOL_REQUIREMENTS` row, any change to the demanded set |
| `tests/unit/test_data_symbols_registry.py` | explicitly called steps that run out of `SYNTHESIS_ORDER` |
| `tests/unit/test_catalog_snapshot.py` | a change to a pinned registry (the symbol sets, config witnesses, `SYNTHESIS_ORDER`, layout rules, force-recovery tiers, docs inventories) without an updated literal |
| `tests/docs/test_docs_inventory.py` | a missing or orphan symbol page, a stale symbol index, front-matter paths that do not exist |

## Add a post-merge tier

**When.** A group of names can only be recovered after the symbol table is merged, for example
because the recovery walks from the `init_task` anchor. A tier gap-fills the merged table and does
not run when the synthesis already ran, unless the tier sets a `force_flag` and `--force-recovery`
names it. Only `PROC_NET_TIER` sets one (`proc-net`); the timekeeping and static-objects tiers
cannot be forced. The three tiers today are /proc/net, timekeeping and static objects.

**Files to touch.** The tier lives in
[`pipeline_stages/post_merge_tiers.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py);
steps 3 and 4 also touch `forced_recovery.py`, `families.py` and `keys.py`:

1. Write a `missing(inputs: TierInputs) -> frozenset[str]` predicate. An empty set closes the
   demand gate unless the tier is forced.
2. Write a `recover(inputs, missing) -> TierAnswer | str` adapter. Return a `TierAnswer` of
   link-frame symbols and per-name refusals, or a string that says why the tier could not start.
   Call the recovery by this module's global name, so tests can patch it here.
3. Define the tier as a named `TierSpec` constant and append it to `POST_MERGE_TIERS`. The
   pipeline runs every spec in that tuple, in order, through `run_post_merge_tier`. A forceable
   tier sets `force_flag` to a tier name, which must be in `FORCE_RECOVERY_TIERS`
   ([`forced_recovery.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/forced_recovery.py);
   a new name there also changes `EXPECTED_FORCE_RECOVERY_TIERS` and the `--force-recovery`
   help, so re-run `docs/_tools/gen_cli_reference.py`). Its
   `optional_set` names the `OptionalSet` it seeks; a new tier needs a new `OptionalSet` value in
   [`symbol_synthesis/families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py)
   and the families that join it.
4. Add the metadata key and provenance string to
   [`pipeline_stages/keys.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/keys.py)
   and document the record shape there.

`tests/unit/test_post_merge_tiers_registry.py` pins `POST_MERGE_TIERS` itself, in run order
(`test_run_order_is_proc_net_then_timekeeping_then_static_objects`): add the new tier constant
to that expected tuple, and rename the test. It also checks that every tier's metadata and
timing keys are unique and that its ledger tier and force flag name real `--force-recovery`
tiers. `tests/unit/test_symbol_families.py` checks that each `OptionalSet` has exactly one tier.

**Sketch.**

```python
def _my_group_missing(inputs: TierInputs) -> frozenset[str]:
    return frozenset(MY_GROUP).difference(inputs.symbols)


def _recover_my_group(inputs: TierInputs, missing: frozenset[str]) -> TierAnswer | str:
    anchor = inputs.anchor()
    if anchor is None:
        return MY_GROUP_NO_ANCHOR
    recovery = recover_my_group(inputs.dump, inputs.arch, anchor, wanted=missing)
    return TierAnswer(recovery.symbols, recovery.refusals)


TierSpec(
    optional_set="my_group",     # the OptionalSet this tier seeks
    metadata_key=MY_GROUP_KEY,
    timing_key="my_group",
    ledger_tier="synthesis",
    provenance=MY_GROUP_PROVENANCE,
    failure="my-group recovery failed",
    missing=_my_group_missing,
    recover=_recover_my_group,
    real_btf_only=True,          # run only with a real BTFTypeTable
    record_missing_before=True,  # record what was missing in the tier's metadata
)
```

The gates run in a fixed order in `_tier_demand`: BTF (real BTF only when `real_btf_only`), the
synthesis having already run, then an empty `missing`. `force_flag` lifts the last two, and
only when `--force-recovery` names it.

**What enforces it.** `test_post_merge_tiers_registry.py` pins the tier table and
`test_symbol_families.py` the one-tier-per-set rule, but no drift guard checks that a tier's
`missing` and `recover` are complete. The existing tiers are
covered by `tests/unit/test_pipeline_proc_net_tier.py`, `tests/unit/test_timekeeping_wiring.py`,
`tests/unit/test_force_recovery.py` and, for static objects, `tests/unit/test_r242_wiring.py`,
which call `run_post_merge_tier(spec, inputs)` directly.
Write the same kind of test for a new tier. If its names belong to an optional family, the
`symbol_sets` snapshots in `test_catalog_snapshot.py` change too.

## Add a no-BTF layout field

**When.** The image has no BTF and Volatility needs a struct member offset that the layout leg does
not yet recover. There are three kinds of rule. Pick the first one that fits.

Check first whether the emitter types the member (see **Reaching the ISF** below). A rule on a
member that is not in `EMITTED_LAYOUT_MEMBERS`
([`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py))
is recovered and recorded in the run metadata only; it never reaches the profile until the
emitter types that member.

**Anchor rule.** A word in a static instance equals a known address, string or the instance
itself. `init_task.fs` is `&init_fs`, for example. Add one `AnchorRule` to the matching tuple
(`_TASK_RULES`, `_MM_RULES`, and so on) that makes up `ANCHOR_RULES` in
[`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py).
The `instance` must be a key of `INSTANCE_STRUCTS`. The `AnchorKind` type in the same module
documents each `kind`; the module docstring explains `expect`, `ordinal`, `inner_words` and the
`since`/`until` bounds.

```python
AnchorRule("task_struct", "sighand", "init_task", "symbol", ("init_sighand",)),
AnchorRule("task_struct", "thread_pid", "init_task", "symbol", ("init_struct_pid",), since=(4, 19)),
```

**Population pin.** The member carries no kallsyms address, but every task on the
`init_task.tasks` ring shares one invariant that only one slot satisfies (`pid`/`tgid`, `mm`).
In [`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py):

1. Write a `_pin_*` function. It pins only when exactly one candidate slot survives.
2. Call it in `recover_population_layout`, after every pin whose claims it reads.
3. Append a `PinSpec(rule, fields, depends_on)` row to `POPULATION_PINS`, naming every field it
   can emit. The docs inventory reads this table, not the call chain.

**Derived instance.** A text-only kallsyms does not name a static instance that a rule needs.
Write a `derive_*` function and a refusal prefix in
[`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py),
and append a `DerivedRule` row to `DERIVED_RULES`. Pass the function as `from_init_task` if it
reads `init_task`'s window (`InitTaskDerive`: `(window, *, arch, placed, reads)`) or as
`from_data` if it reads the data side (`DataDerive`: `(*, arch, symbols, image, dtb_va)`). Set
exactly one; mypy checks the signature, and a row with neither or both raises `ValueError`.
The docs inventory follows without a hand entry: every rule's `name` joins the recovered symbols
(`DERIVED_RULE_SYMBOLS`, keyed by rule letter), so a new name needs only its symbol page and a
re-run of `docs/_tools/gen_symbol_index.py`. The
rule joins `NAMED_DERIVATIONS`, the kallsyms names a derivation fills, only when its `name`
equals its `kallsyms_key`; `kthreadd` (key `kthreadd_task`) does not, because its address feeds
the anchor solver's `kthreadd=` argument (the `deref_hop` rules) instead.

**Reaching the ISF.** A recovered field is written into the profile only if the emitter types it.
For `task_struct`, add the member and its ISF descriptor to `_TASK_MEMBER_TYPES` in
[`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py).
`_cred_type` emits only the `CRED_ID_MEMBERS` ids of `cred`, and only when `cred.uid` is pinned.
Any other member or struct needs emitter code of its own, and its
members must join `EMITTED_LAYOUT_MEMBERS` (and its name `EMITTED_SIZED_STRUCTS` if the size is
written) in the same module; `is_emitted_to_isf` in `docs/_tools/inventory.py` reads both, and
`tests/unit/generators/test_vmcoreinfo_types.py` fails if they disagree with what the emitter
writes. Otherwise the field stays in the run metadata.

**Docs.** Copy `docs/_tools/templates/field_page.md` to `docs/no-btf/fields/<struct>.<member>.md`
and add a row to the hand-written table in `docs/no-btf/fields/index.md`. Run
`docs/_tools/gen_layout_tables.py`, which renders `docs/no-btf/reference/anchor-rules.md` from
`ANCHOR_RULES`.

**What enforces it.**

| Guard | Catches |
|---|---|
| `tests/docs/test_docs_inventory.py` | a missing field page, a stale anchor-rules table, population fields that disagree with the claims, a derived rule without a symbol page |
| `tests/unit/test_catalog_snapshot.py` | `EXPECTED_ANCHOR_RULES` (one positional tuple per rule, in `AnchorRule` field order: `struct`, `member`, `instance`, `kind`, `targets`, `since`, `until`, `expect`, `ordinal`, `inner_words`, `width`, `role`), `EXPECTED_NAMED_DERIVATIONS`, `EXPECTED_DERIVED_RULE_SYMBOLS`, `EXPECTED_POPULATION_FIELDS`, `EXPECTED_SIZE_FIELDS`, `EXPECTED_FIELD_PAGES` and, for a derived symbol, `EXPECTED_SYMBOL_PAGES`, in order |
| `tests/unit/generators/test_vmcoreinfo_types.py` | `EMITTED_LAYOUT_MEMBERS` or `EMITTED_SIZED_STRUCTS` out of step with what the emitter writes |

## Add a validation check

There are two kinds of check, and they differ in what they can block.

**Built-in check.** Built-in checks run on every profile Pakunoda emits. In
[`generators/isf_validator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_validator.py):

1. Write a function that takes a `CheckContext` and yields `(Severity, message)` pairs. Decorate it
   with `_builtin("isf.<name>")`. The `isf.` prefix is reserved for built-in checks.
2. Add it to the `_BUILTIN_CHECKS` tuple, which is also the order checks run and report in.
3. Add the name to `EXPECTED_BUILTIN_NAMES` in `tests/unit/test_isf_validator_checks.py`.
4. If a JSON fixture under `tests/fixtures/` (5 MiB or less) or a `VARIANTS` entry in
   `tests/unit/test_isf_validator_golden.py` triggers the new check, its golden
   (`tests/fixtures/golden/isf_validator_golden.json`) shifts and the test fails. Regenerate it
   with `env/bin/python tests/unit/test_isf_validator_golden.py`, as that module's docstring
   says, on an install with the compiled schema backend (the golden records it), and review the
   JSON diff before keeping it.

```python
@_builtin("isf.pointer-base-type")
def _check_pointer_base_type(context: CheckContext) -> Iterator[_Issue]:
    if "pointer" not in context.isf["base_types"]:
        yield Severity.ERROR, "Missing 'pointer' base type (required for arch detection)"
```

The pipeline validates the profile with `validate_isf(isf, check_schema=...)` and passes no extra
checks. A built-in `ERROR` therefore makes `is_valid` false for the emitted profile.

**User-supplied check.** Library callers write checks with `@check` from the public
`pakunoda.checks` module. They pass them to `pakunoda.isf.validate(isf, checks=[...])`, or
register them with `register_check`, which `validate` runs when `checks` is `None`. These checks
run after the built-in ones and only when every required section is present. A check that raises
becomes an `ERROR` finding.

A user check can fail the `ValidationResult` that `pakunoda.isf.validate` returns. It can never
fail an extraction. The pipeline's own validation does not consult the registry, and the checks
`extract_isf(checks=...)` runs (the registered ones when `checks` is `None`) are advisory: they run
after a successful run has published its profile, and their findings go to
`PipelineResult.validation_findings`, `errors` and `warnings` without changing `success` or
`loadability`. See
[Writing a check](../library/checks.md) for the context fields, findings and registration rules.

## Add an architecture

**When.** You want Pakunoda to accept images of a Linux port it does not model.

A port is one `ArchDefinition` subclass plus a few rows in tables outside it. The figure shows
both, and the pipeline stage that reads each part. The steps below fill them in order; the
subsections after **What enforces it** list the optional hooks, the encodings, the decoder and
the per-architecture code outside `arch/`.

![What a port consists of. Left: the ArchDefinition subclass, with the seven required members, the identity data and eight optional hook groups with their defaults. Right: the tables outside the subclass, from _PORTS to _STRATEGIES. Middle: the pipeline stage each part feeds. A dashed band lists what is generic and needs no port work: the absolute and base-relative kallsyms forms, the three __ksymtab layouts, the tracepoint layouts and BTF parsing.](../assets/diagrams/extending-arch-port.svg)

1. Subclass `ArchDefinition` from
   [`arch/base.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py)
   in a new `src/pakunoda/arch/<name>.py`. The abstract members are `name`, `pointer_size`,
   `endianness`, `page_size`, `btf_scan_regions`, `kallsyms_scan_regions` and
   `kernel_text_vaddr_range`. Every other member has a generic answer or declines.
2. Add a singleton to `_PORTS` in
   [`arch/registry.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/registry.py).
   `_REGISTRY` is built from it: each port's `name`, then its `name_aliases` (the extra
   lower-case `get_arch` spellings, such as `amd64`). A spelling two ports declare, or one that
   is not lower-case, fails at import. A subclass port inherits its parent's class data, so
   restate `name_aliases` on it (ARM32BE and the MIPS BE ports do).
3. Declare how a dump names it, as class attributes on the subclass. `arch/detection.py` and
   `arch/machine.py` iterate every registered definition (`registered_archs()`), so neither
   needs editing:
    - `elf_machines`: the ELF `e_machine` values (`EM_*`). Ports that share a value are told
      apart by the header's `EI_CLASS` and `EI_DATA`, each read only where they differ in width
      or byte order.
    - `image_header_magics`: `(offset, magic)` pairs in a dump's first 64 bytes that identify a
      raw kernel image, tested after the ELF header.
    - `uname_machines`: the exact `uname -m` tokens. Ports that share a token must differ only
      in byte order, and must set `uname_family`. `read_machine` then fixes the width and
      abstains on the order, as it does for MIPS.
    - `uname_machine_pattern`: a full-match pattern for an open token family, such as ARM's
      `armv7l`. A token it resolves does not carry a supplied PAE reading.

    Every attribute defaults to declaring nothing. A token that is in neither set still
    resolves when it equals a registry spelling.
4. Declare the data the remaining tables are derived from, also by iterating
   `registered_archs()`:
    - `kconfig_family`: the `arch/` family an embedded `.config` names it by (`"x86"`,
      `"arm64"`, `"mips"` ...). [`arch/kernel_config.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/kernel_config.py)
      keys `_FAMILY_ARCHS` by `(kconfig_family, pointer_size, endianness)`, so ports sharing a
      family must differ in width or byte order. A family not yet in `_FAMILIES` needs a row
      there (its `CONFIG_` key and what it fixes by itself); if the port was listed in
      `_UNMODELLED`, delete that row. Likewise remove the port's `uname -m` tokens from
      `KNOWN_UNMODELLED_MACHINES` in
      [`arch/machine.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/machine.py),
      which reports a listed token as a known but unimplemented architecture.
    - `release_flavours`: whole Debian/Ubuntu release components naming the port (`amd64` in
      `6.1.0-28-amd64`), which `arch/detection.py` reads into `RELEASE_FLAVOUR_ARCHITECTURES`.
      A component two ports claim fails at import.

    The banner rules (`_BANNER_RULES` in `arch/detection.py`) stay one central, hand-written
    table on purpose: which spelling wins when a banner names several architectures is a
    cross-port precedence no single port can state. Add the port's rule there, in order.
5. Optionally, add a hardware-anchor strategy to `_STRATEGIES` in
   [`recovery/hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py),
   keyed by the port's `name` (x86_64 carves its IDT, aarch64 its exception vectors). Without an
   entry the port declines the hardware anchor: `carve_hardware_anchors` returns `None`, and no
   text base bounds the `init_task` sweep when kallsyms has neither `_stext` nor `_text`.

[`arch/mips.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/mips.py) is
a minimal example: each of its ports implements the seven abstract members and declares its
identity data, and nothing else. Such a port is `PARTIAL` (see [Support levels](#arch-support-levels)).

Override a declining default (`paging_format`, `linear_map_va_range`, `default_linear_map_base`)
only with a value read from kernel source or established on real images. A decline fails
closed; a wrong constant does not. `kernel_image_va_range` does not decline by default: it spans
`kernel_text_vaddr_range`, so override it where that range is wider than the image (x86_32 and
aarch64 do). `capability_gaps` asks those four methods and reports each one that returns `None`
as a `Capability`; see [Support levels](#arch-support-levels).

**What enforces it.** `tests/unit/arch/test_arch.py` sweeps every distinct registered
architecture (`DISTINCT_ARCHS`, built from `_REGISTRY`), so a new entry joins those tests
automatically. `tests/unit/arch/test_deshift.py` sweeps the same set.
`tests/unit/arch/test_arch_identity_pins.py` checks the identity data. It fails when two ports
share an `e_machine` with the same width and byte order, when ports share a `uname -m` token
but differ in anything other than byte order, and when a pattern overlaps a declared token.
`tests/unit/arch/test_arch_data_tables_pins.py` pins the derived kernel-config, release-flavour
and registry tables entry for entry, so extend its pins when the port adds rows.

### Optional hooks and their defaults {#arch-hook-groups}

Everything on `ArchDefinition` that is not abstract has a default in
[`arch/base.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py).
A default either answers generically or declines (returns `None`, an empty tuple, `0` or a
`no_decoder` result), and a decline makes the step that asks it refuse. Override a hook only where the port differs.

| Group | Hooks | What the default does |
|---|---|---|
| Address space | `kernel_va_range`, `mask_pointer`, [`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L455), `linear_map_va_range`, `default_linear_map_base`, `module_va_range`, `max_kernel_text_span`, `cacheline_alignment_floor`, `boots_from_device_tree` | Generic: both VA ranges span `kernel_text_vaddr_range`, `mask_pointer` is the identity, the cache-line floor is 1 (rejects nothing), and the DTB scan is allowed. Declines: the linear map, its base, module space and the text extent. |
| Image delta and paging | [`va_bits_from_vmcoreinfo`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L628), `image_delta_from_vmcoreinfo`, `fixed_image_delta`, `image_delta_from_phys_base`, `image_delta_witness_symbol`, `paging_format`, `self_tested_va_bits`, `text_from_stext` | Declines all: no address width from the [vmcoreinfo](../reference/glossary.md#vmcoreinfo) note, no [image delta](../reference/glossary.md#image-delta), no witness, no page-table walk, no `_text` from `_stext`. |
| KASLR and link bases | [`default_stext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L509), `default_kernel_base`, `kaslr_alignment`, `max_kaslr_offset`, `kimage_vaddr_candidates`, `select_kimage_vaddr_candidates`, `link_text_bases`, `resolve_kaslr`, `resolve_kimage`, `runtime_kernel_image_va_range`, the de-shift helpers | Generic: the [slide](../reference/glossary.md#slide) is `_stext` (else `_text`) minus `default_stext`, accepted when non-negative and a multiple of [`kaslr_alignment`](../reference/thresholds.md#kaslr-alignment-x86-64) (2 MiB). Declines: no [link bases](../reference/glossary.md#link-base), so a self-relative kallsyms table is refused (see below). |
| Symbol encodings | [`has_absolute_percpu`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L518), `modversions_relative_crcs_before`, `percpu_symbols_zero_based` | Off: plain base-relative kallsyms offsets, absolute `__kcrctab` CRCs, per-CPU symbols in the [link frame](../reference/glossary.md#link-frame). |
| Required symbols | [`inapplicable_required_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L586), `required_symbol_aliases`, `init_mm_boundary_aliases` | Nothing excused, no aliases, the generic `init_mm` boundary labels (a port may only append to them). |
| Donor selection | [`unsettled_build_flavour`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L575) | `None`: one release is one build (x86_32 overrides it for PAE). |
| Instruction decoder | [`decode_data_references`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L897), `sweep_data_references`, `decode_field_accesses`, `current_task_symbols`, `arg_registers`, `syscall_bound_functions`, `entry_preamble_end`, `constant_return` | Declines: the three decode methods answer `no_decoder`, the tuples are empty, the preamble ends at 0 and no stub constant is read. |
| Formats and gaps | [`btf_magic_bytes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L961), `struct_format`, `pointer_format`, `capability_gaps` | Generic, from `endianness` and `pointer_size`. `capability_gaps` is derived from the declining hooks; only x86_32 overrides it, to add the PAE gap. |

### Encodings: generic or per-port {#arch-encodings}

The [kallsyms](../reference/glossary.md#kallsyms) address forms are told apart from the table
itself, not from the architecture
([Three ways to store an address](../how-it-works/kallsyms.md#three-ways-to-store-an-address)).
Two hooks still reach the decoder. `has_absolute_percpu` (True on x86_64 only,
[`x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L320))
lets the `KALLSYMS_ABSOLUTE_PERCPU` sign rule run when the table also holds negative entries
([`_resolve_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L4394));
it also marks a non-kernel-VA value as a per-CPU offset
([`is_percpu_encoded`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/symbol_invariants.py#L107)).
And a self-relative table (Linux 7.0) can only be placed at one of the port's
`link_text_bases`; with none, the scanner logs that the port "models no link text base" and
declines the table
([`kallsyms_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L4256)).

Two more hooks are per-port by kernel design. `percpu_symbols_zero_based` (True on x86_64 only,
[`x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L324))
says that `.data..percpu` is linked at address zero, so a per-CPU symbol is its own offset. The
run still declines that convention when kallsyms places `__per_cpu_start` at a kernel VA. On
False the [per-CPU convention](../reference/glossary.md#per-cpu-convention) is the link frame
([`percpu.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L130)).
`modversions_relative_crcs_before` names the release below which the port stored
[`__kcrctab`](../reference/glossary.md#modversions-crc) entries as self-relative `s32`
(`CONFIG_MODULE_REL_CRCS`, 4.10 to 5.18). No registered port sets it, so every `u32` entry is
read as an absolute CRC
([`kcrctab.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L793)).

[PREL32](../reference/glossary.md#prel32) is not an architecture property. The
[`__ksymtab` carve](../no-kallsyms/index.md#ksymtab-carve) tries `abs64`, `prel32_v2` and
`prel32_v3` on every port and keeps the layout with the most entries
([`_candidate_tables`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1000)).
The `__tracepoints_ptrs` carve tries PREL32 first and the absolute layout only when an image
delta is known
([`carve_tracepoint_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L937)).
Both read entries in the port's `endianness` and `pointer_size`, and both test addresses
against its kernel-image window (`kernel_image_va_range`).

### Instruction decoders {#arch-decoders}

[Code-anchored](../reference/glossary.md#code-anchored) recoveries and the no-BTF
[leg B](../no-btf/leg-b-code-offsets.md) read addresses and field offsets out of decoded
function bodies. There is no decoder registry: the decoder is the eight decoder hooks on the
`ArchDefinition`. x86_64 and aarch64 delegate them to the pure modules
[`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
and [`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py)
([`x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L156),
[`aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L305)).
Every other port inherits
[`no_decoder`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/data_refs.py#L123),
an empty, incomplete result whose stop reason is *"no decoder for &lt;name&gt;"*, so those routes
decline on a new port until it gets a `decode_<name>.py` and the overrides. The
[technique families](../no-kallsyms/symbols/index.md#technique-families) say which symbols that
affects. `tests/unit/arch/test_sweep_contract.py` pins both halves: a port without a decoder
answers `no_decoder`, and a decoding port delegates to its module. Leg B also needs a section
for the port in the [accessor model](../no-btf/leg-b-code-offsets.md#the-accessor-model).

### Per-architecture code outside `arch/` {#arch-outside-code}

The places below, outside `arch/`, hold per-port code or data. A port they do not list gets the
answer in the last column.

| Where | What it keys | On a new port |
|---|---|---|
| [`recovery/hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L695) `_STRATEGIES` | the [hardware anchor](../reference/glossary.md#hardware-anchor) carve (IDT, exception vectors) | no carve, no IDT geometry, no gate-table validator (step 5) |
| [`core/vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L45) `ARCH_X86_64`, `ARCH_AARCH64` | rows scoped with `_X86_64_ONLY` or `_AARCH64_ONLY` (`page_offset_base`, `idt_table`, …) and per-architecture types (`vmemmap_base`, `crash_notes`) | a scoped row does not apply ([`scope_applies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L173)), and a per-architecture type has no applicable alternative ([`resolve_symbol_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L2225) returns `None`). Add a scope constant and the port's rows |
| [`profile_probe.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py#L534) `_calibrate_direct_map` | the direct-map calibration of the donor-profile cycle check | returns `None`; the cycle check is inconclusive |
| [`recovery/accessor_model.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/accessor_model.py#L168) `AccessorModel.has_arch` | the leg B [accessor model](../no-btf/leg-b-code-offsets.md#the-accessor-model), one section per architecture (`x86_64` and `aarch64` today) | leg B refuses with *"code leg: the accessor model has no functions for {arch}"* |
| [`pipeline_stages/discovery.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L500) `_bind_cascade_arch` | the fall-through when nothing names an architecture | binds x86_64 with the warning *"Could not detect architecture; defaulting to x86_64. Specify --arch if this is wrong."* |

The last row matters while a port is half-built. An image the port's tables do not yet
recognise is not refused: it runs as x86_64 with that warning, and `arch_verdict` in the run
metadata records what the image itself established
([Binding the architecture](../how-it-works/architecture.md#binding-the-architecture)).

Inside `arch/`, two more tables matter: an optional token row in `_ARCH_NAME_RULES`
([`arch/btf_names.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/btf_names.py#L62)),
which lets a BTF string section name the port, and the port's `uname -m` tokens in
`KNOWN_UNMODELLED_MACHINES` (step 4), which must go.

### Support levels {#arch-support-levels}

[`ArchSupport`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L71)
has four values. `COMPLETE` and `PARTIAL` are registered ports. `UNIMPLEMENTED` is a real Linux
port this build has no definition for, which the verdict names. Three rungs can name one: the
29 `uname -m` spellings in `KNOWN_UNMODELLED_MACHINES` (for example `riscv64` and `s390x`), the
`.config` families of `aarch64_be`, `riscv64` and `riscv32`, and the BTF names of `powerpc`,
`riscv` and `s390`. The verdict's `decline_reason` names the port, but without `--arch` the run
still binds x86_64 (the last row of the table above). `UNKNOWN` is an image nothing recognised.
[`ArchSupport.for_arch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L96)
gives `COMPLETE` when `capability_gaps` is empty and `PARTIAL` otherwise. So a port reaches
`COMPLETE` by answering `paging_format`, `linear_map_va_range`, `default_linear_map_base` and
`kernel_image_va_range` at its default address width. A `PARTIAL` run records one caveat per
gap under `arch_caveats` in the run metadata
([`_publish_arch_caveats`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L333)).
The current levels per port are in
[Supported architectures](../how-it-works/architecture.md#supported-architectures).
`COMPLETE` says only that address translation is modelled. The hardware anchor, the decoder, the
accessor model section and the scoped contract rows are separate work and do not change the level.

## Shared helpers to reuse

[`core/reads.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/reads.py)
holds the reader protocols and pointer helpers that every recovery shares. Take a protocol, not a
concrete reader, so a test can pass a fake.

| Name | What it is |
|---|---|
| `ModuleReads` | `ptr`, `raw`, `u32` by runtime VA; every failure is `None`, NULL is `0` |
| `WordReads` | `ModuleReads` plus `word`, which returns any value as read, where `ptr` refuses a non-pointer |
| `HalfwordReads` | `ModuleReads` plus `u16` |
| `PointerMasking`, `KernelVaArch` | the single architecture question a helper asks, so a test can pass a stub |
| `read_ptr_at_va(va, read_ptr, va_to_phys)` | the pointer at a VA's physical address, or `None` |
| `phys_word_reader(dump, arch, swallow=...)` | a reader of unmasked words at physical addresses; only the exceptions in `swallow` become `None` |

The three pointer helpers have different contracts. Pick one on purpose:

| Helper | Input | NULL | Kernel-VA test | Failure |
|---|---|---|---|---|
| `arch.mask_pointer` | int | masked | no | -- |
| `canonical_pointer` | int or `None` | `0` | no | `None` becomes `0` |
| `decode_pointer` | bytes | `0` | yes | `None` |

`arch.mask_pointer` only rewrites the tag byte: arm64 sets it to `0xff`, and the other ports
return the value unchanged. On arm64 it turns NULL into `0xff00000000000000`, so
the other two helpers test for NULL before they mask. `decode_pointer` is tested in
`tests/unit/recovery/test_reads.py` and `canonical_pointer` in
`tests/unit/recovery/layout/test_reads.py`. `read_ptr_at_va` and `phys_word_reader` are covered
only through their callers.
