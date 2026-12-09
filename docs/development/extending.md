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

The chart draws `<readers>` and `READER` as one node. In full, `SYNTHESIS_ORDER` runs nine
entries: `<translation>`, `IMAGE`, `<walker>`, `NAMESPACE`, `<readers>`, `READER`,
`MODULE_HEAD`, `LATE`, `<backstop>`.

`IMAGE` and `MODULE_HEAD` steps hand values to later phases (`MODULE_HEAD` holds only `modules`,
whose head the `LATE` steps bind from), so
[`synthesis.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py)
calls them by name. `NAMESPACE`, `READER` and `LATE` are gap-fill phases: their step classes are
bound and run generically from the table, and `run` returns nothing. A new recovery almost always
belongs in `LATE`. The names in angle brackets publish nothing of their own.

The `<backstop>` refuses every demanded name that is neither published nor explained, so a
demanded name never goes missing in silence. A step that deliberately does not seek a name (the
table already holds it) calls `out.reporter.excuse(name)`, which files nothing but keeps the
backstop off that name; `ModTreeStep` is the example.

**Step class or static-object route.** Decide this first. A demanded name, and an optional name
in the /proc/net or timekeeping set, is recovered by a step class with a `StepSpec` row. An
optional *static object* (`optional_set="static_objects"`, a global that serves one optional
plugin) gets no step class: it gets a route in `_STATIC_OBJECT_ROUTES`
([`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py)),
which the one `StaticObjectsStep` and the static-objects post-merge tier both run. A static
object also needs a BTF config witness (step 3).

**Files to touch.** The authoritative list is the "How to add a recovery" docstring of
[`symbol_synthesis/families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py).
In order:

1. Write the recovery function in `src/pakunoda/recovery/<name>.py`. It must import nothing from
   `families.py`. Return the runtime VA, or `None` and a refusal sentence.
2. For a step class: write it in a `src/pakunoda/symbol_synthesis/` module. It is a frozen
   dataclass with `name: ClassVar[str]`, a classmethod `bind(ctx)` and `run(out)`. `run` calls the
   recovery by its module-global name, so a test can patch it there. Never store the function on
   the step. A static object skips this step.
3. Add one `SymbolFamily` row to `FAMILIES` in `families.py`. Without an `optional_set` the
   family is demanded (`SymbolFamily.demanded`): it opens the caller's demand gate and is swept by
   the refusal backstop. With `optional_set` it joins that existing post-merge tier set instead.
   A BTF witness in `witnesses` (`witnesses=_witnessed(name, struct="...", member=None)`) makes
   the name inapplicable on a build whose BTF lacks that struct or member, not refused. A static
   object must declare one: without it, `config_gate.static_objects_missing` counts the name
   missing on every BTF kernel built without the object, and the tier always runs. The only
   exceptions are objects every kernel builds, listed with a reason in
   `_STATIC_OBJECTS_WITHOUT_WITNESS` in `tests/unit/test_symbol_families.py`.
4. For a step class: add one `StepSpec(step, phase, families)` row to `STEP_SPECS` in
   `synthesis.py`, in the phase whose context `bind` takes (`_LateInputs` for `Phase.LATE`),
   before the `TableEndStep` tail. An `IMAGE` or `MODULE_HEAD` step must also be called explicitly
   in `synthesis.py`. For a static object: append a `_Route` to `_STATIC_OBJECT_ROUTES` instead.
   A route is the tuple `(family key, route label, recovery)`: the label (`"recovery.<name>"`) is
   recorded per name under the `static_object_provenance` metadata key, and the recovery takes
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
   Volatility reads by address only are listed with a reason in `_NAMES_WITHOUT_CONTRACT_ROW`.
6. Write `docs/no-kallsyms/symbols/<name>.md` from `docs/_tools/templates/symbol_page.md`. A page
   shared by several names also needs a `docs_slug` on the family;
   [`docs/_tools/inventory.py`](https://github.com/monkeywave/pakunoda/blob/main/docs/_tools/inventory.py)
   groups the page from it. Give the page a front-matter `technique:` list and run
   `docs/_tools/gen_symbol_index.py`.
7. Update the changed literals in `tests/unit/test_catalog_snapshot.py`:
    - the set the family joins: `EXPECTED_SYNTHESIZABLE_SYMBOLS` (demanded),
      `EXPECTED_PROC_NET_OPTIONAL`, `EXPECTED_TIMEKEEPING_SYMBOLS` or
      `EXPECTED_STATIC_OBJECT_OPTIONAL` (plus `EXPECTED_SCHED_CLASS_SYMBOLS` for a scheduling
      class); an optional name also changes `EXPECTED_OPTIONAL_SYNTHESIZABLE_SYMBOLS`;
    - `EXPECTED_STATIC_OBJECT_TIER_SYMBOLS` for a static object the tier seeks;
    - `EXPECTED_COMPLETION_TARGETS`, always;
    - `EXPECTED_CONFIG_WITNESSES` for a family with `witnesses` (in `FAMILIES` order);
    - `EXPECTED_SYNTHESIS_ORDER` for a new `StepSpec` (a static-object route leaves it alone);
    - `EXPECTED_SYMBOL_PAGES` for a new page or `docs_slug`.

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
| `tests/unit/test_symbol_families.py` | a family no step publishes, a step naming an unknown family, a step after `TableEndStep`, static-object routes that differ from the static-object families the tier seeks, an optional set without exactly one post-merge tier, phases out of run order, a `docs_slug` the inventory does not expect, a family name (demanded or optional) with no `SYMBOL_REQUIREMENTS` row, a sought static object with no BTF witness |
| `tests/unit/test_data_symbols_reporting.py` | a demanded name with no `SYMBOL_REQUIREMENTS` row |
| `tests/unit/test_data_symbols_registry.py` | explicitly called steps that run out of `SYNTHESIS_ORDER` |
| `tests/unit/test_catalog_snapshot.py` | any registry change without an updated literal |
| `tests/docs/test_docs_inventory.py` | a missing or orphan symbol page, a stale symbol index, front-matter paths that do not exist |

## Add a post-merge tier

**When.** A group of names can only be recovered after the symbol table is merged, for example
because the recovery walks from the `init_task` anchor. A tier gap-fills the merged table and does
not run when the synthesis already ran, unless the tier sets a `force_flag` and `--force-recovery`
names it. Only `PROC_NET_TIER` sets one (`proc-net`); the timekeeping and static-objects tiers
cannot be forced. The three tiers today are /proc/net, timekeeping and static objects.

**Files to touch.** Everything lives in
[`pipeline_stages/post_merge_tiers.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py):

1. Write a `missing(inputs: TierInputs) -> frozenset[str]` predicate. An empty set closes the
   demand gate unless the tier is forced.
2. Write a `recover(inputs, missing) -> TierAnswer | str` adapter. Return a `TierAnswer` of
   link-frame symbols and per-name refusals, or a string that says why the tier could not start.
   Call the recovery by this module's global name, so tests can patch it here.
3. Define the tier as a named `TierSpec` constant and append it to `POST_MERGE_TIERS`. The
   pipeline runs every spec in that tuple, in order, through `run_post_merge_tier`. A tier that
   should be forceable sets `force_flag` to a tier name, which must be in `FORCE_RECOVERY_TIERS`
   ([`forced_recovery.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/forced_recovery.py);
   a new name there also changes `EXPECTED_FORCE_RECOVERY_TIERS`). Its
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
    return frozenset(MY_GROUP) - inputs.symbols.keys()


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
covered by `tests/unit/test_pipeline_proc_net_tier.py`, `tests/unit/test_timekeeping_wiring.py`
and `tests/unit/test_force_recovery.py`, which call `run_post_merge_tier(spec, inputs)` directly.
Write the same kind of test for a new tier. If its names belong to an optional family, the
`symbol_sets` snapshots in `test_catalog_snapshot.py` change too.

## Add a no-BTF layout field

**When.** The image has no BTF and Volatility needs a struct member offset that the layout leg does
not yet recover. There are three kinds of rule. Pick the first one that fits.

Check first whether the emitter types the struct (see **Reaching the ISF** below). A rule on a
member that is not in `EMITTED_LAYOUT_MEMBERS`
([`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py))
is recovered and recorded in the run metadata only; it never reaches the profile until the
emitter writes that struct.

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
(`DERIVED_RULE_SYMBOLS`, keyed by rule letter), so a new name only needs its symbol page. The
rule joins `NAMED_DERIVATIONS`, the kallsyms names a derivation fills, only when its `name`
equals its `kallsyms_key`; `kthreadd` (key `kthreadd_task`) does not, because its address feeds
the `kthreadd=` witness instead.

**Reaching the ISF.** A recovered field is written into the profile only if the emitter types it.
For `task_struct`, add the member and its ISF descriptor to `_TASK_MEMBER_TYPES` in
[`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py).
`cred` ids are emitted by `_cred_type`. Any other struct needs emitter code of its own, and its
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
4. If a fixture in `tests/unit/test_isf_validator_golden.py` triggers the new check, its golden
   (`tests/fixtures/golden/isf_validator_golden.json`) shifts and the test fails. Regenerate it
   with `env/bin/python tests/unit/test_isf_validator_golden.py`, as that module's docstring
   says, and review the JSON diff before keeping it.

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
   text base bounds the `init_task` sweep when kallsyms has no `_stext`.

[`arch/mips.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/mips.py) is
the smallest complete example: it implements the seven abstract members and declares its
identity data, and nothing else.

Override a declining default (`paging_format`, `linear_map_va_range`, `default_linear_map_base`,
`kernel_image_va_range`) only with a value read from kernel source or established on real images.
A decline fails closed; a wrong constant does not. `capability_gaps` asks those methods and
reports each one that declines as a `Capability`. `ArchSupport.for_arch` turns no gaps into
`COMPLETE` and any gap into `PARTIAL`, and a `PARTIAL` run carries a caveat for each gap.

**What enforces it.** `tests/unit/arch/test_arch.py` sweeps every distinct registered
architecture (`DISTINCT_ARCHS`, built from `_REGISTRY`), so a new entry joins those tests
automatically. `tests/unit/arch/test_deshift.py` sweeps the same set.
`tests/unit/arch/test_arch_identity_pins.py` checks the identity data. It fails when two ports
share an `e_machine` with the same width and byte order, when ports share a `uname -m` token
but differ in anything other than byte order, and when a pattern overlaps a declared token.
`tests/unit/arch/test_arch_data_tables_pins.py` pins the derived kernel-config, release-flavour
and registry tables entry for entry, so extend its pins when the port adds rows.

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

`arch.mask_pointer` only strips tag bits. On arm64 it turns NULL into `0xff00000000000000`, so
the other two helpers test for NULL before they mask. The helpers are tested in
`tests/unit/recovery/test_reads.py`.
