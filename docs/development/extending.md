# Extending Pakunoda

Use this guide to add a recovery method, a validation check or support for a Linux architecture.
Each section describes when to use the extension, which files to edit and how to test the
change. The examples show the minimum implementation.

Each extension starts with an entry in a table. Pakunoda derives the execution order and the
documentation inventory from these entries. Use the snapshot tests to identify which
expectations need to change.

!!! note "Snapshot tests"
    The tests in
    [`tests/unit/test_catalog_snapshot.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_catalog_snapshot.py)
    compare the symbol, rule and documentation registries with literal values. Most changes
    described here affect at least one of these values. A failure identifies the `EXPECTED_*`
    constant and prints the current registry value. Verify that you intended the change before
    you replace the literal. Update it together with the implementation and run `ruff format` on
    the file.

## Add a symbol recovery (no-kallsyms path)

**When to use it.** Volatility 3 needs a kernel global that you can locate in memory, but the
symbol table omits it. This occurs on kernels with `CONFIG_KALLSYMS_ALL=n` or without kallsyms.
During data-symbol synthesis, a recovery step supplies only missing symbols.

The phase in which a step runs determines what information is available to it.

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

The diagram combines `<readers>` and `READER` in one node. The full sequence has nine stages.
Four markers (`<translation>`, `<walker>`, `<readers>` and `<backstop>`) separate or delimit the
five phases. The 26 entries in `SYNTHESIS_ORDER` comprise 22 step names and these four markers.

The `IMAGE` steps run in a fixed order because later `IMAGE` steps, the walker and `NAMESPACE`
use their results. The only step in `MODULE_HEAD` recovers `modules`, whose list head the `LATE`
steps use as input. For both phases,
[`synthesis.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py)
calls each step by name.

In `NAMESPACE`, `READER` and `LATE`, the code binds and runs the step classes directly from the
table. These steps fill gaps, and `run` returns no value. Most new recoveries belong in `LATE`.
The markers in angle brackets publish no symbols.

At `<backstop>`, Pakunoda records a refusal for each demanded name that has neither an address
nor an explanation. If a step deliberately skips a name because the table already contains it,
call `out.reporter.excuse(name)`. This call prevents a refusal at the backstop without filing a
report. See `ModTreeStep` for an example.

**Choose a step class or a static-object route.** Use a step class and a `StepSpec` entry for a
demanded name or an optional name in the /proc/net or timekeeping set.

For an optional *static object* (`optional_set="static_objects"`) that the post-merge tier
seeks, add a route to `_STATIC_OBJECT_ROUTES` in
[`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py).
Such a global serves one optional plugin. Both `StaticObjectsStep` and the post-merge tier for
static objects run the route. No additional step class is necessary. Also specify the BTF
configuration witness described in step 3.

**Implementation.** The following procedure extends the "How to add a recovery" docstring in
[`symbol_synthesis/families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py)
to include static-object routes.

1. Implement the recovery function in `src/pakunoda/recovery/<name>.py` without importing from
   `families.py`. Return `(runtime_va, reason)`. On success, supply the runtime VA and `""`.
   Otherwise, return `None` and a sentence that explains the refusal.
2. If you need a step class, define it in a module under `src/pakunoda/symbol_synthesis/`. Use a
   frozen dataclass with `name: ClassVar[str]`, a class method `bind(ctx)` and a method
   `run(out)`. In `run`, call the recovery function by its module-global name so that tests can
   patch it. Never store the function on the step. Skip this step for a static object.
3. Add a `SymbolFamily` entry to `FAMILIES` in `families.py`. A family without `optional_set` is
   demanded (`SymbolFamily.demanded`). It can open the caller's demand gate and is subject to
   the refusal backstop. Specify `optional_set` to assign the family to an existing optional set
   and its post-merge tier.

    To check whether a name applies to a build, specify a BTF witness, e.g.
    `witnesses=_witnessed(name, struct="...", member=None)`. When BTF lacks the structure or
    member, Pakunoda skips an optional name without a message. An inapplicable demanded name no
    longer opens the demand gate, but its step must still explain the refusal, as `ModTreeStep`
    does.

    Specify a witness for each static object that the tier seeks. Otherwise,
    `config_gate.static_objects_missing` reports the name as missing on all BTF kernels built
    without that object, causing the tier to run each time. The only exceptions are objects
    present in every build. The list `_STATIC_OBJECTS_WITHOUT_WITNESS` in
    `tests/unit/test_symbol_families.py` gives the reason for each exception.

4. For a step class, add `StepSpec(step, phase, families)` to `STEP_SPECS` in `synthesis.py`
   before the final `TableEndStep`. Choose the phase whose context `bind` accepts, e.g.
   `_LateInputs` for `Phase.LATE`. Call each new `IMAGE` or `MODULE_HEAD` step explicitly in
   `synthesis.py`. If an `IMAGE` entry uses a bare function, register it in `_FUNCTION_STEPS` in
   `tests/unit/test_data_symbols_registry.py`.

    For a static object, append a `_Route` to `_STATIC_OBJECT_ROUTES`. Each route is a tuple
    `(family key, route label, recovery)`. Pakunoda records the label (`"recovery.<name>"`) for
    each name under `static_object_provenance`, or under `routes` in `static_objects_tier` when
    the post-merge tier finds the name. The recovery function accepts one `_StaticObjectInputs`
    (`btf_table`, `reader`, `bodies`, `is_text`, `data_window`, `init_task_va`) and returns two
    dictionaries, `(found, refused)`. If your function returns `(va | None, reason)` for a
    single name, wrap the result with `_single(name, ...)` as in `_prog_idr_route`. The route
    takes its names from the family. Since `StaticObjectsStep` derives its families from
    `STATIC_OBJECT_ROUTE_FAMILIES` in route order, leave `STEP_SPECS` unchanged for this case.

5. Add a `SYMBOL_REQUIREMENTS` entry for **every** name, including optional ones. In
   [`core/vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py),
   use `_sym(...)` in `_REQUIREMENTS`. The ISF generator first looks up the type in this table
   and then in BTF. If both lookups fail, it silently assigns `void`, even to an optional name.
   The tests in `tests/unit/test_symbol_families.py` detect missing entries. The few exceptions
   and their reasons appear in `_NAMES_WITHOUT_CONTRACT_ROW`.
6. Use `docs/_tools/templates/symbol_page.md` to create `docs/no-kallsyms/symbols/<name>.md`. If
   several names share a page, use `<docs_slug>.md` and set `docs_slug` on the family so that
   [`docs/_tools/inventory.py`](https://github.com/monkeywave/pakunoda/blob/main/docs/_tools/inventory.py)
   can group the names. In the front matter, supply lists for `technique:` and `arch:` and valid
   paths for `source:` and `tests:`. Run `docs/_tools/gen_symbol_index.py`.
7. In `tests/unit/test_catalog_snapshot.py`, update the following literals as applicable.
    - Update the set that contains the family, i.e. `EXPECTED_SYNTHESIZABLE_SYMBOLS` (demanded),
      `EXPECTED_PROC_NET_OPTIONAL`, `EXPECTED_TIMEKEEPING_SYMBOLS` or
      `EXPECTED_STATIC_OBJECT_OPTIONAL`. For a scheduling class, also update
      `EXPECTED_SCHED_CLASS_SYMBOLS`. An optional name also changes
      `EXPECTED_OPTIONAL_SYNTHESIZABLE_SYMBOLS`.
    - For a static object that the tier seeks, update `EXPECTED_STATIC_OBJECT_TIER_SYMBOLS`.
    - Include every new name in `EXPECTED_COMPLETION_TARGETS`.
    - If the family has `witnesses`, extend `EXPECTED_CONFIG_WITNESSES` in `FAMILIES` order.
    - A new `StepSpec` changes `EXPECTED_SYNTHESIS_ORDER`. A static-object route leaves it
      unchanged.
    - Record the new page or the additional name on a shared page in `EXPECTED_SYMBOL_PAGES`.

    For a demanded name, also update the set in `test_the_set_is_exactly_these_twenty_seven` in
    `tests/unit/test_data_symbols_reporting.py`.

**Example.** The `sysctl_table_root` step
([`symbol_synthesis/sysctl_root.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sysctl_root.py))
scans the shared data window in `LATE`. The following example uses the same approach.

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

Use `out.one(name, runtime_va, refusal)` to publish a runtime VA. Publication removes the slide
to obtain the link address. If the VA is `None`, Pakunoda records the refusal. If you supply
both an address and a non-empty reason, it logs the reason as a note.

Keep `TableEndStep` last in `STEP_SPECS`. It must see all addresses published during synthesis.
A step after it causes `test_symbol_families.py` to fail.

**Tests.** Use the following checks to identify missing or inconsistent entries.

| Test | What it checks |
|---|---|
| `tests/unit/test_symbol_families.py` | Each family has a publishing step, and all referenced families exist. Phases follow the execution order and `TableEndStep` runs last. Static-object routes match the families sought by the tier, and each required witness is present. Every optional set has exactly one post-merge tier. Families on shared pages specify `docs_slug`. Both demanded and optional names have the required `SYMBOL_REQUIREMENTS` entries. |
| `tests/unit/test_data_symbols_reporting.py` | Every demanded name has a `SYMBOL_REQUIREMENTS` entry. The set of demanded names matches the expected set. |
| `tests/unit/test_data_symbols_registry.py` | Explicit calls follow `SYNTHESIS_ORDER`. |
| `tests/unit/test_catalog_snapshot.py` | The symbol sets, configuration witnesses, `SYNTHESIS_ORDER`, layout rules, force-recovery tiers and documentation inventories match their expected values. |
| `tests/docs/test_docs_inventory.py` | Every symbol page corresponds to an inventory entry and vice versa. The index is current and the paths in the front matter exist. |

## Add a post-merge tier

**When to use it.** Some recoveries require the merged symbol table, e.g. to follow pointers
from `init_task`. A post-merge tier adds the missing names. The three existing tiers cover
/proc/net, timekeeping and static objects.

Once synthesis has run, the pipeline skips these tiers unless `--force-recovery` names a tier
with a `force_flag`. Only `PROC_NET_TIER` defines such a flag (`proc-net`). You cannot force the
timekeeping or static-object tier.

**Implementation.** Define the tier in
[`pipeline_stages/post_merge_tiers.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py).
Steps 3 and 4 also affect `forced_recovery.py`, `families.py` and `keys.py`.

1. Implement `missing(inputs: TierInputs) -> frozenset[str]`. An empty set closes the demand
   gate unless the caller forces the tier.
2. Implement the adapter `recover(inputs, missing) -> TierAnswer | str`. Return a `TierAnswer`
   with link-frame symbols and a reason for each refusal. If the tier cannot start, return a
   string that explains why. Call the recovery by its module-global name so that tests can patch
   it here.
3. Define a named `TierSpec` constant and append it to `POST_MERGE_TIERS`. The pipeline calls
   `run_post_merge_tier` for each entry in tuple order. If callers can force the tier, set
   `force_flag` to a name in `FORCE_RECOVERY_TIERS`
   ([`forced_recovery.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/forced_recovery.py)).
   A new name changes both `EXPECTED_FORCE_RECOVERY_TIERS` and the help for `--force-recovery`.
   Regenerate the CLI reference with `docs/_tools/gen_cli_reference.py`. For `optional_set`, add
   a new `OptionalSet` value and its families to
   [`symbol_synthesis/families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py).
4. In
   [`pipeline_stages/keys.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/keys.py),
   add the metadata key and the provenance string. Document the fields of the record there.

The test `test_run_order_is_proc_net_then_timekeeping_then_static_objects` in
`tests/unit/test_post_merge_tiers_registry.py` compares `POST_MERGE_TIERS` with an expected
tuple. Append the new constant to that tuple and rename the test. The tests also check that the
metadata and timing keys are unique and that the ledger tier and force flag identify valid
`--force-recovery` tiers. The file `tests/unit/test_symbol_families.py` checks that each
`OptionalSet` has exactly one tier.

**Example.**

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

The function `_tier_demand` first checks for BTF. With `real_btf_only`, it requires real BTF. It
then checks whether synthesis has already run and whether `missing` returned an empty set. Only
an explicit `--force-recovery` request matching `force_flag` bypasses the last two checks.

**Tests.** The registry checks in `test_post_merge_tiers_registry.py` and
`test_symbol_families.py` verify the table and the mapping of sets to tiers. They cannot
establish whether `missing` and `recover` handle all cases. For the new tier, test
`run_post_merge_tier(spec, inputs)` directly.

Examples are available in `tests/unit/test_pipeline_proc_net_tier.py`,
`tests/unit/test_timekeeping_wiring.py`, `tests/unit/test_force_recovery.py` and, for static
objects, `tests/unit/test_r242_wiring.py`. If the names belong to an optional family, also
update the `symbol_sets` snapshots in `test_catalog_snapshot.py`.

## Add a no-BTF layout field

**When to use it.** Volatility needs the offset of a structure member, the image lacks BTF and
the layout recovery does not yet identify this member. Choose the first of the three rules below
that applies.

First check whether the emitter defines a type for the member (see **Reaching the ISF**). If the
member is absent from `EMITTED_LAYOUT_MEMBERS` in
[`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py),
Pakunoda records the recovered offset only in the run metadata. To include it in the profile,
extend the emitter.

**Anchor rule.** Use this rule when a word in a static instance equals a known address, a string
or the address of the instance itself. For example, `init_task.fs` equals `&init_fs`. In
[`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py),
add an `AnchorRule` to the appropriate tuple in `ANCHOR_RULES`, e.g. `_TASK_RULES` or
`_MM_RULES`. Use a key of `INSTANCE_STRUCTS` for `instance`.

The type `AnchorKind` describes each `kind`. Refer to the module docstring for `expect`,
`ordinal`, `inner_words` and the version bounds `since` and `until`.

```python
AnchorRule("task_struct", "sighand", "init_task", "symbol", ("init_sighand",)),
AnchorRule("task_struct", "thread_pid", "init_task", "symbol", ("init_struct_pid",), since=(4, 19)),
```

**Population pin.** Some members have no address in kallsyms. If a single slot satisfies the
same condition for every task on the `init_task.tasks` ring, you can identify the member from
the task population. Examples include `pid`, `tgid` and `mm`. Make the following changes in
[`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py).

1. Write a `_pin_*` function that accepts an offset only if exactly one candidate slot remains.
2. In `recover_population_layout`, call the function after all pins whose results it uses.
3. Append `PinSpec(rule, fields, depends_on)` to `POPULATION_PINS`. List every field the pin can
   emit because the documentation inventory reads this table independently of the call sequence.

**Derived instance.** If kallsyms lists only text symbols, it cannot supply the static instance
that an anchor rule needs. Define a `derive_*` function and a refusal prefix in
[`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py).
Append a `DerivedRule` entry to `DERIVED_RULES`.

Choose exactly one input. For a function that reads the `init_task` window, use `from_init_task`
with the `InitTaskDerive` signature `(window, *, arch, placed, reads)`. For a function that
reads kernel data, use `from_data` with the `DataDerive` signature
`(*, arch, symbols, image, dtb_va)`. The type checker mypy verifies the signature. Specifying
both inputs or neither raises `ValueError`.

Each rule's `name` appears automatically in `DERIVED_RULE_SYMBOLS` under its rule letter. For
the documentation inventory, create the symbol page and run `docs/_tools/gen_symbol_index.py`.
Only a rule whose `name` equals its `kallsyms_key` enters `NAMED_DERIVATIONS`, the set of
kallsyms names that derivation can supply. For example, `kthreadd` has the key `kthreadd_task`.
Its address supplies the `kthreadd=` argument to the anchor solver for the `deref_hop` rules.

**Reaching the ISF.** To include a recovered `task_struct` member in the profile, add its name
and ISF descriptor to `_TASK_MEMBER_TYPES` in
[`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py).
For `cred`, `_cred_type` emits only the IDs in `CRED_ID_MEMBERS` and requires a known offset for
`cred.uid`.

For any other member or structure, implement the corresponding emitter and add its members to
`EMITTED_LAYOUT_MEMBERS` in the same module. If the emitter writes the size, also add the
structure name to `EMITTED_SIZED_STRUCTS`. The function `is_emitted_to_isf` in
`docs/_tools/inventory.py` reads both sets. The tests in
`tests/unit/generators/test_vmcoreinfo_types.py` compare them with the actual output. Without a
type in the emitter, the field remains in the run metadata.

**Documentation.** Copy `docs/_tools/templates/field_page.md` to
`docs/no-btf/fields/<struct>.<member>.md`. Update the table in `docs/no-btf/fields/index.md`
manually. Then run `docs/_tools/gen_layout_tables.py` to generate
`docs/no-btf/reference/anchor-rules.md` from `ANCHOR_RULES`.

**Tests.** Check the inventory, the registry snapshots and the emitted types.

| Test | What it checks |
|---|---|
| `tests/docs/test_docs_inventory.py` | All fields have pages, the anchor table is current, the population fields match the claims and every derived rule has a symbol page. |
| `tests/unit/test_catalog_snapshot.py` | The ordered snapshots match `EXPECTED_ANCHOR_RULES`, `EXPECTED_NAMED_DERIVATIONS`, `EXPECTED_DERIVED_RULE_SYMBOLS`, `EXPECTED_POPULATION_FIELDS`, `EXPECTED_SIZE_FIELDS`, `EXPECTED_FIELD_PAGES` and, for derived symbols, `EXPECTED_SYMBOL_PAGES`. Each anchor rule uses one positional tuple in `AnchorRule` field order (`struct`, `member`, `instance`, `kind`, `targets`, `since`, `until`, `expect`, `ordinal`, `inner_words`, `width`, `role`). |
| `tests/unit/generators/test_vmcoreinfo_types.py` | The members and sizes in the ISF agree with `EMITTED_LAYOUT_MEMBERS` and `EMITTED_SIZED_STRUCTS`. |

## Add a validation check

Choose the type of check according to which result it can invalidate.

**Built-in check.** Pakunoda runs the built-in checks on every profile it emits. To add one,
edit
[`generators/isf_validator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_validator.py).

1. Write a function that accepts a `CheckContext` and yields `(Severity, message)` pairs. Apply
   the decorator `_builtin("isf.<name>")`. The prefix `isf.` is reserved for built-in checks.
2. Insert the function into `_BUILTIN_CHECKS`. The order in this tuple determines both the
   execution order and the order of the findings.
3. Add the name to `EXPECTED_BUILTIN_NAMES` in `tests/unit/test_isf_validator_checks.py`.
4. Check whether a JSON fixture under `tests/fixtures/` (up to 5 MiB) or an entry in `VARIANTS`
   in `tests/unit/test_isf_validator_golden.py` triggers the new check. If so, the result
   differs from `tests/fixtures/golden/isf_validator_golden.json` and the test fails. As
   described in the module docstring, regenerate the file with
   `env/bin/python tests/unit/test_isf_validator_golden.py`. Use an installation with the
   compiled schema backend because the file records the backend. Review the changes to the JSON
   before accepting them.

```python
@_builtin("isf.pointer-base-type")
def _check_pointer_base_type(context: CheckContext) -> Iterator[_Issue]:
    if "pointer" not in context.isf["base_types"]:
        yield Severity.ERROR, "Missing 'pointer' base type (required for arch detection)"
```

During extraction, Pakunoda calls `validate_isf(isf, check_schema=...)` without additional
checks. A built-in finding of severity `ERROR` sets `is_valid` to false for the emitted profile.

**User-supplied check.** When using the library, define a check with `@check` from
`pakunoda.checks`. Pass it to `pakunoda.isf.validate(isf, checks=[...])` or register it with
`register_check`. If `checks` is `None`, `validate` runs the registered checks. They run after
the built-in checks and only if all required sections are present. An exception in a check
produces an `ERROR` finding.

A user check can invalidate the `ValidationResult` returned by `pakunoda.isf.validate`. It
cannot cause extraction to fail. The pipeline's own validation never reads the registry.

After a successful extraction has published the profile, `extract_isf(checks=...)` runs the
supplied checks or, if `checks` is `None`, the registered ones. These checks are advisory. The
findings appear in `PipelineResult.validation_findings`, `errors` and `warnings`, while
`success` and `loadability` remain unchanged. For the context fields, findings and registration
rules, see [Writing a check](../library/checks.md).

## Add an architecture

**When to use it.** Add a port if you need to analyse Linux images for an architecture that
Pakunoda does not yet model.

Each port requires a subclass of `ArchDefinition` and entries in a few other tables. The figure
shows which pipeline stage reads each part. Follow the steps in order. The subsequent sections
describe optional hooks, encodings, the instruction decoder and the code outside `arch/` that
depends on the architecture.

![What a port consists of. Left: the ArchDefinition subclass, with the seven required members, the identity data and eight optional hook groups with their defaults. Right: the tables outside the subclass, from _PORTS to _STRATEGIES. Middle: the pipeline stage each part feeds. A dashed band lists what is generic and needs no port work: the absolute and base-relative kallsyms forms, the three __ksymtab layouts, the tracepoint layouts and BTF parsing.](../assets/diagrams/extending-arch-port.svg)

1. Create `src/pakunoda/arch/<name>.py` and subclass `ArchDefinition` from
   [`arch/base.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py).
   Implement all seven abstract members, i.e. `name`, `pointer_size`, `endianness`, `page_size`,
   `btf_scan_regions`, `kallsyms_scan_regions` and `kernel_text_vaddr_range`. The remaining
   members provide a generic result or decline.
2. Add a singleton to `_PORTS` in
   [`arch/registry.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/registry.py).
   Pakunoda builds `_REGISTRY` from each port's `name` and `name_aliases`. The aliases give
   `get_arch` additional lower-case spellings such as `amd64`. The import fails if a name or
   alias contains upper-case letters or if a spelling occurs more than once. A subclass inherits
   its parent's class data. Declare `name_aliases` again for the new port, as ARM32BE and the
   MIPS BE ports do.
3. Declare the identifiers found in a dump as class attributes. Both `arch/detection.py` and
   `arch/machine.py` iterate over `registered_archs()` and require no further changes for these
   attributes.
    - `elf_machines` lists the ELF `e_machine` values (`EM_*`). If several ports share a value,
      Pakunoda reads `EI_CLASS` to distinguish widths and `EI_DATA` to distinguish byte orders.
      It reads each field only if the corresponding property differs.
    - `image_header_magics` lists `(offset, magic)` pairs in the first 64 bytes of a raw kernel
      image. Pakunoda checks them after the ELF header.
    - `uname_machines` lists exact `uname -m` tokens. Ports that share a token must set
      `uname_family` and may differ only in byte order. In this case, `read_machine` identifies
      the width but leaves the byte order open, as it does for MIPS.
    - `uname_machine_pattern` matches a complete token in an open family of names, e.g. `armv7l`
      on ARM. A token resolved by the pattern does not retain a supplied PAE reading.

    By default, all four attributes are empty. A token outside the declared sets can still
    identify a port if it equals a spelling in the registry.

4. Supply the following attributes for the other tables derived from `registered_archs()`.
    - `kconfig_family` identifies the `arch/` family in the embedded `.config`, e.g. `"x86"`,
      `"arm64"` or `"mips"`. In
      [`arch/kernel_config.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/kernel_config.py),
      `_FAMILY_ARCHS` uses the key `(kconfig_family, pointer_size, endianness)`. Ports in one
      family must therefore differ in width or byte order. For a new family, add an entry to
      `_FAMILIES` with the `CONFIG_` key and the properties that this key alone determines.
      Remove any previous entry for the port from `_UNMODELLED`. In
      [`arch/machine.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/machine.py),
      also remove its `uname -m` tokens from `KNOWN_UNMODELLED_MACHINES`. The identity tests
      reject any overlap.
    - `release_flavours` lists complete components of Debian or Ubuntu release strings, e.g.
      `amd64` in `6.1.0-28-amd64`. The module `arch/detection.py` derives
      `RELEASE_FLAVOUR_ARCHITECTURES` from these components. If two ports claim the same
      component, the import fails.

    A banner can name several architectures. Since the precedence depends on all ports,
    `arch/detection.py` keeps a single, manually maintained table, `_BANNER_RULES`. Insert the
    new rule at the appropriate position in this table.

5. If the port supports a hardware anchor, add a strategy to `_STRATEGIES` in
   [`recovery/hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py)
   under the port's `name`. For example, x86_64 uses the IDT and aarch64 uses the exception
   vectors. Without an entry, `carve_hardware_anchors` returns `None`. If kallsyms also lacks
   both `_stext` and `_text`, no text base limits the search for `init_task`.

For a minimal example, see
[`arch/mips.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/mips.py).
Each port in this module implements only the seven abstract members and declares its identity
data. This gives it `PARTIAL` support (see [Support levels](#arch-support-levels)).

Override `paging_format`, `linear_map_va_range` or `default_linear_map_base` only if you can
establish the value from kernel source or real images. An unsupported operation stops the
affected step. An incorrect constant can produce an incorrect result without a refusal.

By default, `kernel_image_va_range` spans `kernel_text_vaddr_range`. If that range extends
beyond the image, override the default as x86_32 and aarch64 do. The method `capability_gaps`
checks all four methods and reports a `Capability` for each that returns `None` (see
[Support levels](#arch-support-levels)).

**Tests.** Both `tests/unit/arch/test_arch.py` and `tests/unit/arch/test_deshift.py` cover every
registered architecture in `DISTINCT_ARCHS`, which Pakunoda derives from `_REGISTRY`. A new port
automatically participates in both tests.

The checks in `tests/unit/arch/test_arch_identity_pins.py` reject ports that share an
`e_machine` value, width and byte order. They also reject a shared `uname -m` token if the ports
differ in more than byte order, or a pattern that overlaps a declared token. Update the expected
entries in `tests/unit/arch/test_arch_data_tables_pins.py` for each new row in the kernel
configuration, release flavour and registry tables.

### Optional hooks and their defaults {#arch-hook-groups}

The module
[`arch/base.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py)
supplies a default for each non-abstract member of `ArchDefinition`. Depending on the hook, this
default either provides a generic result or declines with `None`, an empty tuple, `0` or a
`no_decoder` result. A decline causes the calling step to refuse the operation. Override a hook
only when the port requires different behaviour.

| Group | Hooks | What the default does |
|---|---|---|
| Address space | `kernel_va_range`, `mask_pointer`, [`kernel_image_va_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L455), `linear_map_va_range`, `default_linear_map_base`, `module_va_range`, `max_kernel_text_span`, `cacheline_alignment_floor`, `boots_from_device_tree` | Both kernel VA ranges span `kernel_text_vaddr_range`. The mask leaves pointers unchanged, the cache-line minimum of 1 excludes no candidates and the DTB scan is enabled. The defaults decline to supply the linear map, its base, the module range or the text extent. |
| Image delta and paging | [`va_bits_from_vmcoreinfo`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L628), `image_delta_from_vmcoreinfo`, `fixed_image_delta`, `image_delta_from_phys_base`, `image_delta_witness_symbol`, `paging_format`, `self_tested_va_bits`, `text_from_stext` | All hooks decline. The port obtains no address width from [vmcoreinfo](../reference/glossary.md#vmcoreinfo), supplies no [image delta](../reference/glossary.md#image-delta) or witness, performs no page-table walk and cannot derive `_text` from `_stext`. |
| KASLR and link bases | [`default_stext`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L509), `default_kernel_base`, `kaslr_alignment`, `max_kaslr_offset`, `kimage_vaddr_candidates`, `select_kimage_vaddr_candidates`, `link_text_bases`, `resolve_kaslr`, `resolve_kimage`, `runtime_kernel_image_va_range`, the de-shift helpers | The [slide](../reference/glossary.md#slide) equals `_stext` (or `_text` if necessary) minus `default_stext`. It must be non-negative and a multiple of [`kaslr_alignment`](../reference/thresholds.md#kaslr-alignment-x86-64) (2 MiB). Without [link bases](../reference/glossary.md#link-base), the scanner rejects self-relative kallsyms tables. |
| Symbol encodings | [`has_absolute_percpu`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L518), `modversions_relative_crcs_before`, `percpu_symbols_zero_based` | These options are disabled. The port uses plain base-relative kallsyms offsets, absolute `__kcrctab` CRCs and per-CPU symbols in the [link frame](../reference/glossary.md#link-frame). |
| Required symbols | [`inapplicable_required_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L586), `required_symbol_aliases`, `init_mm_boundary_aliases` | The port requires all applicable names, supplies no aliases and uses the generic `init_mm` boundary labels. It can only append to these labels. |
| Donor selection | [`unsettled_build_flavour`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L575) | The default `None` assumes a single build per release. The x86_32 port overrides this for PAE. |
| Instruction decoder | [`decode_data_references`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L897), `sweep_data_references`, `decode_field_accesses`, `current_task_symbols`, `arg_registers`, `syscall_bound_functions`, `entry_preamble_end`, `constant_return` | The three decoding methods return `no_decoder`. The tuples are empty, the preamble ends at 0 and the port reads no stub constant. |
| Formats and gaps | [`btf_magic_bytes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L961), `struct_format`, `pointer_format`, `capability_gaps` | The formats depend on `endianness` and `pointer_size`. Hooks that decline determine `capability_gaps`. Only x86_32 overrides it to include the PAE gap. |

### Encodings: generic or per-port {#arch-encodings}

The scanner determines the address encoding from the
[kallsyms](../reference/glossary.md#kallsyms) table itself (see
[Three ways to store an address](../how-it-works/kallsyms.md#three-ways-to-store-an-address)).
Two architecture hooks still affect decoding. First, `has_absolute_percpu` enables the
`KALLSYMS_ABSOLUTE_PERCPU` sign rule when the table contains negative entries. Only x86_64 sets
it to True
([`x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L320),
[`_resolve_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L4394)).
This hook also identifies a value outside the kernel VA range as a per-CPU offset
([`is_percpu_encoded`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/symbol_invariants.py#L107)).

Second, a self-relative table (Linux 7.0) requires one of the port's `link_text_bases`. If this
list is empty, the scanner logs that the port "models no link text base" and rejects the table
([`kallsyms_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L4256)).

Two further properties depend on the kernel port. Only x86_64 sets `percpu_symbols_zero_based`
to True
([`x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L324)).
This setting assumes that the linker places `.data..percpu` at address zero, in which case each
per-CPU symbol already gives its offset. Pakunoda still rejects this convention if kallsyms
places `__per_cpu_start` at a kernel VA. If `percpu_symbols_zero_based` is `False`, the
[per-CPU convention](../reference/glossary.md#per-cpu-convention) uses the link frame
([`percpu.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L130)).

The hook `modversions_relative_crcs_before` specifies the release before which the port stored
[`__kcrctab`](../reference/glossary.md#modversions-crc) entries as self-relative `s32` values
(`CONFIG_MODULE_REL_CRCS`, 4.10 to 5.18). No registered port sets this hook. Consequently,
Pakunoda reads each `u32` entry as an absolute CRC
([`kcrctab.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py#L793)).

Pakunoda checks for [PREL32](../reference/glossary.md#prel32) independently of the architecture.
On every port, the [`__ksymtab` carve](../no-kallsyms/index.md#ksymtab-carve) compares `abs64`,
`prel32_v2` and `prel32_v3` and keeps the layout with the most entries
([`_candidate_tables`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1000)).
For `__tracepoints_ptrs`, Pakunoda tries PREL32 first. It considers the absolute layout only if
the image delta is known
([`carve_tracepoint_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L937)).
Both methods use the port's `endianness` and `pointer_size` and check the addresses against
`kernel_image_va_range`.

### Instruction decoders {#arch-decoders}

[Code-anchored](../reference/glossary.md#code-anchored) recovery and
[leg B](../no-btf/leg-b-code-offsets.md) of the no-BTF path obtain addresses and field offsets
from decoded function bodies. The eight hooks on `ArchDefinition` implement the decoder without
a separate registry. The x86_64 and aarch64 ports delegate to the pure modules
[`arch/decode_x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_x86_64.py)
and
[`arch/decode_aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/decode_aarch64.py),
respectively (see
[`x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L156)
and
[`aarch64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/aarch64.py#L305)).

All other ports inherit
[`no_decoder`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/data_refs.py#L123),
an empty, incomplete result with the reason *"no decoder for &lt;name&gt;"*. Until you implement
`decode_<name>.py` and override the hooks, the affected recovery methods decline. See
[technique families](../no-kallsyms/symbols/index.md#technique-families) for the corresponding
symbols.

The tests in `tests/unit/arch/test_sweep_contract.py` check that ports without a decoder return
`no_decoder` and that the others delegate to their respective modules. For leg B, also add a
section for the port to the
[accessor model](../no-btf/leg-b-code-offsets.md#the-accessor-model).

### Per-architecture code outside `arch/` {#arch-outside-code}

Some code and data outside `arch/` also depend on the architecture. The last column describes
the behaviour when a new port has no entry.

| Location | Purpose | Behaviour for a new port |
|---|---|---|
| [`recovery/hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L695) `_STRATEGIES` | Locate the [hardware anchor](../reference/glossary.md#hardware-anchor) (IDT or exception vectors). | The port has no hardware carve, IDT geometry or gate-table validator (step 5). |
| [`core/vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L45) `ARCH_X86_64`, `ARCH_AARCH64` | Restrict entries with `_X86_64_ONLY` or `_AARCH64_ONLY` (e.g. `page_offset_base` and `idt_table`) and specify types by architecture (`vmemmap_base`, `crash_notes`). | A restricted entry does not apply ([`scope_applies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L173)). For an architecture-specific type, [`resolve_symbol_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L2225) returns `None`. Add a scope constant and the entries for your port. |
| [`profile_probe.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py#L534) `_calibrate_direct_map` | Calibrate the direct map for the cycle check on the donor profile. | The function returns `None` and the cycle check is inconclusive. |
| [`recovery/accessor_model.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/accessor_model.py#L168) `AccessorModel.has_arch` | Provide a section for each architecture in the [accessor model](../no-btf/leg-b-code-offsets.md#the-accessor-model) for leg B (currently `x86_64` and `aarch64`). | Leg B refuses with *"code leg: the accessor model has no functions for {arch}"*. |
| [`pipeline_stages/discovery.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L500) `_bind_cascade_arch` | Select a default if no source identifies the architecture. | The pipeline selects x86_64 and warns *"Could not detect architecture; defaulting to x86_64. Specify --arch if this is wrong."* |

During development, pay particular attention to the last row. If the tables do not yet identify
the new port, Pakunoda continues as x86_64 and issues the warning. Check `arch_verdict` in the
run metadata to see what the image itself established (see
[Binding the architecture](../how-it-works/architecture.md#binding-the-architecture)).

Within `arch/`, you can add a token to `_ARCH_NAME_RULES` in
[`arch/btf_names.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/btf_names.py#L62)
so that a BTF string section can identify the port. Remember to remove the port's `uname -m`
tokens from `KNOWN_UNMODELLED_MACHINES` as described in step 4.

### Support levels {#arch-support-levels}

The four values of
[`ArchSupport`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L71)
distinguish registered ports (`COMPLETE` and `PARTIAL`), recognised Linux ports without a
definition in this build (`UNIMPLEMENTED`) and images for which the evidence identifies no
unique architecture (`UNKNOWN`).

Pakunoda can identify an unimplemented port in three ways. For `uname -m`,
`KNOWN_UNMODELLED_MACHINES` lists 29 spellings, including `riscv64` and `s390x`. An embedded
`.config` can identify the families `aarch64_be`, `riscv64` and `riscv32`. BTF supplies the
names for `powerpc`, `riscv` and `s390`. The verdict's `decline_reason` identifies the port.
Without `--arch`, the run still selects x86_64 as described above.

For a registered port,
[`ArchSupport.for_arch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/evidence.py#L96)
returns `COMPLETE` if `capability_gaps` is empty and `PARTIAL` otherwise. At the default address
width, the port must therefore supply `paging_format`, `linear_map_va_range`,
`default_linear_map_base` and `kernel_image_va_range` to qualify for `COMPLETE`. In a `PARTIAL`
run, `arch_caveats` in the metadata contains one entry for each gap
([`_publish_arch_caveats`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L333)).
See [Supported architectures](../how-it-works/architecture.md#supported-architectures) for the
current classification.

**`COMPLETE` refers only to address translation.** The hardware anchor, decoder, accessor model
and architecture-specific contract entries require separate implementations and do not affect
this classification.

## Shared helpers to reuse

Use the reader protocols and pointer helpers in
[`core/reads.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/reads.py)
for all recovery methods. Accept a protocol in the function signature so that a test can supply
a simulated reader.

| Name | Purpose |
|---|---|
| `ModuleReads` | Read `ptr`, `raw` or `u32` at a runtime VA. A failed read returns `None`. A NULL pointer returns `0`. |
| `WordReads` | Extend `ModuleReads` with `word`. This method returns any value as read, including values that `ptr` rejects as invalid pointers. |
| `HalfwordReads` | Extend `ModuleReads` with `u16`. |
| `PointerMasking`, `KernelVaArch` | Expose only the architecture property that a helper needs, so a test can supply a stub. |
| `read_ptr_at_va(va, read_ptr, va_to_phys)` | Read a pointer at the physical address corresponding to a VA. Return `None` on failure. |
| `phys_word_reader(dump, arch, swallow=...)` | Read unmasked words at physical addresses. Only exceptions listed in `swallow` produce `None`. |

Choose the pointer helper according to the input and the required checks.

| Helper | Input | NULL | Kernel-VA test | Failure |
|---|---|---|---|---|
| `arch.mask_pointer` | int | masked | no | -- |
| `canonical_pointer` | int or `None` | `0` | no | `None` becomes `0` |
| `decode_pointer` | bytes | `0` | yes | `None` |

The method `arch.mask_pointer` modifies only the tag byte. On arm64, it sets this byte to
`0xff`. Other ports return the value unchanged. Since masking a NULL pointer on arm64 produces
`0xff00000000000000`, both `canonical_pointer` and `decode_pointer` check for NULL first.

The tests for `decode_pointer` are in `tests/unit/recovery/test_reads.py`. Those for
`canonical_pointer` are in `tests/unit/recovery/layout/test_reads.py`. Only the tests of their
callers cover `read_ptr_at_va` and `phys_word_reader`.
