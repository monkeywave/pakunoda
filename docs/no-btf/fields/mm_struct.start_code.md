---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/arch/base.py
  - src/pakunoda/arch/x86_64.py
  - src/pakunoda/arch/x86_32.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
  - tests/unit/arch/test_init_mm_boundary_aliases.py
---

# `mm_struct.start_code`

In `init_mm`, `start_code` marks the start of the kernel text in the address space that kernel
threads use. Each architecture specifies the linker labels that can identify this address. To
recover the offset, Pakunoda searches for the one word that matches any of these labels.

## At a glance

| | |
|---|---|
| Kernel object | [`start_code`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | Without BTF, leg A uses `init_mm` and at least one label for this role from kallsyms. |
| Architectures | x86_64, aarch64 and x86_32. Each port specifies its own labels. An `unsigned long` occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `boundary`, labels from `ArchDefinition.init_mm_boundary_aliases`) |

Pakunoda records the claim with the layout results. The emitter does not write any `mm_struct`
members to the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of
[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) leaves `start_code`
at zero. Early in boot, `setup_arch` supplies the address. Since v5.14, it has called
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) to set
[`start_code`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L53). The two x86
ports share `arch/x86/kernel/setup.c` and pass
[`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843), whereas
arm64 passes
[`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280).

Earlier kernels assigned the value directly. In v5.13, see
[`start_code`](https://elixir.bootlin.com/linux/v5.13/source/arch/x86/kernel/setup.c#L873) on
x86 and
[`start_code`](https://elixir.bootlin.com/linux/v5.13/source/arch/arm64/kernel/setup.c#L301) on
arm64. The x86 code used the same assignment for
[`start_code`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L937) in
v3.10. For details of the instance and the label, see the
[`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) and the
[`_text` symbol page](../../no-kallsyms/symbols/_text.md).

![The solver compares the words of init_task with symbol addresses to locate individual members. It reads init_mm in the same way.](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule `AnchorRule("mm_struct", "start_code", "init_mm", "boundary", role="start_code")`
requires one match and applies to all supported releases (see
[anchor rules](../reference/anchor-rules.md)). A `boundary` rule compares addresses in the same
way as a `symbol` rule. Since the labels depend on the port, the architecture supplies the names
for each role. The [leg A page](../leg-a-anchors.md#rule-kinds) describes the complete
procedure.

1. From `init_mm`, `_scan_window` reads up to the next symbol in the table or `WINDOW_CAP` (16
   KiB). It applies `arch.mask_pointer` to non-NULL pointer values.
2. For each port, `rule_targets` takes the following names from
   `init_mm_boundary_aliases["start_code"]`.

    | Port | Labels for `start_code` |
    |---|---|
    | aarch64 (the generic set) | `_text`, `_stext` |
    | x86_64 | `_text`, `_stext`, `startup_64` (a third kallsyms name at `_text`) |
    | x86_32 | `_text`, `_stext` |

    The order of the labels in the set has no effect.

3. The function `_symbol_hits` collects the words that match the address of any of these labels.
4. A single match gives an `EXACT` claim with the width of one pointer. The evidence
   `init_mm+0x… == &…` includes every symbol at the matching address.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_mm window) --> B{role label named?}
    B -->|yes| C(count words equal to a label)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(merge with leg B)
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

For `mm_struct.start_code`, the accessor model lists two aarch64 functions and one x86_64
function (see [accessor members](../reference/accessor-members.md)). Since
[Leg B](../leg-b-code-offsets.md) requires two independent functions, it can supply a claim only
on aarch64. The [merge](../index.md#the-merge-rule) combines agreeing claims as `anchor+code`
and retains the `EXACT` tier. If the offsets differ, it drops both claims.

## Details

For the steps common to all boundary rules, see the sections on
[how far the window reads](../leg-a-anchors.md#anchor-window),
[`boundary` rules](../leg-a-anchors.md#kind-boundary) and
[counting hits](../leg-a-anchors.md#counting). Here we examine which labels identify
`start_code`, how many words match and when leg B can confirm the offset.

### Reading `init_mm` and naming the role's labels

**What is read.** Starting at `init_mm`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

The kernel declares
[`start_code`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L922) as
an `unsigned long` on the same line as `end_code`, `start_data` and `end_data`. In v3.10, the
declaration of
[`start_code`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L365) was
the same. Since v5.14,
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) has
written this member once during boot. The caller passes
[`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L122) on
x86 and
[`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L174)
on arm64.

**The check.** The rule
[`AnchorRule("mm_struct", "start_code", "init_mm", "boundary", role=START_CODE_ROLE)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L197)
uses
[`START_CODE_ROLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L135)
with the value `"start_code"`. It specifies no targets of its own, sets `expect` to 1 and
`inner_words` to 0, and applies even when the kernel release is unknown. Neither `since` nor
`until` is set.

The function
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L243-L244)
obtains the names from `init_mm_boundary_aliases`. Both aarch64 and x86_32 use the generic set
`_text` and `_stext`
([`GENERIC_INIT_MM_BOUNDARY_ALIASES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L42)
and
[`x86_32.py#L28-L33`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L28-L33)).
On x86_64, the set also includes `startup_64`
([`x86_64.py#L98-L103`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L98-L103)).

If kallsyms contains none of these names,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
stops before counting matches. On x86_64, it reports *"mm_struct.start_code: target(s)
_stext/_text/startup_64 not in kallsyms"*. The diagnostic lists the names for the port in sorted
order.

**Why this value.** The labels correspond to the addresses that `setup_arch` passes to
`setup_initial_init_mm`. On x86_64, `startup_64` names the first instruction in the image and
provides a third name for the address of `_text`. The rule uses the same window limit as the
other anchors. It needs no additional threshold.

**Pinned by.** The test
[`test_boundary_rules_carry_a_role_and_no_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L135)
checks that the rule specifies a role without explicit targets. For the labels on x86_64 and
aarch64, see
[`test_x86_64_appends_startup_64_and_brk_base`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_init_mm_boundary_aliases.py#L21)
and
[`test_aarch64_resolves_only_the_generic_names`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L640).

### One word equals a label address

**What is read.** The solver compares each word in the window with the addresses of the labels
for this role.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words. If exactly one word matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns its offset to `start_code`. This `EXACT` claim spans one pointer. In the evidence
`init_mm+0x… == &…`,
[`_describe_target`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L350)
lists all symbols at that address, including names outside the set for this role.

With zero or several matches, the solver lists the candidate offsets and reports
*"mm_struct.start_code: expected 1 boundary hit(s) in init_mm, found N (…)"*.

**Why this value.** The function `setup_initial_init_mm` writes the start of the text to a
single member. Thus, `expect` is 1. The solver counts matching words. Several labels can refer
to the same address without increasing the count.

- In this x86_64 layout, `_text` and
  [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L123)
  have the same address. A third name for it is `startup_64`. A word with this value still
  counts once.
- On arm64,
  [`_text`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L170)
  marks the start of the image and precedes `_stext`. The call to
  [`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280)
  in `setup_arch` stores `_stext`. No other member of `init_mm` contains the address of `_text`,
  so this label adds no match.
- The member `end_code` holds `_etext`. This address differs from the start of the text and has
  its own `symbol` rule.

For other values that can occur in any window, see the list of
[decoys](../leg-a-anchors.md#decoys) on the leg A page.

**Illustration.** ![init_mm's words: pgd, two self-pointing list heads, start_code matched to _text through the boundary role, end_code, end_data, brk and user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`_text`, `_stext` and `startup_64` share the image base `0xffffffff81000000`. Only word 31 of
`init_mm`, at `+0xf8`, contains this value. The solver assigns `mm_struct.start_code` an offset
of `+0xf8`, a width of 8 bytes and tier `EXACT`. The evidence ends in
`== &_stext/_text/startup_64`.

**Pinned by.** The test
[`test_alias_sets_match_by_address_and_name_every_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L170)
checks the evidence and
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
checks the offset. Of the `mm_struct` members, only `owner` has a test that asserts the tier.

### Merge with leg B

**What is read.** The solver compares the anchor claim with any claim that leg B made for the
same member. It reads no further bytes.

**The check.** The model for [Leg B](../leg-b-code-offsets.md#code-vote) lists two aarch64
functions and one x86_64 function that access `start_code` (see
[accessor members](../reference/accessor-members.md)). If both legs find the same offset, the
[merge](../leg-b-code-offsets.md#merge-with-leg-a) records `anchor+code` and retains tier
`EXACT`. If the offsets differ, it reports *"mm_struct.start_code: offset disagreement, …; both
dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

The [order witness](../../reference/glossary.md#order-witness) examines only `EXACT` offsets for
the `task_struct` members in its declaration list. If they contradict the declaration order, the
solver withholds all `ORDINAL` claims and skips the population stage and leg B. It keeps every
`EXACT` claim, including `start_code`
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** When two independent sources supply offsets for the same member, the solver
accepts the result only if they agree.

**Illustration.** ![Leg A and leg B claims for one member: agreeing claims merge, disagreeing claims are both dropped](../../assets/diagrams/layout-merge-agree-disagree.svg)

**Worked example** (illustrative). Leg A finds `+0xf8`. If the aarch64 functions in leg B also
give `+0xf8`, the result is one claim with source `anchor+code`. An offset of `+0x100` from leg
B would cause the solver to drop both claims.

**Pinned by.** The tests
[`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and
[`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
cover agreement and disagreement for `comm`. The test
[`test_other_structs_are_ignored`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L120)
shows why the witness ignores `pgd` and `owner`. For `task_struct`,
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
check the effect of an order violation.

## Why the answer is unique

During boot, `setup_arch` writes the start of the text to one member of `init_mm`. In the x86_64
example, `_text` and
[`_stext`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L123)
share an address. On older i386 builds, the two labels can differ. On arm64, `_text` precedes
`_stext`, but only the latter occurs in `init_mm`. Thus, we expect a single match on either
architecture. If a second word matches, the solver rejects both candidates.

### When it declines

- *"init_mm: not in kallsyms"* The solver has no address for `init_mm` and cannot derive one. It
  skips all rules for this instance.
- *"mm_struct.start_code: target(s) _stext/_text/startup_64 not in kallsyms"* The table lacks
  all labels for this role. The list depends on the port. If a port specified no labels, the
  message would contain *"`target(s) <none spelled for role 'start_code'> not in kallsyms`"*.
- *"mm_struct.start_code: expected 1 boundary hit(s) in init_mm, found N (…)"* Either no word or
  several words match a label. The diagnostic lists the candidate offsets.
- *"mm_struct.start_code: offset disagreement, …; both dropped"* The two legs reported different
  offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`arch/base.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py) (`GENERIC_INIT_MM_BOUNDARY_ALIASES`)
- [`arch/x86_64.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py) and [`arch/x86_32.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_init_mm_boundary_aliases.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_init_mm_boundary_aliases.py)
