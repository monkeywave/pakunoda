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

# `mm_struct.brk`

The member `brk` holds the current end of the heap. In `init_mm`, it records the end of the
kernel image as determined during early boot. Pakunoda searches for the one word that matches a
linker label for the `brk` role on this architecture.

The contracts for `linux.proc.Maps` and `linux.malware.malfind.Malfind` in
`core/vol3_contract.py` use `mm_struct.brk` to identify the `[heap]` mapping of a process.

## At a glance

| | |
|---|---|
| Kernel object | [`brk`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L923) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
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
[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) leaves `brk` at
zero. Early in boot, `setup_arch` supplies its value. Since v5.14, it has called
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) to set
[`brk`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L56). The two x86 ports share
`arch/x86/kernel/setup.c` and pass
[`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843),
whereas arm64 passes
[`_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280).

On x86, `_brk_end` is a variable. The kernel stores its *value* in `brk`. This value starts at
`__brk_base` and changes only if the kernel reserves pages in the brk area during early boot.

On x86_32, the kernel always reserves such pages. The function
[`mk_early_pgtbl_32`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head32.c#L128)
builds the first page tables at `__brk_base` and advances
[`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head32.c#L144) past
them. The assembly code in v3.10 already updated
[`_brk_end`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/head_32.S#L230) in
this way.

Before v5.14, the ports assigned the value directly. In v5.13, see
[`brk`](https://elixir.bootlin.com/linux/v5.13/source/arch/x86/kernel/setup.c#L876) on x86 and
[`brk`](https://elixir.bootlin.com/linux/v5.13/source/arch/arm64/kernel/setup.c#L304) on arm64.
The x86 code used the same assignment for
[`brk`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/setup.c#L940) in v3.10.
The [`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) describes the instance.

![The solver compares the words of init_task with symbol addresses to locate individual members. It reads init_mm in the same way.](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule `AnchorRule("mm_struct", "brk", "init_mm", "boundary", role="brk")` requires one match
and applies to all supported releases (see [anchor rules](../reference/anchor-rules.md)). A
`boundary` rule compares addresses in the same way as a `symbol` rule. Since the labels depend
on the port, the architecture supplies the names for each role. The
[leg A page](../leg-a-anchors.md#rule-kinds) describes the complete procedure.

1. From `init_mm`, `_scan_window` reads up to the next symbol in the table or `WINDOW_CAP` (16
   KiB). It applies `arch.mask_pointer` to non-NULL pointer values.
2. For each port, `rule_targets` takes the following names from
   `init_mm_boundary_aliases["brk"]`.

    | Port | Labels for `brk` |
    |---|---|
    | aarch64 (the generic set) | `_end` |
    | x86_64 | `_end`, `__brk_base` |
    | x86_32 | `_end`, `__brk_base` |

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

For `mm_struct.brk`, the accessor model lists one aarch64 function and no x86_64 function (see
[accessor members](../reference/accessor-members.md)). Since [Leg B](../leg-b-code-offsets.md)
requires two independent functions to agree, a single vote results in a refusal.

## Details

For the steps common to all boundary rules, see the sections on
[how far the window reads](../leg-a-anchors.md#anchor-window),
[`boundary` rules](../leg-a-anchors.md#kind-boundary) and
[counting hits](../leg-a-anchors.md#counting). Here we examine which labels can identify `brk`
and how early page allocations affect the result.

### Reading `init_mm` and naming the role's labels

**What is read.** Starting at `init_mm`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

The kernel declares
[`brk`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L923) as an
`unsigned long` on the same line as `start_brk` and `start_stack`. In v3.10, the declaration of
[`brk`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L366) was the
same. Since v5.14,
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) has
set [`brk`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L56) during boot. On x86,
the caller passes the *value* of `_brk_end` to
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843).
On arm64, it passes the address of
[`_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L330).

**The check.** The rule
[`AnchorRule("mm_struct", "brk", "init_mm", "boundary", role=BRK_ROLE)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L200)
uses
[`BRK_ROLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L136)
with the value `"brk"`. It specifies no targets or release limits (`since` or `until`). The
values of `expect` and `inner_words` are 1 and 0, respectively.

The function
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L243-L244)
obtains the names from `init_mm_boundary_aliases`. On aarch64, the generic set contains only
`_end`
([`GENERIC_INIT_MM_BOUNDARY_ALIASES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L42)).
Both x86_64
([`x86_64.py#L98-L103`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_64.py#L98-L103))
and x86_32
([`x86_32.py#L28-L33`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L28-L33))
add `__brk_base`, since they share `arch/x86/kernel/setup.c`.

If kallsyms contains none of the labels,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
stops. On x86, it reports *"mm_struct.brk: target(s) __brk_base/_end not in kallsyms"*. On
aarch64, the message lists only `_end`.

**Why this value.** The x86 kernel initialises
[`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L76) to
`__brk_base`. This label matches the stored value until the kernel reserves pages in the brk
area. On arm64, the kernel stores the address of `_end`. The rule uses the same window limit as
the other anchors and needs no additional threshold.

On x86_32, the kernel always advances `_brk_end` before `setup_arch` stores it (see
[What it is in the kernel](#what-it-is-in-the-kernel)). Even if kallsyms contains the labels,
neither matches the stored value. If no other word in the window matches either label, the rule
reports zero matches.

**Pinned by.** The tests
[`test_x86_32_keeps_brk_base_as_the_shared_setup_c_implies`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_init_mm_boundary_aliases.py#L35),
[`test_x86_64_appends_startup_64_and_brk_base`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/arch/test_init_mm_boundary_aliases.py#L21)
and
[`test_aarch64_resolves_only_the_generic_names`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L640)
check the label sets only. No test applies the x86_32 rule after the kernel has advanced
`_brk_end`.

### One word equals a label address

**What is read.** The solver compares each word in the window with the addresses of the labels
for this role.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words. If exactly one word matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns its offset to `brk`. The `EXACT` claim spans one pointer. In the evidence
`init_mm+0x… == &…`,
[`_describe_target`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L350)
lists all symbols at this address. Thus, the evidence can include `__bss_stop` even though the
rule does not specify it.

With zero or several matches, the solver reports *"mm_struct.brk: expected 1 boundary hit(s) in
init_mm, found N (…)"*.

**Why this value.** The function `setup_initial_init_mm` writes the heap end to a single member,
so `expect` is 1. Whether the word matches depends on the address at the time of the assignment.

On x86,
[`extend_brk`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L195)
allocates pages in the brk area and advances
[`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L207). If the
allocation precedes the assignment in `setup_arch`, the stored value lies between
[`__brk_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L410)
and
[`__brk_limit`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L413).
It no longer matches a listed label. With zero matches, the solver refuses the assignment. On
x86_32, the first page tables always advance the value.

On x86,
[`_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmlinux.lds.S#L417) lies
after `__brk_limit`, so it cannot match the initial value at `__brk_base`. For other values that
can occur in any window, see the list of [decoys](../leg-a-anchors.md#decoys) on the leg A page.

**Illustration.**
![In an x86_64 image, __bss_stop and __brk_base share an address. The brk area extends to __brk_limit, followed by _end. The solver identifies init_mm.brk when it contains __brk_base. Once _brk_end advances, neither label matches.](../../assets/diagrams/anchor-brk-area.svg)

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`__brk_base` and `__bss_stop` share the address `0xffffffff82400000`. This is the image base
plus `0x1400000`. Only word 35 of `init_mm`, at `+0x118`, contains this value.

The solver assigns `mm_struct.brk` an offset of `+0x118`, a width of 8 bytes and tier `EXACT`.
The evidence ends in `== &__brk_base/__bss_stop`. If `_brk_end` had advanced to
`0xffffffff82403000` (illustrative), no word would match.

**Pinned by.** The test
[`test_alias_sets_match_by_address_and_name_every_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L170)
checks the evidence and
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
checks the offset. No test covers an increase in `_brk_end`. The test
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
illustrates the same count refusal for `cred`.

### Merge with leg B

**What is read.** The solver compares the anchor claim with any claim that leg B made for the
same member. It reads no further bytes.

**The check.** The model for [Leg B](../leg-b-code-offsets.md#code-vote) lists one aarch64
function and no x86_64 function that accesses `brk` (see
[accessor members](../reference/accessor-members.md)). Since two functions must agree, only the
anchor can supply this offset.

If leg B could supply a claim, the [merge](../leg-b-code-offsets.md#merge-with-leg-a) would
combine agreeing offsets as `anchor+code`. For different offsets, it would report
*"mm_struct.brk: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

The [order witness](../../reference/glossary.md#order-witness) examines only `EXACT` offsets for
the `task_struct` members in its declaration list. If they contradict the declaration order, the
solver withholds all `ORDINAL` claims and skips the population stage and leg B. It keeps every
`EXACT` claim, including `brk`
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** When two independent sources supply offsets for the same member, the solver
accepts the result only if they agree.

**Illustration.** ![Leg A and leg B claims for one member: agreeing claims merge, disagreeing claims are both dropped](../../assets/diagrams/layout-merge-agree-disagree.svg)

**Worked example** (illustrative). Leg A finds `brk` at `+0x118`. On aarch64, one function in
leg B reads the same offset. A single vote is insufficient, so the solver keeps the claim at
`+0x118` with source `anchor`.

**Pinned by.** For a single vote, see
[`test_single_function_is_refused_even_with_anchor_corroboration`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_accessors.py#L143)
(`task_struct.pid`). The test
[`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
covers conflicting offsets for `comm`. The witness ignores `pgd` and `owner`
([`test_other_structs_are_ignored`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L120)).
For `task_struct`,
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
check the effect of an order violation.

## Why the answer is unique

The function `setup_arch` writes the heap end to one member of `init_mm`. On x86, this member
receives the value of
[`_brk_end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L76). Both
x86 ports include `__brk_base` in their label sets because this is the initial value.

If the kernel reserves pages in the brk area before the assignment, the value advances past
`__brk_base` and can fail to match either label. This always occurs on x86_32. The solver
requires exactly one match. It refuses the assignment if no word matches or if a second word
contains a candidate address.

### When it declines

- *"init_mm: not in kallsyms"* The solver has no address for `init_mm` and cannot derive one. It
  skips all rules for this instance.
- *"mm_struct.brk: target(s) __brk_base/_end not in kallsyms"* The table lacks all labels for
  this role. The list depends on the port. If a port specified no labels, the message would
  contain *"`target(s) <none spelled for role 'brk'> not in kallsyms`"*.
- *"mm_struct.brk: expected 1 boundary hit(s) in init_mm, found N (…)"* Either no word or
  several words match a label. The diagnostic lists the candidate offsets.
- *"mm_struct.brk: offset disagreement, …; both dropped"* The two legs reported different
  offsets. With the bundled accessor model, leg B cannot claim `brk`, so this refusal does not
  occur.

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
