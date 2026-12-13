---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/sizes.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `mm_struct.user_ns`

The pointer `user_ns` identifies the user namespace in which the kernel created an address
space. From v4.10 onwards, Pakunoda searches `init_mm` for the one word that points to
`init_user_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L954) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | Without BTF, leg A needs a known release, the address of `init_mm` and the address of `init_user_ns` from kallsyms or the `__ksymtab` search. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | From v4.10 (`since=(4, 10)`). Earlier kernels lack this member. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

Pakunoda records the claim with the layout results. The emitter does not write any `mm_struct`
members to the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of
[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) points
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L45) to the root user
namespace, `&init_user_ns`. The kernel added the member and its initialiser in v4.10. Compare
[`user_ns`](https://elixir.bootlin.com/linux/v4.10/source/mm/init-mm.c#L25) in v4.10 with
[`init_mm`](https://elixir.bootlin.com/linux/v4.9/source/mm/init-mm.c#L16) in v4.9. The
[`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) describes the instance and the
[`init_user_ns` symbol page](../../no-kallsyms/symbols/init_user_ns.md) describes the namespace.

![The solver compares the words of init_task with symbol addresses to locate individual members. It reads init_mm in the same way.](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule
`AnchorRule("mm_struct", "user_ns", "init_mm", "symbol", ("init_user_ns",), since=(4, 10))`
applies from v4.10 onwards. This `symbol` rule requires one match and uses the matching word
itself (`inner_words = 0`). See [anchor rules](../reference/anchor-rules.md) and the
[leg A page](../leg-a-anchors.md#versioned-rules) for the release check and the complete
procedure.

1. The function `rules_for` selects the rule only if the parsed kernel release is v4.10 or
   later. If the release is unknown, this anchor cannot supply an offset.
2. From `init_mm`, `_scan_window` reads up to the next symbol in the table or `WINDOW_CAP` (16
   KiB). It applies `arch.mask_pointer` to non-NULL pointer values.
3. The function `_symbol_hits` collects the words that contain the address of `init_user_ns`.
4. A single match gives an `EXACT` claim with the width of one pointer and the evidence
   `init_mm+0x… == &init_user_ns`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    V{4.10 or later?} -->|yes| A(read init_mm, name init_user_ns)
    A --> C(count words equal to it)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(merge with leg B)
    V -->|older| N[not applied, no refusal]
    V -->|unknown| X[declined]
    D -->|0 or 2+| X
```

For `mm_struct.user_ns`, the accessor model lists two aarch64 functions and one x86_64 function
(see [accessor members](../reference/accessor-members.md)). Since
[Leg B](../leg-b-code-offsets.md) requires two independent functions, it can supply a claim only
on aarch64. The [merge](../index.md#the-merge-rule) combines agreeing claims as `anchor+code`
and retains the `EXACT` tier. If the offsets differ, it drops both claims.

## Details

The leg A page explains
[where `init_mm`'s address comes from](../leg-a-anchors.md#instance-addresses), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and how the solver distinguishes matches
from other words (see [counting hits](../leg-a-anchors.md#counting) and
[decoys](../leg-a-anchors.md#decoys)). Here we examine how the kernel release and the
availability of `init_user_ns` affect the result.

### The version window

**What is read.** The function
[`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)
parses the kernel version and returns the release as a `(major, minor)` pair.

**The check.** With `since=(4, 10)`,
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
accepts v4.10 and later releases. On earlier kernels, the solver skips the rule without
recording a refusal.

If the release is unknown,
[`unapplied_bounded_rules`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L263)
returns every rule with a release limit. The function
[`recover_static_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)
reports *"mm_struct.user_ns: kernel version unknown"* even if `init_mm` has no address. For the
general procedure, see [`since` and `until`](../leg-a-anchors.md#version-bounds) on the leg A
page.

**Why this value.** In v4.10, the kernel added both the declaration of
[`user_ns`](https://elixir.bootlin.com/linux/v4.10/source/include/linux/mm_types.h#L476) and the
initial value for [`user_ns`](https://elixir.bootlin.com/linux/v4.10/source/mm/init-mm.c#L25).
The v4.9 initialiser of
[`init_mm`](https://elixir.bootlin.com/linux/v4.9/source/mm/init-mm.c#L16) has no corresponding
assignment. Applying the rule on an earlier kernel would give zero matches and a refusal for a
field that does not exist.

**Pinned by.** The test
[`test_unknown_release_withholds_only_bounded_rules`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L103)
covers an unknown release. In
[`test_anchor_rules_snapshot_in_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_catalog_snapshot.py#L980),
the rule table includes the lower bound `(4, 10)`. No test applies this rule on both sides of
v4.10. For an equivalent check of the upper bound for `owner`, see
[`test_mm_owner_rule_stops_at_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L72).

### Reading `init_mm` and naming `init_user_ns`

**What is read.** Starting at `init_mm`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

The member
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L954) has
type `struct user_namespace *`. Since the static initialiser sets
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L45) to `&init_user_ns`,
the pointer is present at link time.

**The check.** The rule
[`AnchorRule("mm_struct", "user_ns", "init_mm", "symbol", ("init_user_ns",), since=(4, 10))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L201)
specifies `expect = 1` and `inner_words = 0`. No port defines an alias for `init_user_ns`
([`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)).
If the address is missing,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports *"mm_struct.user_ns: target(s) init_user_ns not in kallsyms"*.

A [text-only table](../../reference/glossary.md#kallsyms-all) omits `init_user_ns` because it is
a data symbol. However, the kernel exports it through
[`EXPORT_SYMBOL_GPL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L84), so the
`__ksymtab` search can supply its address. The vmcoreinfo note omits this name, and the layout
leg has no derivation for it. Thus, the evidence for this target never carries the `(derived)`
mark in a normal run.

**Why this value.** The initialiser supplies the target address. No threshold applies.

**Illustration.** See the `user_ns` row in the figure.

![init_mm's words, one per row: pgd equals init_top_pgt, two self-pointing list heads, the four image labels and init_user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Pinned by.**
[`test_a_derived_name_is_marked_in_the_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L822)
supplies `init_user_ns` as a derived name for `cred.user_ns` to check the mark. For a missing
target, see
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(`sched_class`).

### One word equals `&init_user_ns`

**What is read.** The solver compares each word in the window with the address of
`init_user_ns`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words. If exactly one word matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns its offset to `user_ns`. This `EXACT` claim spans one pointer. The evidence reads
`init_mm+0x… == &init_user_ns`.

With zero or several matches, the solver lists the candidate offsets and reports
*"mm_struct.user_ns: expected 1 symbol hit(s) in init_mm, found N (…)"*.

**Why this value.** The initialiser writes `&init_user_ns` to one member, so `expect` is 1.
Neither [`tboot_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L97)
on x86 nor
[`efi_mm`](https://elixir.bootlin.com/linux/v6.12/source/drivers/firmware/efi/efi.c#L67) in the
EFI runtime initialises `user_ns`. The member `cred.user_ns` also points to `init_user_ns`, but
the solver reads it in a different window, at `init_cred`.

**Worked example.** In the synthetic x86_64 kernel for v5.10
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`user_ns` occupies word 50 of `init_mm`. Only the word at `+0x190` contains `&init_user_ns`. The
solver assigns `mm_struct.user_ns` an offset of `+0x190`, a width of 8 bytes and tier `EXACT`.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104).

### Merge with leg B

**What is read.** The solver compares the anchor claim with any claim that leg B made for the
same member. It reads no further bytes.

**The check.** For [Leg B](../leg-b-code-offsets.md#merge-with-leg-a), the
[accessor model](../../reference/glossary.md#accessor-model) lists two aarch64 functions and one
x86_64 function that access `user_ns` (see
[accessor members](../reference/accessor-members.md)). Two independent functions must agree. On
x86_64, only the anchor can supply an offset.

If both legs find the same offset, the merge records `anchor+code`. If the offsets differ, it
reports *"mm_struct.user_ns: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

The [order witness](../../reference/glossary.md#order-witness) examines only `EXACT` offsets for
the `task_struct` members in its declaration list
([`order.py#L83`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L83)).
If they contradict the declaration order, the solver withholds all `ORDINAL` claims and skips
the population stage and leg B. It keeps every `EXACT` claim, including `user_ns`
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** When two independent sources supply offsets for the same member, the solver
accepts the result only if they agree.

**Illustration.** ![Leg A and leg B claims for one member: agreement joins them, disagreement drops both](../../assets/diagrams/accessor-merge-outcomes.svg)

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

In `init_mm`, only `user_ns` contains `&init_user_ns`. The rule requires a single match. If
several words match, the solver rejects all candidates. On releases before v4.10, the version
check prevents a refusal for an absent field.

### When it declines

- *"mm_struct.user_ns: kernel version unknown"* The solver cannot check the lower release limit.
- *"init_mm: not in kallsyms"* The solver has no address for `init_mm` and cannot derive one. It
  skips all rules for this instance.
- *"mm_struct.user_ns: target(s) init_user_ns not in kallsyms"* The table lacks `init_user_ns`.
  A text-only kallsyms table (`CONFIG_KALLSYMS_ALL=n`) omits this name, and no other source,
  such as the `__ksymtab` search, supplied it.
- *"mm_struct.user_ns: expected 1 symbol hit(s) in init_mm, found N (…)"* Either no word or
  several words contain `&init_user_ns`.
- *"mm_struct.user_ns: offset disagreement, …; both dropped"* The two legs reported different
  offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
