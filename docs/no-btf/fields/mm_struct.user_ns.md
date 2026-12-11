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

The user namespace an address space was created in. Pakunoda pins its offset from the one word of
`init_mm` that equals the address of `init_user_ns`, on kernels from 4.10.

## At a glance

| | |
|---|---|
| Kernel object | [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L954) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790) |
| Used when | no BTF; leg A anchors on `init_mm`, the kernel version is known, and kallsyms names `init_user_ns` |
| Architectures | x86_64, aarch64 and x86_32; one pointer, 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | from 4.10 (rule `since=(4, 10)`); older kernels have no such member |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `mm_struct` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

The static initialiser of [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) sets
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L45) to `&init_user_ns`, the root user namespace.
The member and its initialiser arrived together in 4.10:
[`user_ns`](https://elixir.bootlin.com/linux/v4.10/source/mm/init-mm.c#L25) is there at v4.10, while
[`init_mm`](https://elixir.bootlin.com/linux/v4.9/source/mm/init-mm.c#L16) at v4.9 has none. The
[`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) covers the instance and the
[`init_user_ns` symbol page](../../no-kallsyms/symbols/init_user_ns.md) the namespace.

![init_task's words matched against named symbol addresses, each match pinning one member; init_mm is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("mm_struct", "user_ns", "init_mm", "symbol", ("init_user_ns",), since=(4, 10))`:
kind `symbol`, expect 1, no inner words, from 4.10 ([anchor rules](../reference/anchor-rules.md)).
The [leg A page](../leg-a-anchors.md#versioned-rules) explains versioned rules and the solver.

1. `rules_for` applies the rule only when the parsed kernel release is 4.10 or later. Without a
   release, the rule is not guessed.
2. `_scan_window` reads `init_mm` from its base to the next symbol in the run's symbol table,
   capped at `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
3. `_symbol_hits` collects every word equal to the address of `init_user_ns`.
4. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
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

[Leg B](../leg-b-code-offsets.md) can also claim `mm_struct.user_ns`: the accessor model names 1
x86_64 and 2 aarch64 functions that touch it ([accessor members](../reference/accessor-members.md)).
Leg B needs two independent functions, so on x86_64 it can only refuse. The
[merge](../index.md#the-merge-rule) joins agreeing claims (source `anchor+code`, tier stays
`EXACT`) and drops both when the offsets differ.

## Details

The steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where `init_mm`'s address comes from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and the [decoys](../leg-a-anchors.md#decoys). This section covers what is specific to `user_ns`.

### The version window

**What is read.** The run's kernel version, parsed to a `(major, minor)` release
([`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)).

**The check.** The rule carries `since=(4, 10)`. [`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
keeps it when the release is 4.10 or later; on an older release the rule is not evaluated and
leaves no refusal. With no release, [`unapplied_bounded_rules`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L263)
returns every bounded rule, and [`recover_static_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218) records
*"mm_struct.user_ns: kernel version unknown"*, whether or not `init_mm` has an address. The shared
rules are on the leg A page under [`since` and `until`](../leg-a-anchors.md#version-bounds).

**Why this value.** 4.10 is where the member and its initialiser arrived together:
[`user_ns`](https://elixir.bootlin.com/linux/v4.10/source/include/linux/mm_types.h#L476) is
declared at v4.10 and set in [`user_ns`](https://elixir.bootlin.com/linux/v4.10/source/mm/init-mm.c#L25),
while v4.9's [`init_mm`](https://elixir.bootlin.com/linux/v4.9/source/mm/init-mm.c#L16) has no such
line. On an older kernel the rule would find zero hits and refuse a member that does not exist.

**Pinned by.** [`test_unknown_release_withholds_only_bounded_rules`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L103)
and [`test_anchor_rules_snapshot_in_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_catalog_snapshot.py#L980),
which pins the bound `(4, 10)` in the rule table. No test applies the `user_ns` rule on each side
of 4.10; [`test_mm_owner_rule_stops_at_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L72)
does that for the `owner` bound.

### Reading `init_mm` and naming `init_user_ns`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_mm`: its pointer-aligned words from the base to the next symbol in the run's symbol table, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)). The member is
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L954), a
`struct user_namespace *`. The static initialiser writes
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L45) `= &init_user_ns`, so
the value is there from link time, not only after boot.

**The check.** The rule is
[`AnchorRule("mm_struct", "user_ns", "init_mm", "symbol", ("init_user_ns",), since=(4, 10))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L201):
`expect` 1, `inner_words` 0. No port declares an alias for `init_user_ns`
([`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)). When it has no address, [`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290) refuses
*"mm_struct.user_ns: target(s) init_user_ns not in kallsyms"*. `init_user_ns` is a data symbol,
so a [text-only table](../../reference/glossary.md#kallsyms-all) does not name it. The
`__ksymtab` carve can add it, because the kernel exports it
([`EXPORT_SYMBOL_GPL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L84)).
The vmcoreinfo note does not carry it, and the leg does not derive it, so its evidence never
shows the `(derived)` mark.

**Why this value.** No threshold is tuned here: the target is the name the initialiser writes.

**Illustration.** The `user_ns` row of the figure.

![init_mm's words, one per row: pgd equals init_top_pgt, two self-pointing list heads, the four image labels and init_user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Pinned by.** [`test_a_derived_name_is_marked_in_the_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L822) (the
mark itself, shown on `cred.user_ns` with `init_user_ns` passed in as a derived name) and
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(the unnamed refusal, shown on `sched_class`).

### One word equals `&init_user_ns`

**What is read.** Every word of the window, compared with the address of `init_user_ns`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341) keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422) needs exactly one: an `EXACT` claim, one pointer wide, with the
evidence `init_mm+0x… == &init_user_ns`. Zero or several hits give *"mm_struct.user_ns: expected
1 symbol hit(s) in init_mm, found N (…)"* with the candidate offsets.

**Why this value.** `expect` is 1 because the initialiser writes `&init_user_ns` into one member.
The other static `mm_struct`s do not share it: x86's
[`tboot_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/tboot.c#L97) and the
EFI runtime's [`efi_mm`](https://elixir.bootlin.com/linux/v6.12/source/drivers/firmware/efi/efi.c#L67)
set no `user_ns`. `cred.user_ns` also points at `init_user_ns`, but it lives in `init_cred`, a different
window.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)), on x86_64 at
5.10, `user_ns` is word 50 of `init_mm`. The word at +0x190 is the only one equal to
`&init_user_ns`, so the claim is `mm_struct.user_ns` at +0x190, 8 bytes, `EXACT`.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104).

### Merge with leg B

**What is read.** No memory: this claim and leg B's code-offset claim for the same member.

**The check.** [Leg B](../leg-b-code-offsets.md#merge-with-leg-a) can claim `user_ns`: the
[accessor model](../../reference/glossary.md#accessor-model) names 2 aarch64 functions and 1 x86_64 function that touch it
([accessor members](../reference/accessor-members.md)). Leg B needs two independent functions, so on x86_64 it refuses and only leg A's claim remains. Agreeing claims join as
`anchor+code`; different offsets drop both with *"mm_struct.user_ns: offset disagreement, …; both
dropped"* ([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)). The
[order witness](../../reference/glossary.md#order-witness) checks `task_struct` pins only
([`order.py#L83`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L83)).
On a contradiction the leg withholds the `ORDINAL` claims and skips population and leg B, but
keeps every `EXACT` pin, this one included ([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** Two independent routes to one offset either agree or neither is trusted.

**Illustration.** ![Leg A and leg B claims for one member: agreement joins them, disagreement drops both](../../assets/diagrams/accessor-merge-outcomes.svg)

**Pinned by.** [`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
(both shown on `comm`). For the witness: [`test_other_structs_are_ignored`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L120)
(shown on `pgd` and `owner`),
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and [`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
(both shown on `task_struct` pins).

## Why the answer is unique

`init_mm` stores `&init_user_ns` in exactly one member, so exactly one word matches. The
version window keeps the rule off kernels where the member does not exist, where it would
otherwise refuse on zero hits. The rule demands one hit and has no tie-break.

### When it declines

- *"mm_struct.user_ns: kernel version unknown"*: no release to test the `since` bound against.
- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived.
- *"mm_struct.user_ns: target(s) init_user_ns not in kallsyms"*: the table does not name
  `init_user_ns`. A text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) does not name it, and no
  other source, such as the `__ksymtab` carve, added it.
- *"mm_struct.user_ns: expected 1 symbol hit(s) in init_mm, found N (…)"*: no word, or more than
  one, equals `&init_user_ns`.
- *"mm_struct.user_ns: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
