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

# `mm_struct.owner`

The task regarded as the canonical user of an address space, kept for the memory cgroup. Pakunoda
pins its offset from the one word of `init_mm` that equals the address of `init_task`.

## At a glance

| | |
|---|---|
| Kernel object | [`owner`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L952) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790), under [`CONFIG_MEMCG`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L941) |
| Used when | no BTF; leg A anchors on `init_mm`, and kallsyms names `init_task` |
| Architectures | x86_64, aarch64 and x86_32; one pointer, 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | before 3.16 (rule `until=(3, 16)`, exclusive): `start_kernel` set the word to `&init_task` only up to v3.15; the member exists only in a kernel built with `CONFIG_MM_OWNER` (v3.15 and older) or `CONFIG_MEMCG` (v3.16 on) |
| Tier | EXACT |
| Emitted to the ISF | run metadata only |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

*Run metadata only* means the claim is recorded with the layout leg's results, but the emitter
writes no `mm_struct` member into the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

[`owner`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L952) is compiled in only with
[`CONFIG_MEMCG`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L941); in v3.10 the guard was
[`CONFIG_MM_OWNER`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L391). A forked address space gets
its owner from [`mm_init_owner`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1241), and
[`mm_update_next_owner`](https://elixir.bootlin.com/linux/v6.12/source/kernel/exit.c#L477) hands it on when the owner exits.

The static initialiser of [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) does not set `owner`.
Up to v3.15, `start_kernel` wrote it at boot with
[`mm_init_owner`](https://elixir.bootlin.com/linux/v3.10/source/init/main.c#L502)`(&init_mm, &init_task)`;
v3.16 dropped that call (commit
[`dc6f6c97f1d3`](https://github.com/torvalds/linux/commit/dc6f6c97f1d3d58fef81f0f9db0c7d068b2cf392),
"memcg: kill start_kernel()->mm_init_owner(&init_mm)"), so on later kernels nothing writes `&init_task` there,
and the rule stops at v3.16. The
[`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) covers the instance and the
[`init_task` symbol page](../../no-kallsyms/symbols/init_task.md) the task.

![init_task's words matched against named symbol addresses, each match pinning one member; init_mm is read the same way](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("mm_struct", "owner", "init_mm", "symbol", ("init_task",),
until=(3, 16))`: kind `symbol`, expect 1, no inner words, version window "before 3.16"
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `rules_for` applies the rule only to a release before 3.16; an unknown release refuses it
   as *kernel version unknown*.
2. `_scan_window` reads `init_mm` from its base to the next symbol in the run's symbol table,
   capped at `WINDOW_CAP` (16 KiB), and masks every pointer-sized word with `arch.mask_pointer`.
3. `rule_targets` resolves `init_task` to its kallsyms address. No port declares an alias for it.
4. `_symbol_hits` collects every word equal to that address.
5. Exactly one hit becomes an `EXACT` claim of pointer width, with the evidence
   `init_mm+0x… == &init_task`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    V{before 3.16?} -->|yes| A(read init_mm, name init_task)
    A --> C(count words equal to it)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    E --> F(merge with leg B)
    V -->|3.16 or later| N[not applied, no refusal]
    V -->|unknown| X[declined]
    D -->|0 or 2+| X
```

`test_anchors.py` checks that a 3.15 release pins `owner` and a 3.16 release produces neither a
claim nor a refusal for it, even though the synthetic `init_mm` still holds `&init_task`.

[Leg B](../leg-b-code-offsets.md) can also claim `mm_struct.owner`: the accessor model names 2
x86_64 and 2 aarch64 functions that touch it, `mm_init` and `mm_update_next_owner` among them
([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule)
joins agreeing claims (source `anchor+code`, tier stays `EXACT`) and drops both when the offsets
differ. Where the anchor refuses for want of a hit, a two-function `CODE` claim can still stand
alone.

## Details

The steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where `init_mm`'s address comes from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and the [decoys](../leg-a-anchors.md#decoys). This section covers what is specific to `owner`.

### The version window

**What is read.** The run's kernel version, parsed to a `(major, minor)` release
([`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)).

**The check.** The rule carries `until=(3, 16)`, exclusive. [`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
keeps it for 3.15 and older; from 3.16 the rule is not evaluated and leaves no refusal. With no
release it is refused as *"mm_struct.owner: kernel version unknown"*
([`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)). The shared rules are on the leg A page under
[`since` and `until`](../leg-a-anchors.md#version-bounds).

**Why this value.** The bound follows the only writer of the word. Up to v3.15 `start_kernel`
called [`mm_init_owner`](https://elixir.bootlin.com/linux/v3.10/source/init/main.c#L502)`(&init_mm, &init_task)`;
commit [`dc6f6c97f1d3`](https://github.com/torvalds/linux/commit/dc6f6c97f1d3d58fef81f0f9db0c7d068b2cf392)
removed the call in v3.16, and the static initialiser never sets `owner`. On a newer kernel the
member exists only with [`CONFIG_MEMCG`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L941),
and nothing writes `&init_task` there, so the rule would refuse on zero hits. The code comment at
[`rules.py#L202`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L202) names the commit.

**Pinned by.** [`test_mm_owner_rule_stops_at_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L72),
[`test_mm_owner_is_pinned_only_before_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L210) (3.15 pins, 3.16 yields neither claim nor
refusal, on x86_64, big-endian, x86_32 and aarch64) and
[`test_mm_owner_is_withheld_without_a_kernel_version`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L225).

### Reading `init_mm` and naming `init_task`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_mm`: its pointer-aligned words from the base to the next symbol in the run's symbol table, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)). The member is
[`owner`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L952), a
`struct task_struct __rcu *` under [`CONFIG_MEMCG`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L941);
in v3.10 it is [`owner`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L402)
under [`CONFIG_MM_OWNER`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L391).

**The check.** The rule is
[`AnchorRule("mm_struct", "owner", "init_mm", "symbol", ("init_task",), until=(3, 16))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L203):
`expect` 1, `inner_words` 0. No port declares an alias for `init_task`
([`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)). The leg cannot run at all without `init_task`
([`layout_leg.py#L212`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L212)), so in practice the
target is always named; the unnamed refusal *"mm_struct.owner: target(s) init_task not in
kallsyms"* still exists for a run that passes `init_mm` but not `init_task`.

**Why this value.** No threshold is tuned here: the target is the task `start_kernel` wrote.

**Illustration.** The figure shows `init_mm` on a modern kernel. On 3.15 and older, one further
row would hold `&init_task` and pin `owner`, read exactly like the `user_ns` row.

![init_mm's words, one per row: pgd equals init_top_pgt, two self-pointing list heads, the four image labels and init_user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Pinned by.** [`test_mm_owner_is_pinned_only_before_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L210).

### One word equals `&init_task`

**What is read.** Every word of the window, compared with the address of `init_task`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341) keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422) needs exactly one: an `EXACT` claim, one pointer wide, with the
evidence `init_mm+0x… == &init_task`. Zero or several hits give *"mm_struct.owner: expected 1
symbol hit(s) in init_mm, found N (…)"* with the candidate offsets.

**Why this value.** `expect` is 1 because `mm_init_owner` wrote `&init_task` into one member. No
other `init_mm` member points at a task. A kernel built without `CONFIG_MM_OWNER` has no such
member, gives zero hits, and refuses; that refusal is the correct outcome, not a miss.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)), on x86_64,
`owner` is word 60 of `init_mm`. At release 3.15 the word at +0x1e0 is the only one equal to
`&init_task`, so the claim is `mm_struct.owner` at +0x1e0, 8 bytes, `EXACT`, with the evidence
`init_mm+0x1e0 == &init_task`. At 3.16 the same word is there, and nothing is claimed.

**Pinned by.** [`test_mm_owner_is_pinned_only_before_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L210).

### Merge with leg B

**What is read.** No memory: this claim and leg B's code-offset claim for the same member.

**The check.** [Leg B](../leg-b-code-offsets.md#merge-with-leg-a) can claim `owner`: the
[accessor model](../../reference/glossary.md#accessor-model) names 2 aarch64 and 2 x86_64 functions that touch it
([accessor members](../reference/accessor-members.md)). Where the anchor refuses for want of a hit, two agreeing functions still give a `CODE` claim on their own. Agreeing claims join as
`anchor+code`; different offsets drop both with *"mm_struct.owner: offset disagreement, …; both
dropped"* ([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)). The
[order witness](../../reference/glossary.md#order-witness) checks `task_struct` pins only
([`order.py#L83`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L83)).
On a contradiction the leg withholds the `ORDINAL` claims and skips population and leg B, but
keeps every `EXACT` pin, this one included ([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** Two independent routes to one offset either agree or neither is trusted.

**Illustration.** ![Leg A and leg B claims for one member: agreement joins them, disagreement drops both](../../assets/diagrams/accessor-merge-outcomes.svg)

**Pinned by.** [`test_a_code_only_member_is_kept_as_code`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L119),
[`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and [`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
(all three shown on `comm`). For the witness: [`test_other_structs_are_ignored`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L120)
(shown on `pgd` and `owner`),
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and [`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
(both shown on `task_struct` pins).

## Why the answer is unique

No other member of `init_mm` points at `init_task`, so when the owner word reads `&init_task`
it is the only match. The rule demands one hit and has no tie-break: a second match refuses it. An
`owner` word that reads anything else, such as NULL, gives zero hits and a refusal, and so does a
kernel built without `CONFIG_MM_OWNER`, which has no such member. From v3.16 the rule is not
applied at all, so a stray `&init_task` word in a newer `init_mm` cannot pin it.

### When it declines

- *"mm_struct.owner: kernel version unknown"*: the rule is version-bounded, and no kernel release
  was read.
- *"init_mm: not in kallsyms"*: `init_mm` has no address, named or derived.
- *"mm_struct.owner: target(s) init_task not in kallsyms"*: the table does not name
  `init_task`.
- *"mm_struct.owner: expected 1 symbol hit(s) in init_mm, found N (…)"*: no word, or more than
  one, equals `&init_task`. On v3.16 and later the rule is out of its window and yields neither a
claim nor a refusal.
- *"mm_struct.owner: offset disagreement, …; both dropped"*: the merge found leg B placing the
  member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
