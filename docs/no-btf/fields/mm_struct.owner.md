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

For memory cgroup accounting, `owner` identifies the task that the kernel regards as the
canonical user of an address space. On kernels before v3.16, Pakunoda searches `init_mm` for the
one word that points to `init_task`.

## At a glance

| | |
|---|---|
| Kernel object | [`owner`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L952) in [`struct mm_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L790), under [`CONFIG_MEMCG`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L941) |
| Used when | Without BTF, leg A needs a known release before v3.16 and the addresses of `init_mm` and `init_task` in the symbol table. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | Before v3.16 (`until=(3, 16)`, exclusive). Only these kernels set `owner` to `&init_task` at boot. The member requires `CONFIG_MM_OWNER` through v3.15 and `CONFIG_MEMCG` from v3.16 onwards. |
| Tier | EXACT |
| Emitted to the ISF | No. The claim appears in the run metadata only. |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` (rule kind `symbol`) |

Pakunoda records the claim with the layout results. The emitter does not write any `mm_struct`
members to the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)).

## What it is in the kernel

In v6.12, the kernel includes
[`owner`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L952) only if
[`CONFIG_MEMCG`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L941) is
set. In v3.10, the corresponding option was
[`CONFIG_MM_OWNER`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L391).
When a fork creates an address space,
[`mm_init_owner`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1241) assigns its
owner. On exit,
[`mm_update_next_owner`](https://elixir.bootlin.com/linux/v6.12/source/kernel/exit.c#L477)
transfers ownership to another task if one is available.

The static initialiser of
[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) leaves `owner`
unset. Through v3.15, `start_kernel` called
[`mm_init_owner`](https://elixir.bootlin.com/linux/v3.10/source/init/main.c#L502)`(&init_mm, &init_task)`
at boot. In v3.16, commit
[`dc6f6c97f1d3`](https://github.com/torvalds/linux/commit/dc6f6c97f1d3d58fef81f0f9db0c7d068b2cf392)
("memcg: kill start_kernel()->mm_init_owner(&init_mm)") removed this call. Since then, the
kernel no longer writes `&init_task` to this member. The anchor rule therefore stops at v3.16.

For the two objects, see the [`init_mm` symbol page](../../no-kallsyms/symbols/init_mm.md) and
the [`init_task` symbol page](../../no-kallsyms/symbols/init_task.md).

![The solver compares the words of init_task with symbol addresses to locate individual members. It reads init_mm in the same way.](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule `AnchorRule("mm_struct", "owner", "init_mm", "symbol", ("init_task",), until=(3, 16))`
applies to releases before v3.16. This `symbol` rule requires one match and uses the matching
word itself (`inner_words = 0`). See [anchor rules](../reference/anchor-rules.md) and the
[leg A page](../leg-a-anchors.md) for the complete procedure.

1. The function `rules_for` selects the rule only for releases before v3.16. If the release is
   unknown, the solver reports *kernel version unknown*.
2. From `init_mm`, `_scan_window` reads up to the next symbol in the table or `WINDOW_CAP` (16
   KiB). It applies `arch.mask_pointer` to non-NULL pointer values.
3. The function `rule_targets` supplies `init_task`. No port defines an alias for it.
4. The function `_symbol_hits` collects the words that match the address of `init_task` in the
   symbol table.
5. A single match gives an `EXACT` claim with the width of one pointer and the evidence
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

In `test_anchors.py`, the synthetic `init_mm` contains `&init_task` for both releases. The
anchor identifies `owner` on v3.15. On v3.16, it produces neither a claim nor a refusal.

The model for [Leg B](../leg-b-code-offsets.md) lists two x86_64 and two aarch64 functions that
access `mm_struct.owner`. These include `mm_init` and `mm_update_next_owner` (see
[accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule)
combines agreeing claims as `anchor+code` and retains tier `EXACT`. If the offsets differ, it
drops both claims. When the anchor finds no match, two agreeing functions can still supply a
`CODE` claim.

## Details

The leg A page explains
[where `init_mm`'s address comes from](../leg-a-anchors.md#instance-addresses), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and how the solver distinguishes matches
from other words (see [counting hits](../leg-a-anchors.md#counting) and
[decoys](../leg-a-anchors.md#decoys)). Here we examine why the anchor for `owner` applies only
to earlier kernels and when leg B can supply the offset.

### The version window

**What is read.** The function
[`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)
parses the kernel version and returns the release as a `(major, minor)` pair.

**The check.** The rule specifies the exclusive upper bound `until=(3, 16)`. The function
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
accepts releases through v3.15. From v3.16 onwards, the solver skips this rule without recording
a refusal.

If the release is unknown, the solver reports *"mm_struct.owner: kernel version unknown"*
([`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)).
For the general procedure, see [`since` and `until`](../leg-a-anchors.md#version-bounds) on the
leg A page.

**Why this value.** The limit follows the only assignment of `&init_task` to `owner`. Through
v3.15, `start_kernel` called
[`mm_init_owner`](https://elixir.bootlin.com/linux/v3.10/source/init/main.c#L502)`(&init_mm, &init_task)`.
Commit
[`dc6f6c97f1d3`](https://github.com/torvalds/linux/commit/dc6f6c97f1d3d58fef81f0f9db0c7d068b2cf392)
removed the call in v3.16. The static initialiser never sets `owner`.

On later releases, the member requires
[`CONFIG_MEMCG`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L941).
Even when present, it no longer receives `&init_task`, so the rule would normally find no match.
The comment at
[`rules.py#L202`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L202)
identifies the commit.

**Pinned by.** The test
[`test_mm_owner_rule_stops_at_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L72)
checks the release limit. In
[`test_mm_owner_is_pinned_only_before_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L210),
v3.15 gives a claim and v3.16 gives neither a claim nor a refusal. The test covers x86_64,
big-endian reads, x86_32 and aarch64. For an unknown release, see
[`test_mm_owner_is_withheld_without_a_kernel_version`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L225).

### Reading `init_mm` and naming `init_task`

**What is read.** Starting at `init_mm`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

The kernel declares
[`owner`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L952) as a
`struct task_struct __rcu *` under
[`CONFIG_MEMCG`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L941).
In v3.10, the declaration of
[`owner`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L402) required
[`CONFIG_MM_OWNER`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/mm_types.h#L391).

**The check.** The rule
[`AnchorRule("mm_struct", "owner", "init_mm", "symbol", ("init_task",), until=(3, 16))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L203)
specifies `expect = 1` and `inner_words = 0`. No port defines an alias for `init_task`
([`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)).
Since the layout leg requires `init_task` to run
([`layout_leg.py#L212`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L212)),
it normally has the target address. A direct call to the anchor solver with `init_mm` but
without `init_task` can still produce *"mm_struct.owner: target(s) init_task not in kallsyms"*.

**Why this value.** The target is the task that `start_kernel` assigned to `owner`. No threshold
applies.

**Illustration.** The `user_ns` row shows how the solver compares a pointer on a recent kernel.
On v3.15 and earlier with `CONFIG_MM_OWNER`, the solver uses the same comparison to find
`owner`, looking for a word that points to `init_task`. These releases predate the `user_ns`
member.

![init_mm's words, one per row: pgd equals init_top_pgt, two self-pointing list heads, the four image labels and init_user_ns](../../assets/diagrams/anchor-init-mm-words.svg)

**Pinned by.** [`test_mm_owner_is_pinned_only_before_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L210).

### One word equals `&init_task`

**What is read.** The solver compares each word in the window with the address of `init_task`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words. If exactly one word matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns its offset to `owner`. This `EXACT` claim spans one pointer. The evidence reads
`init_mm+0x… == &init_task`.

With zero or several matches, the solver lists the candidate offsets and reports
*"mm_struct.owner: expected 1 symbol hit(s) in init_mm, found N (…)"*.

**Why this value.** The function `mm_init_owner` wrote `&init_task` to a single member. No other
member of `init_mm` points to a task, so `expect` is 1. Without `CONFIG_MM_OWNER`, the structure
lacks this field. In that case, zero matches and a refusal are the expected result.

**Worked example.** In the synthetic x86_64 kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`owner` occupies word 60 of `init_mm`. For v3.15, only the word at `+0x1e0` contains
`&init_task`. The solver assigns `mm_struct.owner` an offset of `+0x1e0`, a width of 8 bytes and
tier `EXACT`. The evidence reads `init_mm+0x1e0 == &init_task`.

With the release set to v3.16, the same word is present but the anchor makes no claim.

**Pinned by.** [`test_mm_owner_is_pinned_only_before_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L210).

### Merge with leg B

**What is read.** The solver compares the anchor claim with any claim that leg B made for the
same member. It reads no further bytes.

**The check.** For [Leg B](../leg-b-code-offsets.md#merge-with-leg-a), the
[accessor model](../../reference/glossary.md#accessor-model) lists two aarch64 and two x86_64
functions that access `owner` (see [accessor members](../reference/accessor-members.md)). Even
if the anchor finds no match, two functions that agree on the offset can establish a `CODE`
claim.

If both legs find the same offset, the merge records `anchor+code`. If the offsets differ, it
reports *"mm_struct.owner: offset disagreement, …; both dropped"*
([`merge.py#L141`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/merge.py#L141)).

The [order witness](../../reference/glossary.md#order-witness) examines only `EXACT` offsets for
the `task_struct` members in its declaration list
([`order.py#L83`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L83)).
If they contradict the declaration order, the solver withholds all `ORDINAL` claims and skips
the population stage and leg B. It keeps every `EXACT` claim, including any claim for `owner`
([`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)).

**Why this value.** When two independent sources supply offsets for the same member, the solver
accepts the result only if they agree.

**Illustration.** ![Leg A and leg B claims for one member: agreement joins them, disagreement drops both](../../assets/diagrams/accessor-merge-outcomes.svg)

**Pinned by.** For `comm`, the tests
[`test_a_code_only_member_is_kept_as_code`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L119),
[`test_agreeing_with_an_exact_anchor_joins_sources_and_stays_exact`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L124)
and
[`test_disagreeing_with_an_anchor_drops_both_and_names_both_offsets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_merge.py#L153)
cover a claim from leg B alone, agreeing offsets and conflicting offsets. The test
[`test_other_structs_are_ignored`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_order.py#L120)
shows why the witness ignores `pgd` and `owner`. For `task_struct`,
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
check the effect of an order violation.

## Why the answer is unique

Only `owner` in `init_mm` can point to `init_task`. If the member is absent because
`CONFIG_MM_OWNER` is disabled, or if it holds a different value such as NULL, the rule finds no
match. A second occurrence of `&init_task` also causes a refusal.

From v3.16 onwards, the anchor rule no longer applies. Even if a word in the window contains
`&init_task`, the solver cannot use it to identify `owner`.

### When it declines

- *"mm_struct.owner: kernel version unknown"* The solver cannot check the upper release limit.
- *"init_mm: not in kallsyms"* The solver has no address for `init_mm` and cannot derive one. It
  skips all rules for this instance.
- *"mm_struct.owner: target(s) init_task not in kallsyms"* The table has no address for
  `init_task`.
- *"mm_struct.owner: expected 1 symbol hit(s) in init_mm, found N (…)"* Either no word or
  several words contain `&init_task`. From v3.16 onwards, the rule gives neither a claim nor a
  refusal.
- *"mm_struct.owner: offset disagreement, …; both dropped"* The two legs reported different
  offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`sizes.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
