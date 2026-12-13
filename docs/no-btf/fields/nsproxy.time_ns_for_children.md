---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/leg.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_leg.py
---

# `nsproxy.time_ns_for_children`

The pointer `time_ns_for_children` identifies the time namespace in which a task's new children
start. From v5.6 onwards, Pakunoda searches `init_nsproxy` for two words that point to
`init_time_ns`. It assigns the higher offset to `time_ns_for_children`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40) |
| Used when | Without BTF, leg A needs a known release and the addresses of `init_nsproxy` and `init_time_ns` in the symbol table. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | From v5.6 (`since=(5, 6)`). The kernel sets this pointer only with `CONFIG_TIME_NS`. |
| Tier | ORDINAL, shared with [`nsproxy.time_ns`](nsproxy.time_ns.md) |
| Emitted to the ISF | No. Pakunoda records the claim under `layout_types.claims`. When the emitter writes `task_struct.nsproxy`, it includes a size-0 `nsproxy` stub with no members in the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)). |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

In v5.6, the kernel added
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L39)
immediately after `time_ns`. In v6.12,
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40)
still occupies this position. With `CONFIG_TIME_NS` enabled,
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) sets both
`time_ns` and
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L48) to
`&init_time_ns`.

When a task calls `unshare(CLONE_NEWTIME)`, `create_new_namespaces` copies `time_ns` and sets
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L116) to
point to the new namespace. If these pointers differ at the next fork,
[`timens_on_fork`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L326)
updates the child's `time_ns`. In `init_nsproxy`, both members continue to point to
[`init_time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L479).

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`. The solver compares the words of `init_nsproxy` with symbol
addresses in the same way.

## How Pakunoda finds it

The `time_ns` rule assigns two names. Its second name is `time_ns_for_children`, which has no
separate rule. The entry is
`AnchorRule("nsproxy", "time_ns", "init_nsproxy", "symbol", ("init_time_ns",), since=(5, 6), expect=2, ordinal=("time_ns", "time_ns_for_children"))`
(see [anchor rules](../reference/anchor-rules.md) and [leg A](../leg-a-anchors.md)).

1. For v5.6 and later, read the pointer-sized words in `init_nsproxy` and apply the pointer mask
   to each non-NULL value. Stop at the next symbol in the table or after 16 KiB, whichever comes
   first.
2. Count the words that contain `&init_time_ns`. Exactly two must match.
3. Sort the two matches by offset. Assign the higher offset to `time_ns_for_children`. This
   `ORDINAL` claim spans one pointer and carries the evidence
   `init_nsproxy+0x… == &init_time_ns`.
4. If the order check fails, withhold this claim together with all other `ORDINAL` claims.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{5.6 or later?} -->|yes| C("count init_nsproxy words equal to &init_time_ns")
    A -->|"before 5.6"| S[rule not run]
    A -->|unknown| X[declined]
    C -->|not in kallsyms| X
    C --> E{two hits?}
    E -->|yes| F("higher offset: time_ns_for_children, ORDINAL")
    E -->|other count| X
    F -->|order witness fires| X
```

The accessor model for [leg B](../leg-b-code-offsets.md) lists no function that reads this
member.

## Details

The page for [`nsproxy.time_ns`](nsproxy.time_ns.md#details) explains the release check, the
count and the order witness for both members. The leg A page covers
[`symbol` rules](../leg-a-anchors.md#kind-symbol),
[counting hits](../leg-a-anchors.md#counting), the release limits
[`since` and `until`](../leg-a-anchors.md#version-bounds),
[ordinal sets](../leg-a-anchors.md#ordinal-sets) and possible
[decoys](../leg-a-anchors.md#decoys). For the instance, see
[`init_nsproxy`](../../no-kallsyms/symbols/init_nsproxy.md). Here we examine why the solver
assigns the higher offset to `time_ns_for_children`.

![The words of init_nsproxy on x86_64 before 3.11 and at v6.12: one word holds &init_pid_ns under two names, and two words hold &init_time_ns from 5.6](../../assets/diagrams/nsproxy-version-words.svg)

### The shared gate {#time-ns-children-gate}

**What is read.** The solver checks the kernel version and looks up the address of
`init_time_ns` in the symbol table.

**The check.** The
[`time_ns` rule](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L221-L230)
applies from release `(5, 6)` onwards. On earlier releases, the solver skips this rule without a
refusal. If it cannot determine the release, it reports
*"nsproxy.{time_ns,time_ns_for_children}: kernel version unknown"*.

If the table lacks `init_time_ns`, the solver reports *"nsproxy.{time_ns,time_ns_for_children}:
target(s) init_time_ns not in kallsyms"*. Both refusals name the pair because a single rule
covers both members (see
[`describe`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L104)).

**Why this value.** The kernel introduced
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L39)
in v5.6. For the corresponding initialiser, see the
[`time_ns` page](nsproxy.time_ns.md#time-ns-release).

**Pinned by.** The test
[`test_describe_names_the_set_for_ordinal_rules`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L111)
checks the rule name in braces for `cred`. For v4.18,
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
expects no refusal but does not check whether the solver made a claim for the pair. The rule
table snapshot in
[`test_anchor_rules_snapshot_in_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_catalog_snapshot.py#L980)
checks the release limit.

### The higher of two hits {#time-ns-children-pair}

**What is read.** The solver examines the words in the `init_nsproxy`
[instance window](../../reference/glossary.md#instance-window) that contain `&init_time_ns`.
With `CONFIG_TIME_NS`, the initialiser sets
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L48) to
`&init_time_ns`, the same value it assigns to `time_ns` on the preceding line.

**The check.** The function
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
sorts the matches by offset and requires exactly two. It assigns the names in
[`TIME_NS_PAIR`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L149)
in this order. The second name receives the higher offset. This `ORDINAL` claim spans one
pointer and carries the evidence `init_nsproxy+0x… == &init_time_ns`.

**Why this value.** The kernel declares
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40)
immediately after `time_ns` in `struct nsproxy`, as it did in v5.6. The pointers in
`init_nsproxy` retain the same value because `create_new_namespaces` sets
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L116) in
a newly allocated `nsproxy`.

**The discriminator, and its limit.** Only the position identifies this member. If a build
placed `time_ns_for_children` first, the solver would exchange the two names and still count two
matches. Thus, the claim has tier `ORDINAL` (see
[ordinal set](../../reference/glossary.md#ordinal-set)).

**Decoys.** The word for `time_ns` supplies the other required match. If the window includes a
third equal word in a following object, the solver refuses both members (see
[decoys](../leg-a-anchors.md#decoys)).

**Worked example** (from the tests). In the synthetic x86_64 kernel, the two pointers lie at
`+0x38` and `+0x40`. The solver assigns `time_ns_for_children` an offset of `+0x40`, a width of
8 bytes and tier `ORDINAL`. In the v6.12 layout in the figure, this member is at `+0x38`.

**Pinned by.** [`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178).

### Order witness {#time-ns-children-witness}

**What is read.** The solver uses the `EXACT` offsets of the `task_struct` members in its
declaration list. It reads no further bytes.

**The check.** If the offsets contradict the declaration order,
[`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)
withholds all `ORDINAL` claims. For this pair, it reports
*"nsproxy.{time_ns,time_ns_for_children}: withheld -- declaration order contradicted"*. The
layout leg also skips the population stage and leg B. It keeps every `EXACT` claim
([`leg.py#L387-L389`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L387-L389)).

The [order witness](../../reference/glossary.md#order-witness) examines only `task_struct`. The
[`time_ns` page](nsproxy.time_ns.md#time-ns-witness) explains why the solver withholds the pair
even though the kernel does not randomise `struct nsproxy` in the reference layout.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Pinned by.** The test
[`test_withheld_rules_are_named_per_struct_in_claim_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L490)
checks how the solver groups the withheld members. For the effects on the population stage and
leg B, see
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692).
Both tests use `task_struct` offsets.

## Why the answer is unique

When the kernel enables time namespaces, exactly two words in `init_nsproxy` contain
`&init_time_ns`. Their values identify the pair. Only their positions distinguish the members.

Since v5.6, the kernel has declared `time_ns_for_children` immediately after `time_ns`. If a
build reversed their order, the count would remain the same and the solver would exchange the
names. The claim therefore has tier `ORDINAL` and the
[order witness](../index.md#the-randstruct-check) can withhold it.

### When it declines

The rule covers both members. Its refusals use the name
`nsproxy.{time_ns,time_ns_for_children}`.

- *"…: kernel version unknown"* The solver cannot check the lower release limit.
- *"init_nsproxy: not in kallsyms"* The solver skips all `nsproxy` rules. This is the usual
  result with a text-only table (`CONFIG_KALLSYMS_ALL=n`), since the layout leg cannot derive
  `init_nsproxy`.
- *"…: target(s) init_time_ns not in kallsyms"* With a full table on v5.6 or later, this
  indicates a kernel built without `CONFIG_TIME_NS`. Both pointers are NULL.
- *"…: expected 2 symbol hit(s) in init_nsproxy, found N (…)"* The solver requires exactly two
  matches. It refuses both members together for any other count.
- *"…: withheld -- declaration order contradicted"* The `task_struct` order check failed, so the
  solver withheld every `ORDINAL` claim.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py)
