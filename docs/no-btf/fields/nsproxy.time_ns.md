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

# `nsproxy.time_ns`

The pointer `time_ns` identifies the task's current time namespace. This namespace shifts the
readings of `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME`. From v5.6 onwards, Pakunoda searches
`init_nsproxy` for two words that point to `init_time_ns`. It assigns the lower offset to
`time_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.time_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L39) |
| Used when | Without BTF, leg A needs a known release and the addresses of `init_nsproxy` and `init_time_ns` in the symbol table. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | From v5.6 (`since=(5, 6)`). The kernel sets this pointer only with `CONFIG_TIME_NS`. |
| Tier | ORDINAL, shared with [`nsproxy.time_ns_for_children`](nsproxy.time_ns_for_children.md) |
| Emitted to the ISF | No. Pakunoda records the claim under `layout_types.claims`. When the emitter writes `task_struct.nsproxy`, it includes a size-0 `nsproxy` stub with no members in the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)). |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

In v5.6, the kernel added two time namespace pointers to `struct nsproxy`. It declared
[`time_ns`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L38) first and
`time_ns_for_children` second. In v5.5,
[`init_nsproxy`](https://elixir.bootlin.com/linux/v5.5/source/kernel/nsproxy.c#L29) had neither
member. The order in v6.12 remains
[`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L39) followed
by
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40).

With [`CONFIG_TIME_NS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L46)
enabled, `init_nsproxy` sets both
[`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L47) and
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L48) to
`&init_time_ns`. The kernel builds the target
[`init_time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L479)
only with
[`CONFIG_TIME_NS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/Makefile#L26).

A call to `unshare(CLONE_NEWTIME)` changes only `time_ns_for_children`. When the task
subsequently forks,
[`timens_on_fork`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L326)
uses this pointer to set the child's
[`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L337).

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`. The solver compares the words of `init_nsproxy` with symbol
addresses in the same way.

## How Pakunoda finds it

A single rule covers both members. The entry is
`AnchorRule("nsproxy", "time_ns", "init_nsproxy", "symbol", ("init_time_ns",), since=(5, 6), expect=2, ordinal=("time_ns", "time_ns_for_children"))`
(see [anchor rules](../reference/anchor-rules.md) and [leg A](../leg-a-anchors.md)). Refusals
identify the pair as `nsproxy.{time_ns,time_ns_for_children}`.

1. **Check the version.** Apply the rule from v5.6 onwards. Skip it on earlier releases.
2. **Read the window.** Read the pointer-sized words in `init_nsproxy` and apply the pointer
   mask to each non-NULL value. Stop at the next symbol in the table or after 16 KiB, whichever
   comes first.
3. **Count hits.** Exactly two words must contain `&init_time_ns`.
4. **Assign by declaration order.** The function `_resolve_counted` sorts the two matches by
   offset. It assigns the lower offset to `time_ns` and the higher one to
   `time_ns_for_children`. Each `ORDINAL` claim spans one pointer.
5. **Order witness.** If the `EXACT` offsets for the listed `task_struct` members contradict
   their declaration order, withhold every `ORDINAL` claim, including this pair.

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
    E -->|yes| F("lower offset: time_ns, ORDINAL")
    E -->|other count| X
    F -->|order witness fires| X
```

In `test_anchors.py`, `test_ordinal_pairs_follow_declaration_order` checks that `time_ns` has
the lower offset. The accessor model for [leg B](../leg-b-code-offsets.md) lists no function
that reads `nsproxy.time_ns`.

## Details

The leg A page covers [instance addresses](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol),
[counting hits](../leg-a-anchors.md#counting), the release limits
[`since` and `until`](../leg-a-anchors.md#version-bounds),
[ordinal sets](../leg-a-anchors.md#ordinal-sets) and possible
[decoys](../leg-a-anchors.md#decoys). For the instance, see
[`init_nsproxy`](../../no-kallsyms/symbols/init_nsproxy.md). Here we examine how a single rule
assigns two names when the pointer values are identical. The page for
[`nsproxy.time_ns_for_children`](nsproxy.time_ns_for_children.md) refers to the same steps.

![The words of init_nsproxy on x86_64 before 3.11 and at v6.12: one word holds &init_pid_ns under two names, and two words hold &init_time_ns from 5.6](../../assets/diagrams/nsproxy-version-words.svg)

### Release 5.6 and a named `init_time_ns` {#time-ns-release}

**What is read.** The solver parses the kernel release as a `(major, minor)` pair
([`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251))
and looks up the address of `init_time_ns` in the symbol table. It reads no image data in this
step.

**The check.** The rule
[`AnchorRule("nsproxy", "time_ns", "init_nsproxy", "symbol", ("init_time_ns",), since=(5, 6), expect=2, ordinal=TIME_NS_PAIR)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L221-L230)
uses
[`TIME_NS_PAIR`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L149)
with the value `("time_ns", "time_ns_for_children")`. On releases before v5.6, the solver skips
this rule without a refusal. If it cannot determine the release, it reports
*"nsproxy.{time_ns,time_ns_for_children}: kernel version unknown"*
([`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)).

If the table lacks `init_time_ns`,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports *"nsproxy.{time_ns,time_ns_for_children}: target(s) init_time_ns not in kallsyms"*
before counting matches.

**Why this value.** In v5.5,
[`init_nsproxy`](https://elixir.bootlin.com/linux/v5.5/source/kernel/nsproxy.c#L29) has no time
namespace pointers. In v5.6, the kernel added
[`time_ns`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L38) and
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L39).
Every build from that release onwards includes the two fields, but only
[`CONFIG_TIME_NS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L46) enables
the assignments and the definition of `init_time_ns`. Without this option, both words remain
`NULL` and the target symbol is absent. A missing-target refusal is therefore the expected
result.

**Worked example.** The synthetic kernels for `3.10.0-1062.el7.x86_64` and `4.18.0-1-686` both
contain two words equal to `&init_time_ns`. Since both releases predate v5.6, the solver skips
the rule. It produces neither a claim nor a refusal for the pair.

**Pinned by.** The tests
[`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188)
and
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
expect no refusal on these earlier releases. For the rule name in braces, see
[`test_describe_names_the_set_for_ordinal_rules`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L111)
(`cred`).

### Two hits, named in declaration order {#time-ns-pair}

**What is read.** Starting at `init_nsproxy`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

In v6.12 with `CONFIG_TIME_NS`, the initialiser sets both
[`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L47) and
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L48) to
`&init_time_ns`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the words that contain `&init_time_ns`. After sorting them by offset,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly two matches. It assigns the lower offset to `time_ns` and the higher one to
`time_ns_for_children`. Each `ORDINAL` claim spans one pointer.

If only one word matches, or if a third word also matches, the solver refuses both members. For
any count other than two, it reports *"nsproxy.{time_ns,time_ns_for_children}: expected 2 symbol
hit(s) in init_nsproxy, found N (…)"*.

**Why this value.** The initialiser points two members to `init_time_ns`. Since v5.6, the kernel
has declared
[`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L39) before
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40).
Although the initialiser lists `cgroup_ns` before the pair, the declaration places it after both
pointers. The declaration determines the offsets.

**The discriminator, and its limit.** The two equal words identify the pair. Their values cannot
distinguish the members. When a task changes its namespace,
[`create_new_namespaces`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L67)
allocates a new `nsproxy`, so both pointers in `init_nsproxy` retain their initial value. The
solver assigns the names by declaration order. This makes the pair an
[ordinal set](../../reference/glossary.md#ordinal-set).

**Decoys.** No other member of `nsproxy` points to `init_time_ns`. If the window extends into a
following object and a third word matches, the solver rejects the pair (see
[decoys](../leg-a-anchors.md#decoys)).

**Worked example** (from the tests). In the synthetic x86_64 kernel, the two pointers occupy
words 7 and 8 of `init_nsproxy`. The solver assigns `+0x38` to `time_ns` and `+0x40` to
`time_ns_for_children`. Both claims have tier `ORDINAL`. The figure shows the v6.12 x86_64
layout, where the corresponding offsets are `+0x30` and `+0x38`.

**Pinned by.** The test
[`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178)
checks the order. For an incorrect count, see
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(the `cred` pair).

### Order witness {#time-ns-witness}

**What is read.** The solver uses the `EXACT` offsets of the `task_struct` members in its
declaration list. It reads no further bytes.

**The check.** The function
[`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)
passes all anchor claims to
[`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88),
which selects the `EXACT` offsets for the listed `task_struct` members. If they contradict the
declaration order, the solver withholds all `ORDINAL` claims across all structures. It reports
each affected structure once. For `nsproxy`, the message reads
*"nsproxy.{time_ns,time_ns_for_children}: withheld -- declaration order contradicted"*
([`ORDINAL_WITHHELD_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L86)).

The layout leg also skips the population stage and leg B. It keeps every `EXACT` claim
([`leg.py#L387-L389`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L387-L389)).
See the [order witness](../../reference/glossary.md#order-witness) and
[the RANDSTRUCT check](../index.md#the-randstruct-check).

**Why this value.** In v6.12,
[`struct nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L32)
has no `__randomize_layout` annotation. Thus,
[`CONFIG_RANDSTRUCT`](../../reference/glossary.md#randstruct) would leave its members in
declaration order. The witness checks only `task_struct`, but the result applies to all
`ORDINAL` claims. Consequently, it can also withhold the time namespace pair.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Worked example** (from the test). The test combines out-of-order `task_struct` offsets with
time namespace claims at `+0x40` and `+0x48`. Two lines follow the order diagnostic. The first
names the withheld `task_struct` members. The second reads
*"nsproxy.{time_ns,time_ns_for_children}: withheld -- declaration order contradicted"*.

**Pinned by.** The test
[`test_withheld_rules_are_named_per_struct_in_claim_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L490)
checks how the solver groups the withheld members. For the effects on the population stage and
leg B, see
[`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and
[`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692).
Both tests use `task_struct` offsets.

## Why the answer is unique

Exactly two words in `init_nsproxy` must contain `&init_time_ns`. The value identifies the pair,
but only the declaration order distinguishes the members. Since v5.6, `time_ns` has preceded
`time_ns_for_children`.

The solver assumes that the build preserves this order. Thus, both claims have tier `ORDINAL`,
and the [order witness](../index.md#the-randstruct-check) can withhold them if the `task_struct`
offsets indicate that the compiler reordered the members.

### When it declines

- *"nsproxy.{time_ns,time_ns_for_children}: kernel version unknown"* The solver cannot check the
  lower release limit.
- *"init_nsproxy: not in kallsyms"* The solver skips all `nsproxy` rules. This is the usual
  result with a text-only table (`CONFIG_KALLSYMS_ALL=n`), since the layout leg cannot derive
  `init_nsproxy`.
- *"nsproxy.{time_ns,time_ns_for_children}: target(s) init_time_ns not in kallsyms"* With a full
  table on v5.6 or later, this indicates a kernel built without `CONFIG_TIME_NS`. Both pointers
  are NULL.
- *"nsproxy.{time_ns,time_ns_for_children}: expected 2 symbol hit(s) in init_nsproxy, found N
  (…)"* The solver requires exactly two matches. It refuses both members together for any other
  count.
- *"nsproxy.{time_ns,time_ns_for_children}: withheld -- declaration order contradicted"* The
  `task_struct` order check failed, so the solver withheld every `ORDINAL` claim.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py)
