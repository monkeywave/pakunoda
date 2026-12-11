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

A pointer to the time namespace the task itself runs in, which shifts what `CLOCK_MONOTONIC` and
`CLOCK_BOOTTIME` read. Pakunoda pins it from 5.6 on as the first of the two words of
`init_nsproxy` that hold the address of `init_time_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.time_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L39) |
| Used when | no BTF; leg A anchors on `init_nsproxy`, kallsyms names `init_nsproxy` and `init_time_ns`, and the kernel release is known |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | from 5.6 (rule `since=(5, 6)`); the kernel fills the member only with `CONFIG_TIME_NS` |
| Tier | ORDINAL, shared with [`nsproxy.time_ns_for_children`](nsproxy.time_ns_for_children.md) |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`. The ISF gets at most a name-only, size-0 `nsproxy` stub with no members, written when `task_struct.nsproxy` is emitted ([what reaches the ISF](../index.md#what-reaches-the-isf)) |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

5.6 added a pair of time-namespace pointers to `struct nsproxy`,
[`time_ns`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L38) followed by
`time_ns_for_children`; 5.5's [`init_nsproxy`](https://elixir.bootlin.com/linux/v5.5/source/kernel/nsproxy.c#L29)
has neither. At v6.12 the declaration order is unchanged:
[`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L39), then
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40).
Under [`CONFIG_TIME_NS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L46),
`init_nsproxy` sets both to the same object:
[`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L47) and
[`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L48) are
each `&init_time_ns` ([`init_time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L479),
built only with [`CONFIG_TIME_NS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/Makefile#L26)).
`unshare(CLONE_NEWTIME)` changes only `time_ns_for_children`; a child forked afterwards takes it
as its own `time_ns`, in [`timens_on_fork`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L326)
([`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/time/namespace.c#L337)).

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`; the same word-equality test runs over `init_nsproxy`.

## How Pakunoda finds it

One rule covers both members: `AnchorRule("nsproxy", "time_ns", "init_nsproxy", "symbol",
("init_time_ns",), since=(5, 6), expect=2, ordinal=("time_ns", "time_ns_for_children"))`
([anchor rules](../reference/anchor-rules.md), [leg A](../leg-a-anchors.md)). Its refusals name it
`nsproxy.{time_ns,time_ns_for_children}`.

1. **Check the version.** The rule applies at release 5.6 or later and is skipped on older ones.
2. **Read the window.** `init_nsproxy` up to the next symbol in the run's symbol table (at most 16 KiB), as masked
   pointer-sized words.
3. **Count hits.** Words equal to `&init_time_ns`; exactly two are required.
4. **Assign by declaration order.** `_resolve_counted` sorts the two hits by offset and gives the
   lower one to `time_ns`, the higher to `time_ns_for_children`, each an `ORDINAL` claim one
   pointer wide.
5. **Order witness.** If the `EXACT` `task_struct` pins contradict declaration order, the leg
   withholds every `ORDINAL` claim, this pair included.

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

`test_anchors.py` (`test_ordinal_pairs_follow_declaration_order`) checks that `time_ns` lands
below `time_ns_for_children`. The accessor model of [leg B](../leg-b-code-offsets.md) names no
function that reads `nsproxy.time_ns`.

## Details

The three steps below follow the chart. What every `symbol` rule shares is on the leg A page:
[instance addresses](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting),
[`since` and `until`](../leg-a-anchors.md#version-bounds),
[ordinal sets](../leg-a-anchors.md#ordinal-sets) and [decoys](../leg-a-anchors.md#decoys). The
instance has its own page, [`init_nsproxy`](../../no-kallsyms/symbols/init_nsproxy.md). This
section covers what is specific to the time pair: one rule names two members, and nothing in
memory tells them apart. [`nsproxy.time_ns_for_children`](nsproxy.time_ns_for_children.md) shares
every step and links here.

![The words of init_nsproxy on x86_64 before 3.11 and at v6.12: one word holds &init_pid_ns under two names, and two words hold &init_time_ns from 5.6](../../assets/diagrams/nsproxy-version-words.svg)

### Release 5.6 and a named `init_time_ns` {#time-ns-release}

**What is read.** No memory: the kernel version parsed to `(major, minor)`
([`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)),
then the table's address for `init_time_ns`.

**The check.** The rule is
[`AnchorRule("nsproxy", "time_ns", "init_nsproxy", "symbol", ("init_time_ns",), since=(5, 6), expect=2, ordinal=TIME_NS_PAIR)`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L221-L230),
with [`TIME_NS_PAIR`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L149)
`= ("time_ns", "time_ns_for_children")`. Below 5.6 it is skipped and leaves no refusal. With no
release it is refused as *"nsproxy.{time_ns,time_ns_for_children}: kernel version unknown"*
([`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)).
When the table names no `init_time_ns`,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
refuses *"nsproxy.{time_ns,time_ns_for_children}: target(s) init_time_ns not in kallsyms"* before
counting.

**Why this value.** 5.6 added the pair: 5.5's
[`init_nsproxy`](https://elixir.bootlin.com/linux/v5.5/source/kernel/nsproxy.c#L29) has no time
namespace, and 5.6 declares [`time_ns`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L38)
and [`time_ns_for_children`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L39).
The members exist on every 5.6+ build, but the initialiser fills them only under
[`CONFIG_TIME_NS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L46), and
`init_time_ns` is only built then. A build without it leaves both words `NULL` and has no target
to name, so the unnamed refusal is its expected outcome.

**Worked example.** The pre-5.6 runs of the synthetic kernel (`3.10.0-1062.el7.x86_64`,
`4.18.0-1-686`) contain two `&init_time_ns` words, yet end with no claim for the pair and no
refusal: the rule never ran.

**Pinned by.** [`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188)
and [`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
(both expect no refusal below 5.6), and
[`test_describe_names_the_set_for_ordinal_rules`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L111)
(the braced rule name, shown on `cred`).

### Two hits, named in declaration order {#time-ns-pair}

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_nsproxy`, at most [`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB),
as masked pointer-sized words
([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
At v6.12 the initialiser writes [`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L47)
and [`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L48),
both `&init_time_ns`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the words equal to `&init_time_ns`.
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
sorts them by offset and needs exactly two. The lower is `time_ns`, the higher
`time_ns_for_children`, each an `ORDINAL` claim one pointer wide. One hit, or three, refuses both
with *"nsproxy.{time_ns,time_ns_for_children}: expected 2 symbol hit(s) in init_nsproxy, found N
(…)"*; the pair is never split.

**Why this value.** Two is the number of members the initialiser points at `init_time_ns`. The
order is the declaration order, [`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L39)
then [`time_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L40),
unchanged since 5.6. The initialiser lists `cgroup_ns` before the pair, but offsets follow the
declaration, where `cgroup_ns` comes after it.

**The discriminator, and its limit.** The count separates the pair from every other word of
`init_nsproxy`. Nothing separates the two members. A namespace change builds a new `nsproxy`
([`create_new_namespaces`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L67))
and leaves the time words of `init_nsproxy` alone, so both keep the same pointer. Only declaration order
names them. That is what makes this an [ordinal set](../../reference/glossary.md#ordinal-set).

**Decoys.** No other `nsproxy` member points at `init_time_ns`. A third hit can only come from a
following object inside an over-long window, and it refuses the pair
([decoys](../leg-a-anchors.md#decoys)).

**Worked example** (from the tests). The synthetic kernel puts the pair in words 7 and 8 of
`init_nsproxy`. On x86_64 the hits are +0x38 and +0x40: `time_ns` is `ORDINAL` at +0x38,
`time_ns_for_children` at +0x40. (The real v6.12 layout puts them at +0x30 and +0x38; the figure
shows that.)

**Pinned by.** [`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178)
and [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(shown on the `cred` pair).

### Order witness {#time-ns-witness}

**What is read.** No memory: the `EXACT` `task_struct` pins of the run.

**The check.** [`_order_witness`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L221)
runs [`check_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L88)
on those pins. On a contradiction it withholds every `ORDINAL` claim of the run, not only those of
`task_struct`, and names each struct once:
*"nsproxy.{time_ns,time_ns_for_children}: withheld -- declaration order contradicted"*
([`ORDINAL_WITHHELD_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L86)).
The leg then also skips population and leg B, but keeps every `EXACT` pin
([`leg.py#L387-L389`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L387-L389)).
See the [order witness](../../reference/glossary.md#order-witness) and
[the RANDSTRUCT check](../index.md#the-randstruct-check).

**Why this value.** No constant. At v6.12
[`struct nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L32)
carries no `__randomize_layout`, so its own order would survive
[`CONFIG_RANDSTRUCT`](../../reference/glossary.md#randstruct). The witness withholds the pair
anyway: it tests `task_struct` only and treats every `ORDINAL` claim alike.

**Illustration.** ![Declaration order against the pinned offsets: in-order pins pass, an inversion names the first offending pair](../../assets/diagrams/layout-order-witness.svg)

**Worked example** (from the test). Shuffled `task_struct` pins plus the pair at +0x40 and +0x48
give two lines after the witness sentence: one for `task_struct` and
*"nsproxy.{time_ns,time_ns_for_children}: withheld -- declaration order contradicted"*.

**Pinned by.** [`test_withheld_rules_are_named_per_struct_in_claim_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L490).
The skips: [`test_a_violation_refuses_population_and_withholds_ordinal_claims`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L440)
and [`test_an_order_violation_skips_the_code_stage`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L692)
(both shown on `task_struct` pins).

## Why the answer is unique

Two words of `init_nsproxy` hold `&init_time_ns`, so value matching alone cannot say which is
which. The count is still exact: the rule needs two hits, no more and no fewer. The name then
comes from the kernel's declaration order, where `time_ns` precedes `time_ns_for_children` on every
release since 5.6. That is an assumption about the layout, not a measurement of it, which is why
the claim is `ORDINAL` and why the [order witness](../index.md#the-randstruct-check) can withhold it
on a build whose `task_struct` pins look shuffled.

### When it declines

- *"nsproxy.{time_ns,time_ns_for_children}: kernel version unknown"*: no release could be parsed.
- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs. This is the usual outcome on a
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`).
- *"nsproxy.{time_ns,time_ns_for_children}: target(s) init_time_ns not in kallsyms"*: on a full
  table, a 5.6 or later kernel built without `CONFIG_TIME_NS`, where both slots read NULL.
- *"nsproxy.{time_ns,time_ns_for_children}: expected 2 symbol hit(s) in init_nsproxy, found N
  (…)"*: one hit, or three, is not split; both members are refused together.
- *"nsproxy.{time_ns,time_ns_for_children}: withheld -- declaration order contradicted"*: the order
  witness fired.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py)
