---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `nsproxy.cgroup_ns`

A pointer to the cgroup namespace, which sets the root a task sees in `/proc/<pid>/cgroup`.
Pakunoda pins it from 4.6 on, from the one word of `init_nsproxy` that holds the address of
`init_cgroup_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L41) |
| Used when | no BTF; leg A anchors on `init_nsproxy`, kallsyms names `init_nsproxy` and `init_cgroup_ns`, and the kernel release is known |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | from 4.6 (rule `since=(4, 6)`); the kernel fills the member only with `CONFIG_CGROUPS` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`. The ISF gets at most a name-only, size-0 `nsproxy` stub with no members, written when `task_struct.nsproxy` is emitted ([what reaches the ISF](../index.md#what-reaches-the-isf)) |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

Cgroup namespaces arrived in 4.6, which added
[`cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/include/linux/nsproxy.h#L37) as the last
member of `struct nsproxy` and set it in
[`cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/kernel/nsproxy.c#L44); 4.5's
[`init_nsproxy`](https://elixir.bootlin.com/linux/v4.5/source/kernel/nsproxy.c#L31) has no such
member. At v6.12 it is still declared last,
[`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L41), after the
time-namespace pair that 5.6 inserted ahead of it. The declaration is unconditional; the
initialiser [`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L44)
`= &init_cgroup_ns` sits under [`CONFIG_CGROUPS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L43).
The target [`init_cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L213)
is defined in the cgroup core, not in `kernel/cgroup/namespace.c`. Unsharing installs a copy
through [`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L103) in
`create_new_namespaces`.

![init_nsproxy's words matched against the initial namespaces: init_cgroup_ns pins cgroup_ns at the last word](../../assets/diagrams/anchor-init-nsproxy-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("nsproxy", "cgroup_ns", "init_nsproxy", "symbol", ("init_cgroup_ns",),
since=(4, 6))`: kind `symbol`, expect 1, version window "from 4.6"
([anchor rules](../reference/anchor-rules.md), [leg A](../leg-a-anchors.md)).

1. **Check the version.** The rule applies only at release 4.6 or later. On an older known release
   it is skipped silently: the member does not exist, so there is nothing to refuse.
2. **Read the window.** `init_nsproxy` up to the next symbol in the run's symbol table (at most 16 KiB), as masked
   pointer-sized words.
3. **Count hits.** Words equal to `&init_cgroup_ns`; exactly one is required.
4. **Claim.** `EXACT`, one pointer wide, evidence `init_nsproxy+0x… == &init_cgroup_ns`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{release 4.6+?} -->|yes| B(read the init_nsproxy window)
    A -->|older| S[not run: no member]
    B --> C(look up init_cgroup_ns, count equal words)
    C --> D{named, 1 hit?}
    D -->|yes| E[EXACT at that offset]
    A -->|unknown| X[refused]
    D -->|unnamed, 0 or 2+| X
```

`test_anchors.py` checks that a 3.10 release produces no `cgroup_ns` claim and no refusal for it.
The accessor model of [leg B](../leg-b-code-offsets.md) names no function that reads
`nsproxy.cgroup_ns` ([accessor members](../reference/accessor-members.md)).

## Details

The three steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where instance addresses come from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [`since` and `until`](../leg-a-anchors.md#version-bounds),
[counting hits](../leg-a-anchors.md#counting) and the shared [decoys](../leg-a-anchors.md#decoys).
This section covers what is specific to `cgroup_ns`: its 4.6 lower bound, its target and its
neighbours.

### The 4.6 bound

**What is read.** The run's kernel version, parsed to a `(major, minor)` release
([`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)).

**The check.** [`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
keeps the rule when the release is `(4, 6)` or later. An older release leaves the rule out of
[`rules_for`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L256)
with no refusal. No release at all puts it in
[`unapplied_bounded_rules`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L263),
and the solver records *"nsproxy.cgroup_ns: kernel version unknown"*
([`VERSION_UNKNOWN_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L60)).
That refusal is recorded whether or not `init_nsproxy` is named.

**Why this value.** It is the kernel's: 4.6 added
[`cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/include/linux/nsproxy.h#L37) as the
last member of `struct nsproxy`, and its initialiser
[`cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/kernel/nsproxy.c#L44)
`= &init_cgroup_ns`. The 4.5 initialiser
[`init_nsproxy`](https://elixir.bootlin.com/linux/v4.5/source/kernel/nsproxy.c#L31) ends at
`net_ns`. Running the rule on 4.5 would only produce an unnamed refusal for a member that does not
exist, so the bound turns that noise into silence.

**Pinned by.** [`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188)
(a 3.10 release: no `cgroup_ns` claim and no refusal),
[`test_unknown_kernel_version_withholds_bounded_rules_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L324)
(shown on `thread_pid` and `pids`) and
[`test_applies_to_window`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L92).
No test places a release on either side of 4.6 itself.

### Reading `init_nsproxy` and naming `init_cgroup_ns`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_nsproxy`: its pointer-aligned words from the base to the next named symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The member is [`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L41).
Since 5.6 it sits after the time-namespace pair
([`cgroup_ns`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L40)), two
words later than in 4.6; the rule matches a value, so the move costs nothing. The initialiser
[`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L44) sits under
`CONFIG_CGROUPS`. The target is defined in the cgroup core:
[`init_cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L213) at
v6.12, and in the single-file [`init_cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/kernel/cgroup.c#L222)
at 4.6. Both files are built only with `CONFIG_CGROUPS`.

**The check.** The rule is
[`AnchorRule("nsproxy", "cgroup_ns", "init_nsproxy", "symbol", ("init_cgroup_ns",), since=(4, 6))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L220).
Without an `init_nsproxy` address the solver records *"init_nsproxy: not in kallsyms"*
([`recover_static_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L184)).
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
resolves the target through
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)
(no port aliases it). An empty address set gives
*"nsproxy.cgroup_ns: target(s) init_cgroup_ns not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62))
before any counting. A `CONFIG_CGROUPS=n` build ends there: the slot reads NULL and the target
does not exist.

**Why this value.** No threshold is tuned. The target is the name the kernel's initialiser writes
into the member.

**Pinned by.** [`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(the unnamed refusal, shown on `sched_class`) and
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
(shown on `init_cred`).

### One word equals `&init_cgroup_ns`

**What is read.** Every word of the window, compared with the address of `init_cgroup_ns`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps each equal word and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one: an `EXACT` claim, one pointer wide, evidence
`init_nsproxy+0x… == &init_cgroup_ns`. Any other count gives
*"nsproxy.cgroup_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*.

**Why this value.** `expect` is 1 because one member holds `&init_cgroup_ns`. The discriminator is
equality with the first byte of `init_cgroup_ns`. The nearest look-alikes are the two
`init_time_ns` words just before it, which equal a different static and belong to the `time_ns`
ordinal pair. `init_css_set`, which `init_cgroup_ns` points at through its `root_cset`, is the
target of `task_struct.cgroups`, not of this rule, and that pointer lives inside `init_cgroup_ns`,
outside this window. The shared decoys are on the leg A [decoys](../leg-a-anchors.md#decoys) list.

**Illustration.** The `+0x40` row of the figure above.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py))
at release 5.10, `cgroup_ns` is word 6 of `init_nsproxy`, ahead of the time pair; the world is not
laid out in kernel order, and the rule does not need it to be. On x86_64 the one word equal to
`&init_cgroup_ns` is at +0x30, so the claim is `nsproxy.cgroup_ns` at +0x30, 8 bytes, `EXACT`,
evidence `init_nsproxy+0x30 == &init_cgroup_ns`. On a real v6.12 x86_64 build the same word sits
at +0x40, as in the figure.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104),
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
(at release 4.18, `cgroup_ns` at +0x18) and
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(shown on the `cred` pair).

## Why the answer is unique

On 4.6 and later, `init_cgroup_ns` is referenced once in `init_nsproxy`, so one word equals its
address. Before 4.6 the rule does not run, which keeps it from searching a struct that has no such
slot. A kernel built without cgroups has the slot but no target symbol, so the rule refuses as
unnamed instead of claiming a NULL word.

### When it declines

- *"nsproxy.cgroup_ns: kernel version unknown"*: no release could be parsed, so the `since` bound
  cannot be tested. The rule is not guessed.
- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs. This is the usual outcome on a
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`).
- *"nsproxy.cgroup_ns: target(s) init_cgroup_ns not in kallsyms"*: the table does not name the
  target; on a full table, a kernel built without `CONFIG_CGROUPS`.
- *"nsproxy.cgroup_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*: no word, or more
  than one, equals the target.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
