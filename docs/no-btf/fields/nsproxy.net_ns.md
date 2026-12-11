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

# `nsproxy.net_ns`

A pointer to the network namespace (`struct net`): interfaces, routing tables, sockets and
`/proc/net`. Pakunoda pins its offset from the one word of `init_nsproxy` that holds the address
of `init_net`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38) |
| Used when | no BTF; leg A anchors on `init_nsproxy`, and kallsyms names both `init_nsproxy` and `init_net` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until`. The kernel fills the member only with `CONFIG_NET` |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`. The ISF gets at most a name-only, size-0 `nsproxy` stub with no members, written when `task_struct.nsproxy` is emitted ([what reaches the ISF](../index.md#what-reaches-the-isf)) |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38) is declared
unconditionally, right after `pid_ns_for_children`. Its initialiser in
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32),
[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41) `= &init_net`, sits
under [`CONFIG_NET`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L40), and the
target [`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L48) is
compiled only when the networking tree is
([`CONFIG_NET`](https://elixir.bootlin.com/linux/v6.12/source/Kbuild#L97)). `CONFIG_NET_NS` does
not matter here: without it no further network namespaces can be created, but `init_nsproxy` still
points at `init_net`. A task that unshares its network namespace gets the copy through
[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L110) in
`create_new_namespaces`.

![init_nsproxy's words matched against the initial namespaces: init_net pins net_ns at the sixth word](../../assets/diagrams/anchor-init-nsproxy-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("nsproxy", "net_ns", "init_nsproxy", "symbol", ("init_net",))`: kind
`symbol`, expect 1, no version window ([anchor rules](../reference/anchor-rules.md),
[leg A](../leg-a-anchors.md)).

1. Read `init_nsproxy` up to the next symbol in the run's symbol table (at most 16 KiB) as masked pointer-sized
   words.
2. Resolve `init_net` to its kallsyms address; refuse the rule as unnamed if the table lacks it.
3. Count the words equal to `&init_net`. Exactly one becomes an `EXACT` claim, evidence
   `init_nsproxy+0x… == &init_net`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_nsproxy window) --> B{init_net named?}
    B -->|yes| C(count words equal to init_net)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

The accessor model of [leg B](../leg-b-code-offsets.md) names no function that reads
`nsproxy.net_ns` ([accessor members](../reference/accessor-members.md)), so this anchor is the
only source.

## Details

The two steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where instance addresses come from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and the shared [decoys](../leg-a-anchors.md#decoys). This section covers what is specific to
`net_ns`.

### Reading `init_nsproxy` and naming `init_net`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_nsproxy`: its pointer-aligned words from the base to the next named symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The member is [`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38),
the fifth pointer after the reference count. Its position has moved: 3.10 also declares it fifth
([`net_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L31)), but
2.6.26 puts a `user_ns` pointer in front of it and declares it sixth
([`net_ns`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/nsproxy.h#L31)). The
rule matches a value, not a position, so the move costs nothing. The initialiser
[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41) `= &init_net` sits
under `CONFIG_NET`; 2.6.26 spells the same guard as the
[`INIT_NET_NS`](https://elixir.bootlin.com/linux/v2.6.26/source/include/net/net_namespace.h#L77)
macro.

**The check.** The rule is
[`AnchorRule("nsproxy", "net_ns", "init_nsproxy", "symbol", ("init_net",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L219):
`expect` 1, `inner_words` 0, no `since` or `until`. Without an `init_nsproxy` address the solver
records *"init_nsproxy: not in kallsyms"* and runs no `nsproxy` rule
([`recover_static_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L184)).
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
resolves `init_net` through
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)
(no port aliases it). An empty address set gives
*"nsproxy.net_ns: target(s) init_net not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62))
before any counting, which is what a `CONFIG_NET=n` build produces: its member reads NULL and no
`init_net` exists. On a text-only table the target is often still named, because
[`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L49) is
exported and the `__ksymtab` carve can name it ([`init_net`](../../no-kallsyms/symbols/init_net.md)).
The instance is the harder half: the no-kallsyms route that publishes `init_nsproxy` follows
BTF offsets ([`init_nsproxy`](../../no-kallsyms/symbols/init_nsproxy.md)), so it does not run in
this regime, and the rule usually stops at the instance refusal.

**Why this value.** No threshold is tuned. The target is the name the kernel's initialiser writes
into the member.

**Pinned by.** [`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(the unnamed refusal, shown on `sched_class`) and
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
(shown on `init_cred`).

### One word equals `&init_net`

**What is read.** Every word of the window, compared with the address of `init_net`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps each equal word and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one: an `EXACT` claim, one pointer wide, evidence `init_nsproxy+0x… == &init_net`.
Any other count gives *"nsproxy.net_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*
with the candidate offsets.

**Why this value.** `expect` is 1 because one member holds `&init_net`. The discriminator is
equality with the first byte of `init_net`. `struct net` is large and many kernel pointers lead
into it (list heads, per-namespace tables), but they hold interior addresses and live outside this
window. Inside the window the neighbours point at `init_pid_ns` and `init_time_ns`, or hold NULL
when a namespace is configured out. The shared decoys are on the leg A
[decoys](../leg-a-anchors.md#decoys) list.

**Illustration.** The `+0x28` row of the figure above.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py))
`net_ns` is word 5 of `init_nsproxy`: on x86_64 the one word equal to `&init_net` is at +0x28,
so the claim is `nsproxy.net_ns` at +0x28, 8 bytes, `EXACT`, evidence
`init_nsproxy+0x28 == &init_net`; on x86_32 it is +0x14, 4 bytes.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104),
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
and [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(shown on the `cred` pair).

## Why the answer is unique

The rule matches the start of `init_net`, not any address inside it. `init_nsproxy` holds that
address in one member, so the window has one equal word. A kernel without networking has no
`init_net` symbol at all; the rule then refuses as unnamed rather than counting zero hits. Two
equal words would also refuse the rule; there is no tie-break.

### When it declines

- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs. This is the usual outcome on a
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`); the layout leg does not derive `init_nsproxy`.
- *"nsproxy.net_ns: target(s) init_net not in kallsyms"*: the table does not name `init_net`. On a
  full table that means a kernel built without `CONFIG_NET`.
- *"nsproxy.net_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*: no word, or more than
  one, equals the target.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
