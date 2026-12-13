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

The pointer `net_ns` identifies the network namespace (`struct net`) for interfaces, routing
tables, sockets and `/proc/net`. Pakunoda searches `init_nsproxy` for the one word that points
to `init_net`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38) |
| Used when | Without BTF, leg A needs the addresses of `init_nsproxy` and `init_net` in the symbol table. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. The kernel sets this pointer only with `CONFIG_NET`. |
| Tier | EXACT |
| Emitted to the ISF | No. Pakunoda records the claim under `layout_types.claims`. When the emitter writes `task_struct.nsproxy`, it includes a size-0 `nsproxy` stub with no members in the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)). |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

In v6.12, the kernel declares
[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38)
immediately after `pid_ns_for_children` in every configuration. In
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32), the
initialiser sets [`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41)
to `&init_net` only if
[`CONFIG_NET`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L40) is enabled.
The same option controls whether the kernel builds the networking code that defines
[`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L48) (see
[`CONFIG_NET`](https://elixir.bootlin.com/linux/v6.12/source/Kbuild#L97)).

With networking enabled, `init_nsproxy` points to `init_net` even if `CONFIG_NET_NS` is
disabled. This second option controls whether a task can create another network namespace. When
a task unshares its namespace, `create_new_namespaces` sets
[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L110) to point to the
new network namespace.

![init_nsproxy's words matched against the initial namespaces: init_net pins net_ns at the sixth word](../../assets/diagrams/anchor-init-nsproxy-words.svg)

## How Pakunoda finds it

The rule `AnchorRule("nsproxy", "net_ns", "init_nsproxy", "symbol", ("init_net",))` requires one
match. This `symbol` rule has no release limits (see
[anchor rules](../reference/anchor-rules.md) and [leg A](../leg-a-anchors.md)).

1. Read the pointer-sized words in `init_nsproxy` and apply the pointer mask to each non-NULL
   value. Stop at the next symbol in the table or after 16 KiB, whichever comes first.
2. Look up `init_net` in the symbol table. If the name is missing, report the missing target and
   stop.
3. Count the words that contain `&init_net`. A single match gives an `EXACT` claim with the
   evidence `init_nsproxy+0x… == &init_net`.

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

The accessor model for [leg B](../leg-b-code-offsets.md) lists no function that reads
`nsproxy.net_ns` (see [accessor members](../reference/accessor-members.md)). Thus, only the
anchor can supply this offset.

## Details

The leg A page explains
[where instance addresses come from](../leg-a-anchors.md#instance-addresses), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and how the solver distinguishes matches
from other words (see [counting hits](../leg-a-anchors.md#counting) and
[decoys](../leg-a-anchors.md#decoys)). Here we examine how the kernel configuration affects
`net_ns` and which addresses qualify.

### Reading `init_nsproxy` and naming `init_net`

**What is read.** Starting at `init_nsproxy`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

In v6.12, [`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38)
is the fifth pointer after the reference count. The kernel declared
[`net_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L31) in the
same position in v3.10. In v2.6.26, an additional `user_ns` pointer preceded
[`net_ns`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/nsproxy.h#L31), which
made it the sixth pointer. Since the rule compares addresses, this change in position has no
effect.

The initialiser sets
[`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41) to `&init_net`
under `CONFIG_NET`. In v2.6.26, the macro
[`INIT_NET_NS`](https://elixir.bootlin.com/linux/v2.6.26/source/include/net/net_namespace.h#L77)
applied the same condition.

**The check.** The rule
[`AnchorRule("nsproxy", "net_ns", "init_nsproxy", "symbol", ("init_net",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L219)
specifies `expect = 1` and `inner_words = 0`. It has no `since` or `until` limit. If the address
of `init_nsproxy` is missing,
[`recover_static_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L184)
reports *"init_nsproxy: not in kallsyms"* and skips all `nsproxy` rules.

The function
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
obtains the target name from
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235).
No port defines an alias for `init_net`. If the address is missing, the solver reports
*"nsproxy.net_ns: target(s) init_net not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62))
before counting matches. With `CONFIG_NET=n`, the pointer is NULL and the target does not exist.

Even with a text-only table, the `__ksymtab` search can often supply the address of
[`init_net`](https://elixir.bootlin.com/linux/v6.12/source/net/core/net_namespace.c#L49) because
the kernel exports it (see [`init_net`](../../no-kallsyms/symbols/init_net.md)). The no-kallsyms
procedure for [`init_nsproxy`](../../no-kallsyms/symbols/init_nsproxy.md) requires BTF offsets,
so it cannot supply the instance in this regime. The solver usually stops at the missing
instance.

**Why this value.** The kernel initialiser specifies the target. The solver compares addresses
directly, so no threshold applies.

**Pinned by.** For a missing target, see
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(`sched_class`). The test
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
covers a missing instance (`init_cred`).

### One word equals `&init_net`

**What is read.** The solver compares each word in the window with the address of `init_net`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words. If exactly one word matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns its offset to `net_ns`. This `EXACT` claim spans one pointer. The evidence reads
`init_nsproxy+0x… == &init_net`.

For any other count, the solver lists the candidate offsets and reports *"nsproxy.net_ns:
expected 1 symbol hit(s) in init_nsproxy, found N (…)"*. It makes no claim.

**Why this value.** One member holds `&init_net`, so `expect` is 1. Only the address of the
first byte matches. Many kernel pointers refer to list heads and per-namespace tables inside the
large `struct net`. Those pointers lie outside this window and contain interior addresses.

In the v6.12 layout in the figure, the neighbouring words in `init_nsproxy` point to
`init_pid_ns` and `init_time_ns`. A pointer can also be NULL if the corresponding subsystem is
absent. For other possible matches, see the list of [decoys](../leg-a-anchors.md#decoys) on the
leg A page.

**Illustration.** See the `+0x28` row in the figure.

**Worked example.** In the synthetic kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`net_ns` occupies word 5 of `init_nsproxy`. On x86_64, only the word at `+0x28` contains
`&init_net`. The solver assigns `nsproxy.net_ns` an offset of `+0x28`, a width of 8 bytes and
tier `EXACT`. The evidence reads `init_nsproxy+0x28 == &init_net`. On x86_32, the offset is
`+0x14` and the width is 4 bytes.

**Pinned by.** The test
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
verifies the offsets of the `nsproxy` members without a refusal. For 4-byte pointers, see
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584).
In
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241),
an extra word invalidates the count for the `cred` pair.

## Why the answer is unique

Only one member of `init_nsproxy` points to the start of `init_net`. A pointer into the object
fails the comparison. If a second word contains the start address, the solver rejects both
candidates.

Without networking, the kernel has no `init_net` symbol. The solver reports the missing target
before it can count matches.

### When it declines

- *"init_nsproxy: not in kallsyms"* The solver skips all `nsproxy` rules. This is the usual
  result with a text-only table (`CONFIG_KALLSYMS_ALL=n`), since the layout leg cannot derive
  `init_nsproxy`.
- *"nsproxy.net_ns: target(s) init_net not in kallsyms"* The table lacks `init_net`. With a full
  table, this indicates a kernel built without `CONFIG_NET`.
- *"nsproxy.net_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"* Either no word or
  several words contain `&init_net`. The diagnostic lists the candidate offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
