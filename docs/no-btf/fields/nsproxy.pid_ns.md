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

# `nsproxy.pid_ns`

The pre-3.11 name of the PID namespace pointer in `struct nsproxy`. Pakunoda pins it on kernels
older than 3.11 from the one word of `init_nsproxy` that holds the address of `init_pid_ns`. From
3.11 on the same slot is [`nsproxy.pid_ns_for_children`](nsproxy.pid_ns_for_children.md).

## At a glance

| | |
|---|---|
| Kernel object | `nsproxy.pid_ns`, absent at v6.12; last declared in [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30) at v3.10 |
| Used when | no BTF; leg A anchors on `init_nsproxy`, kallsyms names `init_nsproxy` and `init_pid_ns`, and the kernel release is known |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | before 3.11 (rule `until=(3, 11)`, exclusive) |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`, but no `nsproxy` type is written into the ISF |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

At v3.10, [`struct nsproxy`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L25)
declares [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30)
between `mnt_ns` and `net_ns`, and [`init_nsproxy`](https://elixir.bootlin.com/linux/v3.10/source/kernel/nsproxy.c#L31)
sets [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/nsproxy.c#L38) to
[`init_pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/pid.c#L70) without a
configuration guard. The member was renamed in 3.11 to
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v3.11/source/include/linux/nsproxy.h#L34),
because it names the namespace new children are born into, not necessarily the caller's own. The
slot and its initial value did not move. At v6.12 only the new name exists
([`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L37)).

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`; the same word-equality test runs over `init_nsproxy`.

## How Pakunoda finds it

The rule is `AnchorRule("nsproxy", "pid_ns", "init_nsproxy", "symbol", ("init_pid_ns",),
until=(3, 11))`: kind `symbol`, expect 1, version window "before 3.11"
([anchor rules](../reference/anchor-rules.md), [leg A](../leg-a-anchors.md)).

1. **Check the version.** `rules_for("init_nsproxy", release)` includes this rule only when the
   parsed `(major, minor)` release is below `(3, 11)`. On 3.11 and later the
   `pid_ns_for_children` rule takes its place.
2. **Read the window.** `init_nsproxy` up to the next kallsyms symbol (at most 16 KiB), as masked
   pointer-sized words.
3. **Count hits.** Words equal to `&init_pid_ns`; exactly one is required.
4. **Claim.** That offset is `pid_ns`, one pointer wide, `EXACT`, with the evidence
   `init_nsproxy+0x… == &init_pid_ns`.

```mermaid
flowchart TD
    A[kernel release] --> B{before 3.11?}
    B -->|unknown| V[refused: kernel version unknown]
    B -->|no| P[pid_ns_for_children rule instead]
    B -->|yes| C{init_nsproxy and init_pid_ns named?}
    C -->|no| U[refused: not in kallsyms]
    C -->|yes| D[count words equal to init_pid_ns]
    D --> E{exactly 1?}
    E -->|no| X[refused: expected 1, found n]
    E -->|yes| R[pid_ns at that offset, EXACT]
```

`test_rules.py` checks the split (`test_nsproxy_pid_ns_rename_at_3_11`), and `test_anchors.py`
checks that a 3.10 release claims `pid_ns` and not `pid_ns_for_children`. The accessor model of
[leg B](../leg-b-code-offsets.md) names no function that reads `nsproxy.pid_ns`, so this anchor is
the only source.

## Why the answer is unique

`init_nsproxy` stores `&init_pid_ns` in this member only, so the window holds one equal word.
`init_pid_ns` is also the target of `pid.numbers`, but that rule scans `init_struct_pid`, a
different window. The name, though, comes from the release number alone: the rule does not read
the build to see which spelling it uses. Exactly one of the two rules applies to any known release,
so the slot is never claimed under both names.

### When it declines

- *"nsproxy.pid_ns: kernel version unknown"*: no release could be parsed. Every bounded rule is
  refused this way, so `pid_ns_for_children` is refused next to it; the unbounded `nsproxy` rules
  still run.
- *"init_nsproxy: not in kallsyms"*: no `nsproxy` rule runs. This is the usual outcome on a
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`).
- *"nsproxy.pid_ns: target(s) init_pid_ns not in kallsyms"*: the table does not name the target.
- *"nsproxy.pid_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*: no word, or more than
  one, equals the target.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
