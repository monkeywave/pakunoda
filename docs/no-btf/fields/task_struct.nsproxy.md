---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/order.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `task_struct.nsproxy`

A pointer to the task's namespace set (`struct nsproxy`). Pakunoda pins its offset from the one word of `init_task` that holds the address of `init_nsproxy`.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151) |
| Used when | no BTF; leg A anchors on `init_task`, and kallsyms names `init_nsproxy` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | yes |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) is the initial namespace set, and [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it through [`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132). A task that unshares or enters a namespace gets a new `nsproxy`; the idle task never does. ([symbol page](../../no-kallsyms/symbols/init_nsproxy.md))

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "nsproxy", "init_task", "symbol", ("init_nsproxy",))`
in `rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_task` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and takes every pointer-sized word.
2. Each word goes through `canonical_pointer`, which applies `arch.mask_pointer` (on aarch64 it
   strips PAC and MTE tags by re-asserting the kernel sign extension) and keeps NULL as 0.
3. `rule_targets` resolves `init_nsproxy` to kallsyms addresses, widened by the port's
   `required_symbol_aliases`.
4. `_symbol_hits` collects every word equal to one of those addresses.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_task+0x… == &init_nsproxy`.

```mermaid
flowchart TD
    A{init_task placed?} -->|no| R1[refused: init_task not in kallsyms]
    A -->|yes| B[read init_task up to the next symbol, at most 16 KiB]
    B --> C[mask every word with arch.mask_pointer]
    C --> D{kallsyms names init_nsproxy?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to init_nsproxy]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim at that offset]
    G --> H[order witness and merge]
```

[Leg B](../leg-b-code-offsets.md) can also claim `task_struct.nsproxy`: the accessor model names 4 x86_64 and 4 aarch64 functions that read it ([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule) joins the two claims when they agree (source `anchor+code`, tier stays `EXACT`) and drops both when the offsets differ.

## Why the answer is unique

`nsproxy` is the only `task_struct` member that refers to the namespace set. The single
namespaces (`init_uts_ns`, `init_net` and the rest) are reached through `init_nsproxy`, so their
addresses never stand in for it. Exactly one word of the window should equal `&init_nsproxy`. The rule demands one hit and takes no tie-break: two words equal to it
refuse the rule. The `EXACT` pin then joins the [order witness](../index.md#the-randstruct-check),
which checks it against declaration order; on a contradiction the `ORDINAL` claims are withheld,
but this pin stays.

The leg also scans `init_nsproxy` itself for the `nsproxy.*` members. That scan needs the `init_nsproxy` address, not this offset, so the two results are independent.

### When it declines

- *"task_struct.nsproxy: target(s) init_nsproxy not in kallsyms"*: the table names no target. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) names no data symbols, so this is the usual outcome
  there.
- *"task_struct.nsproxy: expected 1 symbol hit(s) in init_task, found N (…)"*: no word, or more
  than one, equals the target. The candidate offsets are listed.
- *"init_task: not in kallsyms"*: `init_task` has no address, named or placed, so no `init_task`
  rule runs.
- *"task_struct.nsproxy: offset disagreement, …; both dropped"*: the merge found leg B
  placing the member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
