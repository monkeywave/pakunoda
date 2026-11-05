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

# `task_struct.stack`

The base of the task's kernel stack. Pakunoda pins its offset from the one word of `init_task` that holds the address of `init_stack` or `init_thread_union` (`rules.STACK_ALIASES`).

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.stack`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L797) |
| Used when | no BTF; leg A anchors on `init_task`, and kallsyms names `init_stack` or `init_thread_union` (`rules.STACK_ALIASES`) |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | yes |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) sets [`stack`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L71) to `init_stack`, an array the scheduler header declares as [`init_stack`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1897). The linker script places the label, and [`init_thread_union`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L398) and [`init_stack`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L399) are defined at the same address. Older kernels point at the thread_info at the start of `init_thread_union` instead, for example [`init_thread_info`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L123) on 2.6.26; that is the `init_thread_union` address too.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "stack", "init_task", "symbol", STACK_ALIASES)`
in `rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_task` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and takes every pointer-sized word.
2. Each word goes through `canonical_pointer`, which applies `arch.mask_pointer` (on aarch64 it
   strips PAC and MTE tags by re-asserting the kernel sign extension) and keeps NULL as 0.
3. `rule_targets` resolves `init_stack` or `init_thread_union` (`rules.STACK_ALIASES`) to kallsyms addresses, widened by the port's
   `required_symbol_aliases`.
4. `_symbol_hits` collects every word equal to one of those addresses.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_task+0x… == &init_stack/init_thread_union`.

```mermaid
flowchart TD
    A{init_task placed?} -->|no| R1[refused: init_task not in kallsyms]
    A -->|yes| B[read init_task up to the next symbol, at most 16 KiB]
    B --> C[mask every word with arch.mask_pointer]
    C --> D{kallsyms names init_stack/init_thread_union?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to init_stack/init_thread_union]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim at that offset]
    G --> H[order witness and merge]
```

[Leg B](../leg-b-code-offsets.md) cannot claim `task_struct.stack` on its own: the accessor model names 1 x86_64 function and none on aarch64 that reads it ([accessor members](../reference/accessor-members.md)), and leg B claims a member only when two functions agree. A lone vote is refused (*"task_struct.stack: one function (…) -- two independent functions are required (…)"*), so the anchor claim is the only source.

## Why the answer is unique

`stack` is the only member that holds the base of the stack. Saved stack pointers in
`thread` point inside the stack, not at its lowest address, so they do not equal the label.
Exactly one word of the window should equal `init_stack`. The rule demands one hit and takes no tie-break: two words equal to it
refuse the rule. The `EXACT` pin then joins the [order witness](../index.md#the-randstruct-check),
which checks it against declaration order; on a contradiction the `ORDINAL` claims are withheld,
but this pin stays.

The two targets are aliases, so the solver matches the word against the union of their addresses. Where both names exist they are one address, and the word still counts once.

### When it declines

- *"task_struct.stack: target(s) init_stack/init_thread_union not in kallsyms"*: the table names no target. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) names no data symbols, so this is the usual outcome
  there.
- *"task_struct.stack: expected 1 symbol hit(s) in init_task, found N (…)"*: no word, or more
  than one, equals the target. The candidate offsets are listed.
- *"init_task: not in kallsyms"*: `init_task` has no address, named or placed, so no `init_task`
  rule runs.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
