---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
  - src/pakunoda/recovery/layout/order.py
  - src/pakunoda/recovery/layout/derived.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
  - tests/unit/recovery/layout/test_derived.py
---

# `task_struct.files`

A pointer to the task's open-file table (`struct files_struct`). Pakunoda pins its offset from the one word of `init_task` that holds the address of `init_files`.

`core/vol3_contract.py` lists `task_struct.files` for `linux.pslist.PsList` and every plugin that builds on its task row, `linux.lsof.Lsof` among them, and for the `LinuxStacker` automagic.

## At a glance

| | |
|---|---|
| Kernel object | [`task_struct.files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144) |
| Used when | no BTF; leg A anchors on `init_task`, and kallsyms names `init_files` or the derive stage supplies it |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until` |
| Tier | EXACT |
| Emitted to the ISF | yes |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) is a static `files_struct`, and [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it through [`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126). ([symbol page](../../no-kallsyms/symbols/init_files.md))

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("task_struct", "files", "init_task", "symbol", ("init_files",))`
in `rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains the
solver in full.

1. `_scan_window` reads `init_task` from its base to the next kallsyms symbol, capped at
   `WINDOW_CAP` (16 KiB), and takes every pointer-sized word.
2. Each word goes through `canonical_pointer`, which applies `arch.mask_pointer` (on aarch64 it
   strips PAC and MTE tags by re-asserting the kernel sign extension) and keeps NULL as 0.
3. `rule_targets` resolves `init_files` to kallsyms addresses, widened by the port's
   `required_symbol_aliases`.
4. `_symbol_hits` collects every word equal to one of those addresses.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width at that offset,
   with the evidence `init_task+0x… == &init_files`.

```mermaid
flowchart TD
    A{init_task placed?} -->|no| R1[refused: init_task not in kallsyms]
    A -->|yes| B[read init_task up to the next symbol, at most 16 KiB]
    B --> C[mask every word with arch.mask_pointer]
    C --> D{kallsyms names init_files?}
    D -->|no| R2[refused: target not in kallsyms]
    D -->|yes| E[count words equal to init_files]
    E --> F{exactly 1?}
    F -->|no| R3[refused: expected 1, found n]
    F -->|yes| G[EXACT claim at that offset]
    G --> H[order witness and merge]
```

[Leg B](../leg-b-code-offsets.md) can also claim `task_struct.files`: the accessor model names 3 x86_64 and 3 aarch64 functions that read it ([accessor members](../reference/accessor-members.md)). The [merge](../index.md#the-merge-rule) joins the two claims when they agree (source `anchor+code`, tier stays `EXACT`) and drops both when the offsets differ.

## Why the answer is unique

`files` is the only `task_struct` member that refers to the open-file table. The pointers
that lead into `init_files` from elsewhere, such as its own `fdt`, live in `init_files`, not in
the `init_task` window. Exactly one word of the window should equal `&init_files`. The rule demands one hit and takes no tie-break: two words equal to it
refuse the rule. The `EXACT` pin then joins the [order witness](../index.md#the-randstruct-check),
which checks it against declaration order; on a contradiction the `ORDINAL` claims are withheld,
but this pin stays.

On a text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) `init_files` is not named. The derive stage then supplies it: `derived.derive_init_files` (rule E') takes the one in-image pointee of `init_task` whose first 64 bytes carry the `fdt == &fdtab` signature. The rule then matches against that derived address, and the evidence marks the name `(derived)`. Without the derivation the rule is refused as unnamed.

### When it declines

- *"task_struct.files: target(s) init_files not in kallsyms"*: the table names no target. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) names no data symbols, so this is the outcome there
  when `derive_init_files` also finds no unique pointee.
- *"task_struct.files: expected 1 symbol hit(s) in init_task, found N (…)"*: no word, or more
  than one, equals the target. The candidate offsets are listed.
- *"init_task: not in kallsyms"*: `init_task` has no address, named or placed, so no `init_task`
  rule runs.
- *"task_struct.files: offset disagreement, …; both dropped"*: the merge found leg B
  placing the member elsewhere.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py)
- [`derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
- [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
