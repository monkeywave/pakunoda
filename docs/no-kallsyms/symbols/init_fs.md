---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
source:
  - src/pakunoda/symbol_synthesis/pointer_chains.py
  - src/pakunoda/symbol_synthesis/sources.py
tests:
  - tests/unit/test_data_symbols_namespace_family.py
  - tests/unit/test_data_symbols_static_recoveries.py
---

# `init_fs`

The filesystem context of the idle task: its root and working directory. Volatility 3 types it
as `struct fs_struct` (`core/vol3_contract.py`). Inside Pakunoda it is the start of the
`super_blocks` walk, through `init_fs.root.mnt->mnt_sb`.

## At a glance

| | |
|---|---|
| Kernel object | `struct fs_struct init_fs` defined in [`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) |
| Used when | kallsyms does not name it: a `CONFIG_KALLSYMS_ALL=n` table holds text symbols only, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | All ports; the code has no architecture gate. The route needs BTF, and no 32-bit x86 kernel seen so far ships it |
| Kernel versions | every BTF kernel that describes `task_struct.fs` |
| Pakunoda function | `symbol_synthesis.pointer_chains.adopt_one_hop_globals` |

## What it is in the kernel

[`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) is a static
[`fs_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L9). Its
initialiser sets only the counters and the lock. The boot path fills in
[`fs_struct.root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L15)
when it mounts the root filesystem.

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it
through [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125), the
[`task_struct.fs`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1141)
member. Pakunoda relies on that one member.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

1. The data-symbol synthesis runs once `init_task` is placed and a BTF type table exists.
2. `_init_task_pointer` takes the offset of `task_struct.fs` from BTF and reads that word of
   `init_task`.
3. `adopt_static_global` applies the residency gate: the address must lie inside the
   kernel-image window that `ArchDefinition.kernel_image_va_range` states, because a statically
   linked global is an image address by construction.
4. A resident address is de-shifted into the link frame and gap-filled into the symbol table.
   A name kallsyms already supplied is kept.

```mermaid
flowchart TD
    A{BTF describes task_struct.fs?} -->|no| X[withheld]
    A -->|yes| B{word reads as a kernel pointer?}
    B -->|no| X
    B -->|yes| C{image window known?}
    C -->|no| X
    C -->|yes| D{address inside the image window?}
    D -->|no| X
    D -->|yes| E[init_fs, de-shifted, gap-filled]
```

The same step adopts [`init_nsproxy`](init_nsproxy.md) and [`init_cred`](init_cred.md), in that
order.

## Why the answer is unique

There is one candidate: the word at the BTF-stated offset. The residency gate does not choose
between candidates. It only rejects. A `task_struct.fs` that points into slab is a different
object, and publishing it under a static name would make Volatility read a live process's
`fs_struct` as the kernel's. Where kallsyms also names `init_fs`, kallsyms wins the merge and a
mismatch raises a *"Symbol base disagreement"* warning.

### When it declines

Every refusal reads *"'init_fs' was withheld, not merely absent: init_task.fs -- …"*, followed by
one cause:

- *"BTF does not describe 'task_struct.fs'"*.
- *"the field at +N did not read as a kernel pointer"*.
- *"it read as …, which is outside the kernel-image window […]; a statically linked global is an
  image address by construction, so this pointer is holding some other object"*.
- *"it read as …, and the architecture declines to place the kernel image at this address width,
  so no residency test could be applied"*.

A withheld `init_fs` also stops the `super_blocks` walk, which names `init_fs` as its missing
anchor. See [regimes](../../how-it-works/regimes.md), the
[init_task explainer](../../how-it-works/init-task.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py)
- [`test_data_symbols_static_recoveries.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py)
