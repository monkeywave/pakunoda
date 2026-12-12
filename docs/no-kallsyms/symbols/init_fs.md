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
| Used when | kallsyms does not name it: a `CONFIG_KALLSYMS_ALL=n` table holds only text symbols and, from v6.10, `__start_`/`__stop_` section markers, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | All ports; the code has no architecture gate. The route needs BTF |
| Kernel versions | every BTF kernel that describes `task_struct.fs` |
| Pakunoda function | `symbol_synthesis.pointer_chains.adopt_one_hop_globals` |

## What it is in the kernel

[`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) is a static
[`fs_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L9). Its
initialiser sets only the counters, the lock and `umask`. The boot path fills in
[`fs_struct.root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L15)
when it mounts the root filesystem.

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it
through [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125), the
[`task_struct.fs`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1141)
member. Pakunoda relies on that one member. Older kernels define the object elsewhere: up to
v2.6.28 each architecture's `init_task.c` declares it `static`, as 2.6.26's x86
[`init_fs`](https://elixir.bootlin.com/linux/v2.6.26/source/arch/x86/kernel/init_task.c#L13) shows.
From v2.6.29 generic code defines it. Up to v4.15 the `INIT_TASK` macro wires it in through its
[`fs`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L159) line. The
pointer is the same, and only BTF kernels, all later than v4.15, use this route.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

1. The symbol synthesis runs once `init_task` is placed and a BTF type table exists.
2. `_init_task_pointer` takes the offset of `task_struct.fs` from BTF and reads that word of
   `init_task`.
3. `adopt_static_global` applies the [residency gate](../../reference/glossary.md#residency-gate).
   The address must lie inside the [kernel-image window](../../reference/glossary.md#kernel-image-window)
   that `ArchDefinition.runtime_kernel_image_va_range` gives for the run's slide. A statically
   linked global is an image address by construction.
4. A resident address is [de-shifted](../../reference/glossary.md#de-shift) into the
   [link frame](../../reference/glossary.md#link-frame) and
   [gap-filled](../../reference/glossary.md#gap-only) into the symbol table. A name kallsyms
   already supplied is kept.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    A(read init_task.fs) -->|kernel pointer| B{in image window?}
    B -->|yes| C[init_fs, de-shifted]
    A -->|no member or no pointer| X[withheld]
    B -->|no, or no window| X
```

The same step adopts [`init_nsproxy`](init_nsproxy.md) and [`init_cred`](init_cred.md), in that
order.

## Details

`init_fs` takes the plainest route of the pointer chains out of `init_task`: one read and one
gate. Both are the ones [`init_cred`](init_cred.md) uses, and the pilot explains them in full. The
two subsections below follow the chart and cover what is specific to `fs`.

![Three pointer words of init_task point into the kernel-image window. init_fs and init_nsproxy pass the residency gate. Pakunoda publishes init_files and init_net, the second hop, without the gate. If the fs word points at a slab fs_struct in the direct map, the gate withholds init_fs](../../assets/diagrams/init-task-pointer-fanout.svg)

### Reading `task_struct.fs`

**What is read.** The byte offset of
[`task_struct.fs`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1141), from
BTF, as in [the pilot's first step](init_cred.md#btf-gives-the-offset-of-task_structcred). Then one
pointer-sized word at `init_task` plus that offset. Tag bits are masked, the value must be a
kernel virtual address, and NULL counts as no pointer.

**The check.** [`_init_task_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L153)
returns a source named `init_task.fs`. The source is silent with *"BTF does not describe
'task_struct.fs'"* when the member is missing. It is silent with *"the field at +N did not read as
a kernel pointer"* when the word is not one. [`adopt_one_hop_globals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L336)
hands it to the gate second, after `init_nsproxy` and before `init_cred`.

**Why this value.** No threshold is involved. `fs_struct` is declared
[`__randomize_layout`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L16),
but Pakunoda reads no member of it here. The offset that matters is that of `task_struct.fs`,
and BTF states it for the build at hand, under [`CONFIG_RANDSTRUCT`](../../reference/glossary.md#randstruct) too.

**Worked example** (illustrative values). BTF places `fs` at `+0x828`. The word at
`&init_task + 0x828` reads `0xffffffff82b3e0c0`.

**Pinned by.** [`test_init_task_pointer_reads_a_member`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L369)
and its two silences in the same class: an absent BTF member and a NULL field.

### The residency gate, and the decoy it removes

**What is read.** Only the candidate from the previous step, compared with the
[kernel-image window](../../reference/glossary.md#kernel-image-window) for this architecture and
slide. The [pilot's residency-gate section](init_cred.md#the-residency-gate) gives the window on
each architecture and where its bounds come from.

**The check.** [`adopt_static_global`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L187)
runs [`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110):
`low <= va <= high`, both bounds inclusive. Inside, the address is de-shifted and published.
Outside, the gate [withholds](../../reference/glossary.md#withheld) `init_fs`, and the reason says it
*"read as …, which is outside the kernel-image window […]"*. The full text is under
[When it declines](#when-it-declines). With no window for this architecture and width, the gate
withholds every answer.

**Why it matters for `fs`.** The decoy is a real `fs_struct` that is not `init_fs`. Another CPU's
idle task, the closest relative of `init_task`, holds one; on SMP kernels from v3.2
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) names it
`swapper/N` after its CPU.
[`fork_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2694) creates it with
only [`CLONE_VM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2698), so
[`copy_fs`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1735) gives it a fresh
object from [`copy_fs_struct`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1750).
That object comes from the slab, so its address is a [direct-map](../../reference/glossary.md#direct-map)
address. On x86_64 and arm64 that address lies outside the kernel-image window, so the gate
withholds it instead of publishing a live copy as `init_fs`. The x86_32 window lies inside the
direct map, so there a slab address inside the window passes.

**What is not checked.** The gate tests the address only. Nothing at the pointee is read before
publication: not `users`, not the lock, not `root`. The `super_blocks` walk later starts from
`init_fs.root.mnt`, but its failure refuses only [`super_blocks`](super_blocks.md). It does not
take `init_fs` back.

**Worked example** (illustrative values, x86_64). `0xffffffff82b3e0c0` lies inside
`0xffffffff80000000`–`0xffffffffbfffffff`, so it passes. With a slide of `0x1000000` the
published link-frame address is `0xffffffff81b3e0c0`. Had the word read `0xffff888003a41c00`, a
direct-map address, `init_fs` would have been withheld.

**Pinned by.** [`test_a_slab_pointer_is_refused_rather_than_published`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L763)
(a direct-map `init_task.fs` is withheld, and the refusal says *"outside the kernel-image window"*).
[`TestImageResidency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L333)
pins the gate itself, and
[`test_walked_from_init_fs_and_de_shifted`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py#L239)
pins the published value.

## Why the answer is unique

There is one candidate: the word at the BTF-stated offset. The residency gate does not choose
between candidates. It only rejects. A `task_struct.fs` that points into slab is a different
object. Publishing it under a static name would make Volatility read a live process's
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
