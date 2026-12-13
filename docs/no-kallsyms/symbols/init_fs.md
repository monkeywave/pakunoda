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

The filesystem context of the idle task includes its root and working directory. Volatility 3
assigns `init_fs` the type `struct fs_struct` (`core/vol3_contract.py`). To locate
`super_blocks`, Pakunoda starts at `init_fs` and follows `init_fs.root.mnt->mnt_sb`.

## At a glance

| | |
|---|---|
| Kernel object | `struct fs_struct init_fs` defined in [`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163) |
| Used when | Kallsyms omits `init_fs`. With `CONFIG_KALLSYMS_ALL=n`, the table contains only text symbols and, from v6.10, the section markers `__start_` and `__stop_`. With `CONFIG_KALLSYMS=n`, there is no table. |
| Architectures | All supported architectures. This method requires BTF and has no architecture-specific restriction. |
| Kernel versions | Any release for which BTF describes `task_struct.fs`. |
| Pakunoda function | `symbol_synthesis.pointer_chains.adopt_one_hop_globals` |

## What it is in the kernel

The static object [`init_fs`](https://elixir.bootlin.com/linux/v6.12/source/fs/fs_struct.c#L163)
has type
[`fs_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L9). Its
initialiser sets only the counters, the lock and `umask`. During boot, the kernel sets
[`fs_struct.root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L15)
when it mounts the root filesystem.

The initialiser of
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) stores the
address of `init_fs` in
[`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125). Pakunoda needs only
the offset of this member,
[`task_struct.fs`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1141).

Through v2.6.28, each architecture declared the object `static` in its own file (see
[`init_fs`](https://elixir.bootlin.com/linux/v2.6.26/source/arch/x86/kernel/init_task.c#L13) on
x86 in v2.6.26). From v2.6.29 onwards, the definition is in the generic code. Through v4.15, the
[`fs`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L159) entry in
the `INIT_TASK` macro set the same pointer. The kernels that use this BTF method all postdate
v4.15.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

1. **Locate the idle task.** Symbol synthesis requires the location of `init_task` and a BTF
   type table.
2. **Read the pointer.** The function `_init_task_pointer` obtains the offset of
   `task_struct.fs` from BTF and reads the corresponding word in `init_task`.
3. **Check the address.** The function `adopt_static_global` applies the
   [residency gate](../../reference/glossary.md#residency-gate). The address must lie within the
   [kernel-image window](../../reference/glossary.md#kernel-image-window) that
   `ArchDefinition.runtime_kernel_image_va_range` returns for the current slide. A statically
   linked global lies within this window.
4. **Record the symbol.** An address within the window is
   [de-shifted](../../reference/glossary.md#de-shift) into the
   [link frame](../../reference/glossary.md#link-frame) and
   [gap-filled](../../reference/glossary.md#gap-only) into the symbol table. If kallsyms already
   supplies `init_fs`, the merge keeps that value.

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

The same step processes [`init_nsproxy`](init_nsproxy.md) before `init_fs` and
[`init_cred`](init_cred.md) after it.

## Details

To recover `init_fs`, Pakunoda reads one pointer and checks its address. The page on
[`init_cred`](init_cred.md) explains both operations in detail. Here we examine why an idle task
on another CPU can supply a different `fs_struct`.

![Three pointer words of init_task point into the kernel-image window. init_fs and init_nsproxy pass the residency gate. Pakunoda publishes init_files and init_net, the second hop, without the gate. If the fs word points at a slab fs_struct in the direct map, the gate withholds init_fs](../../assets/diagrams/init-task-pointer-fanout.svg)

### Reading `task_struct.fs`

**What is read.** BTF supplies the byte offset of
[`task_struct.fs`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1141)
(see [the first step for `init_cred`](init_cred.md#btf-gives-the-offset-of-task_structcred)). Pakunoda
adds this offset to the physical address of `init_task` and reads one pointer-sized word. After
masking the tag bits, the value must be a non-NULL kernel virtual address.

**The check.** The function
[`_init_task_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L153)
returns a source named `init_task.fs`. If BTF lacks the member, the source reports *"BTF does
not describe 'task_struct.fs'"*. If the read yields no kernel pointer, the reason is *"the field
at +N did not read as a kernel pointer"*.

The function
[`adopt_one_hop_globals`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L336)
checks this source second, after `init_nsproxy` and before `init_cred`.

**Why this value.** The declaration of `fs_struct` contains
[`__randomize_layout`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fs_struct.h#L16).
At this step, however, Pakunoda reads no member of that structure. Only the offset of
`task_struct.fs` matters. BTF supplies it for this build, even with
[`CONFIG_RANDSTRUCT`](../../reference/glossary.md#randstruct). No threshold applies.

**Worked example** (illustrative values). BTF places `fs` at `+0x828`. The word at
`&init_task + 0x828` contains `0xffffffff82b3e0c0`.

**Pinned by.** The test
[`test_init_task_pointer_reads_a_member`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L369)
checks the read. Two tests in the same class cover an absent BTF member and a NULL pointer.

### The residency gate, and the decoy it removes

**What is read.** Pakunoda compares the address from the previous step with the
[kernel-image window](../../reference/glossary.md#kernel-image-window) for the architecture and
slide. The [residency check for `init_cred`](init_cred.md#the-residency-gate) explains how each
architecture determines the limits.

**The check.** The function
[`adopt_static_global`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L187)
calls
[`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110).
The condition `low <= va <= high` includes both endpoints. For an address within this range,
Pakunoda subtracts the slide and publishes the result.

Outside the range, the gate [withholds](../../reference/glossary.md#withheld) `init_fs`. The
reason states that the pointer *"read as …, which is outside the kernel-image window […]"* (see
[When it declines](#when-it-declines) for the full text). If the architecture supplies no window
for this address width, no candidate can pass.

**Why it matters for `fs`.** Another CPU's idle task has a valid `fs_struct` of its own. On SMP
kernels from v3.2 onwards,
[`init_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7675) names
that task `swapper/N`, where `N` is the CPU number. The function
[`fork_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2694) creates the
task with only [`CLONE_VM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2698).
Consequently, [`copy_fs`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1735)
obtains a new object from
[`copy_fs_struct`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1750).

The kernel allocates this copy from the slab. Its
[direct-map](../../reference/glossary.md#direct-map) address lies outside the kernel-image
window on x86_64 and arm64. The gate therefore prevents Pakunoda from publishing the copy as
`init_fs`. On x86_32, the window lies within the direct map. A slab address in the window passes
the check.

**What is not checked.** The gate checks only the address. Pakunoda publishes `init_fs` without
first reading `users`, the lock or `root`. A later walk starts at `init_fs.root.mnt`. If it
fails, Pakunoda refuses only [`super_blocks`](super_blocks.md) and retains `init_fs`.

**Worked example** (illustrative values, x86_64). The address `0xffffffff82b3e0c0` lies within
the range `0xffffffff80000000`–`0xffffffffbfffffff`. Subtracting the slide of `0x1000000` gives
the link-frame address `0xffffffff81b3e0c0`. A direct-map address such as `0xffff888003a41c00`
falls outside this range, so Pakunoda would withhold `init_fs`.

**Pinned by.** In
[`test_a_slab_pointer_is_refused_rather_than_published`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L763),
`init_task.fs` contains a direct-map address and the refusal includes *"outside the kernel-image
window"*. For the gate itself, see
[`TestImageResidency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L333).
The test
[`test_walked_from_init_fs_and_de_shifted`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py#L239)
checks the value that Pakunoda publishes.

## Why the answer is unique

BTF identifies one offset in `init_task`. The residency check can reject the pointer at that
offset, but it cannot select a different candidate. A pointer into the slab can refer to a live
task's `fs_struct`. Publishing that address as `init_fs` would cause Volatility to interpret a
private copy as the static object.

If kallsyms also names `init_fs`, the merge keeps its value. A mismatch produces a *"Symbol base
disagreement"* warning.

### When it declines

Each refusal starts with *"'init_fs' was withheld, not merely absent: init_task.fs -- …"* and
gives one of the following reasons.

- *"BTF does not describe 'task_struct.fs'"*.
- *"the field at +N did not read as a kernel pointer"*.
- *"it read as …, which is outside the kernel-image window […]; a statically linked global is an
  image address by construction, so this pointer is holding some other object"*.
- *"it read as …, and the architecture declines to place the kernel image at this address width,
  so no residency test could be applied"*.

If Pakunoda withholds `init_fs`, the `super_blocks` walk stops and identifies `init_fs` as the
missing anchor. For context, see [regimes](../../how-it-works/regimes.md), the
[init_task explainer](../../how-it-works/init-task.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py)
- [`test_data_symbols_static_recoveries.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_static_recoveries.py)
