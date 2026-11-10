---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
source:
  - src/pakunoda/symbol_synthesis/pointer_chains.py
  - src/pakunoda/symbol_synthesis/sources.py
  - src/pakunoda/recovery/layout/derived.py
  - src/pakunoda/pipeline_stages/layout_leg.py
tests:
  - tests/unit/test_data_symbols_namespace_family.py
  - tests/unit/recovery/layout/test_derived.py
---

# `init_cred`

The credentials of the idle task: root's uids, full capabilities and the initial user
namespace. Volatility 3 types it as `struct cred` (`core/vol3_contract.py`). Inside Pakunoda it
seeds `init_user_ns`, and the layout leg reads `cred.uid` through it.

## At a glance

| | |
|---|---|
| Kernel object | `struct cred init_cred` defined in [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) |
| Used when | kallsyms does not name it: a `CONFIG_KALLSYMS_ALL=n` table holds text symbols only, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | x86_64 and aarch64 through BTF; any architecture the layout leg runs on (x86_64, aarch64, x86_32) through rule C |
| Kernel versions | from 2.6.29, the first release with `struct cred`; rule C refuses a pre-cred kernel by name |
| Pakunoda function | `symbol_synthesis.pointer_chains.adopt_one_hop_globals`, `recovery.layout.derived.derive_init_cred` |

## What it is in the kernel

[`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) is a static
[`cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L111). Its first
member, [`cred.usage`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L112),
is a reference count, initialised to 4
([`usage`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L45)). It also points at
[`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60) and
[`init_groups`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L61).

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it
twice, through [`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121)
and [`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122). In the struct
the two members
[`task_struct.real_cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1111)
and [`task_struct.cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114)
are adjacent and declared just before
[`task_struct.comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128).
Before 2.6.29 the ids lived in `task_struct` itself; the old initialiser sets
[`user`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L156) directly.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

Two routes, each gap-only.

1. **BTF route** (`adopt_one_hop_globals`). BTF gives the offset of `task_struct.cred`. The word at
   that offset in `init_task` is read. It passes a residency gate (`_only_if_image_resident`): a
   statically linked global must lie inside the kernel-image window that
   `ArchDefinition.kernel_image_va_range` states. A resident answer is de-shifted and published.
2. **Layout-leg route, rule C** (`derive_init_cred`). With no BTF and a text-only kallsyms, the
   leg first pins `comm` as the one NUL-terminated idle comm in `init_task`. Below it, it collects
   every pair of adjacent equal, non-zero, image-placed words that do not point into `init_task`.
   A pair survives when the first word of its pointee is not a kernel virtual address, that is, a
   counter. Exactly one pair must survive. `_adopt_layout_derivations` de-shifts it and records it
   under `synthesised_symbols` with its evidence line.

```mermaid
flowchart TD
    A{BTF describes task_struct.cred?} -->|yes| B[read init_task.cred]
    B --> C{inside the kernel-image window?}
    C -->|yes| D[init_cred, de-shifted]
    C -->|no| X[withheld]
    A -->|no, layout leg| E{comm pinned uniquely?}
    E -->|no| X
    E -->|yes| F[adjacent equal in-image pairs below comm]
    F --> G{exactly one pointee opens with a counter?}
    G -->|yes| H[init_cred, in synthesised_symbols]
    G -->|no| X
```

## Why the answer is unique

The BTF route is one read at a stated offset. The residency gate can only remove an answer,
never promote one, so a borrowed slab pointer cannot be published under a static name.

Rule C rests on the declaration order. `real_cred` and `cred` are the only adjacent pair that
both hold one static's address and sit below `comm`. The module docstring names the one other pair
that survives the shape test inside the struct: `thread_node`, whose two words both hold
`&init_signals.thread_head`. Its pointee opens with a pointer back into `init_task`, while
`cred.usage` is a counter. The `comm` bound matters too: a text-only table names nothing after
`init_task`, so the window runs to its 16 KiB cap and takes in statics beyond the struct.

### When it declines

- BTF route: *"'init_cred' was withheld, not merely absent: init_task.cred -- …"*, followed by the
  cause. The cause is *"BTF does not describe 'task_struct.cred'"*, *"the field at +N did not read
  as a kernel pointer"*, an address *"outside the kernel-image window"*, or an image window the
  architecture cannot place.
- Rule C, `init_task` unnamed: *"init_cred: not in kallsyms and init_task is not in kallsyms to
  derive it from"*.
- Rule C, `comm` not unique: *"init_cred: not in kallsyms and init_task's comm is not pinned
  (found N idle comm hit(s): …)"*.
- Rule C, not exactly one survivor: *"init_cred: not in kallsyms and expected 1 adjacent equal
  in-image pointer pair in init_task below comm at +… whose pointee opens with a counter, found
  …"*. With no pair at all it adds *"; pre-cred kernel (< 2.6.29)?"*.

See [regimes](../../how-it-works/regimes.md), [leg A anchors](../../no-btf/leg-a-anchors.md)
and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)
- [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py)
- [`recovery/layout/test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
