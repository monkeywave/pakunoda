---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
source:
  - src/pakunoda/symbol_synthesis/namespaces.py
  - src/pakunoda/symbol_synthesis/sources.py
  - src/pakunoda/symbol_synthesis/pointer_chains.py
tests:
  - tests/unit/test_data_symbols_namespace_family.py
  - tests/unit/test_symbol_synthesis_binding.py
---

# `init_pid_ns`

`init_pid_ns` is the root PID namespace, the one host process IDs are numbered in; Volatility 3's
`linux.pidhashtable` requires it (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct pid_namespace init_pid_ns` defined in [`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79) |
| Used when | kallsyms has no data symbols (`KALLSYMS_ALL=n`) or no table (`KALLSYMS=n`). The symbol is `EXPORT_SYMBOL_GPL`ed, so the `__ksymtab` carve often names it; the recovery still runs and uses that value as one of its sources. |
| Architectures | Any architecture with BTF; nothing in the route is architecture-specific. |
| Kernel versions | No release range. The `thread_pid` source exists from 4.19; older kernels have two sources. |
| Pakunoda function | `namespaces._recover_init_pid_ns`, run by `namespaces.PidUserNsStep` |

## What it is in the kernel

[`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79) is a static
[`struct pid_namespace`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L26)
exported by [`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L94). Its
initialiser sets [`level`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L83) to 0,
[`child_reaper`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L84) to `&init_task`
and [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L85) to
`&init_user_ns`. When PID 1 is created, `copy_process` makes it the
[`child_reaper`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2559).

Two kernel records written by different code paths point at it from `init_task`:

- [`init_nsproxy.pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39),
  reached through [`init_task.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132).
- [`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49), whose first
  [`upid.ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59) is `&init_pid_ns`.
  It is reached through
  [`init_task.thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L143).
  [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L68) is an array of
  [`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50) embedded in
  [`struct pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L55), and entry
  0 is the outermost namespace.

Before 4.19 `task_struct` had no `thread_pid`; a task's pids lived in
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778).

## How Pakunoda finds it

1. Derive three readings, each a `DerivationSource` that carries either an address or the reason
   it has none:
    - `init_task.nsproxy -> nsproxy.pid_ns_for_children`;
    - `init_task.thread_pid -> pid.numbers[0].ns`, read at
      `offsetof(pid, numbers) + offsetof(upid, ns)` rather than by dereferencing `numbers`;
    - the symbol table's `init_pid_ns` (kallsyms or the `__ksymtab` carve), shifted back into the
      runtime frame.
2. Silence every reading outside the kernel-image window (`_only_if_image_resident`). A static
   global is an image address by construction.
3. Corroborate (`_corroborate`): at least two readings must answer and all that answer must agree.
4. Check the agreed address as a `pid_namespace`: `level` must read 0, and `child_reaper` must be a
   kernel pointer that translates or at least lies in a kernel mapping.
5. Publish it. The result also becomes a source for [`init_user_ns`](init_user_ns.md).

```mermaid
flowchart TD
    A[nsproxy.pid_ns_for_children] --> R[image-residency gate]
    B[thread_pid -> numbers 0 .ns] --> R
    C[symbol table value] --> R
    R --> K{two or more answer and all agree?}
    K -->|no| D[refused]
    K -->|yes| L{level == 0?}
    L -->|no| D
    L -->|yes| CR{child_reaper plausible?}
    CR -->|no| D
    CR -->|yes| P[init_pid_ns published]
```

## Why the answer is unique

The three readings are independent in the kernel's own bookkeeping. `pid_ns_for_children` is
written when the namespace is assigned, `numbers[0].ns` when the PID is allocated, and the symbol
table touches neither. Two of them agreeing on one address is evidence, not repetition. The
residency gate and the structural checks can only remove an answer, never pick one from a
population, so no tie-break exists. The `level` check rejects a container's namespace, which
matches the initial one on every other property.

### When it declines

- `CORROBORATION_NO_SOURCE_WARNING`: none of the three readings produced an address; every
  silence is listed.
- `CORROBORATION_SINGLE_SOURCE_WARNING`: only one reading answered, "and one reading is not a
  recovery".
- `CORROBORATION_DISAGREEMENT_WARNING`: readings answered and disagree. This is reported as a
  defect signal, never broken on proximity or source order.
- `OFF_IMAGE_SILENCE` / `NO_IMAGE_WINDOW_SILENCE` (inside the above): a reading lay outside the
  kernel-image window, or the window could not be placed.
- `PID_NAMESPACE_UNREADABLE_WARNING`: the agreed address, or its `level`, could not be read.
- `PID_NAMESPACE_LEVEL_WARNING`: `level` is not 0.
- `PID_NAMESPACE_CHILD_REAPER_WARNING`: `child_reaper` is not a kernel pointer, or it does not
  translate and lies in no kernel mapping. A reaper that is in a kernel mapping but cannot be
  translated (an LA57 kernel without a verified walk) is treated as no evidence. When BTF does not
  describe `level` or `child_reaper`, that check is skipped.

See [regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/namespaces.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- Tests: [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
