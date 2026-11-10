---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
source:
  - src/pakunoda/symbol_synthesis/pointer_chains.py
  - src/pakunoda/symbol_synthesis/sources.py
tests:
  - tests/unit/test_pipeline_pointer_following.py
  - tests/unit/test_data_symbols_namespace_family.py
---

# `init_nsproxy`

The idle task's set of namespaces: one pointer each to the initial UTS, IPC, PID, network,
cgroup and time namespaces. Volatility 3 types it as `struct nsproxy` (`core/vol3_contract.py`).
Inside Pakunoda it is the first hop to `init_net` and the cheapest route to `init_pid_ns`.

## At a glance

| | |
|---|---|
| Kernel object | `struct nsproxy init_nsproxy` defined in [`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) |
| Used when | kallsyms does not name it: a `CONFIG_KALLSYMS_ALL=n` table holds text symbols only, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | All ports; the code has no architecture gate. The route needs BTF, and no 32-bit x86 kernel seen so far ships it |
| Kernel versions | every BTF kernel that describes `task_struct.nsproxy` |
| Pakunoda function | `symbol_synthesis.pointer_chains.recover_init_net` (the read), `adopt_one_hop_globals` (the adoption) |

## What it is in the kernel

[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) is a static
[`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L32). Its
initialiser points every member at the matching initial namespace, for example
[`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L34),
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39) and,
with `CONFIG_NET`, [`net_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L41)
at `init_net`. The struct member Pakunoda dereferences next is
[`nsproxy.net_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L38).

[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it
through [`nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132), the
[`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151)
member.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

1. The data-symbol synthesis runs once `init_task` is placed and a BTF type table exists.
2. The `init_net` step (`recover_init_net`) reads `task_struct.nsproxy` at its BTF offset in
   `init_task`. It keeps that pointer in an `NsproxyChain`, together with its own refusal, and then
   follows `nsproxy.net_ns` to `init_net`.
3. The one-hop step (`adopt_one_hop_globals`) adopts the kept pointer as `init_nsproxy`. It does
   not read it a second time: *"reading it a second time would be nothing but a second chance to
   disagree with ourselves"*.
4. `adopt_static_global` applies the residency gate. The address must lie inside the
   kernel-image window that `ArchDefinition.kernel_image_va_range` states.
5. A resident address is de-shifted and gap-filled. A name kallsyms already supplied is kept.

```mermaid
flowchart TD
    A{BTF describes task_struct.nsproxy?} -->|no| X[init_nsproxy and init_net withheld]
    A -->|yes| B{word reads as a kernel pointer?}
    B -->|no| X
    B -->|yes| C[NsproxyChain keeps the pointer]
    C --> N[nsproxy.net_ns to init_net]
    C --> D{inside the kernel-image window?}
    D -->|no| Y[init_nsproxy withheld]
    D -->|yes| E[init_nsproxy, de-shifted, gap-filled]
```

## Why the answer is unique

There is one candidate: the word at the BTF-stated offset. The residency gate only rejects. A
`task_struct.nsproxy` that points into slab belongs to another namespace set, not the static one.
The two symbols on the chain fail independently, so `NsproxyChain` carries a refusal for each. A
walk that names `init_nsproxy` and then finds `nsproxy.net_ns` unreadable still publishes
`init_nsproxy`.

### When it declines

Every refusal reads *"'init_nsproxy' was withheld, not merely absent: init_task.nsproxy -- …"*,
followed by one cause:

- *"BTF does not describe 'task_struct.nsproxy'"*.
- *"the field at +N did not read as a kernel pointer"*.
- *"it read as …, which is outside the kernel-image window […]"*.
- *"it read as …, and the architecture declines to place the kernel image at this address width,
  so no residency test could be applied"*.

See [regimes](../../how-it-works/regimes.md), [`init_fs`](init_fs.md) and
[`init_cred`](init_cred.md) (adopted by the same step), and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py)
- [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py)
