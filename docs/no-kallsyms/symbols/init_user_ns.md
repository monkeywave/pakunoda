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

# `init_user_ns`

`init_user_ns` is the root user namespace, the one that owns every initial namespace and the
initial credentials; Volatility 3 types it as `struct user_namespace` (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct user_namespace init_user_ns` defined in [`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37) |
| Used when | kallsyms has no data symbols (`KALLSYMS_ALL=n`) or no table (`KALLSYMS=n`). It is `EXPORT_SYMBOL_GPL`ed, so the `__ksymtab` carve may name it; the recovery still runs and uses that value as one of its sources. |
| Architectures | Any architecture with BTF; nothing in the route is architecture-specific. |
| Kernel versions | No release range. |
| Pakunoda function | `namespaces._recover_init_user_ns`, run by `namespaces.PidUserNsStep` |

## What it is in the kernel

[`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L37) is a static
[`struct user_namespace`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/user_namespace.h#L74),
exported by [`init_user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/user.c#L84). Two
other static objects point at it, each set by its own subsystem:

- [`init_pid_ns.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L85), the
  owner of the initial PID namespace (member
  [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L37)).
- [`init_cred.user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L60), the user
  namespace of the initial credentials (member
  [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L139)).
  [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) is what
  [`init_task.cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122) points at.

## How Pakunoda finds it

1. Take the two anchors earlier steps produced: [`init_pid_ns`](init_pid_ns.md) and `init_cred`
   (read from `init_task.cred` by `adopt_one_hop_globals`). Each is passed as a source with its own
   reason when it is missing.
2. Derive three readings:
    - `init_pid_ns -> pid_namespace.user_ns`;
    - `init_task.cred -> cred.user_ns`;
    - the symbol table's `init_user_ns`, shifted back into the runtime frame.
3. Silence every reading outside the kernel-image window.
4. Corroborate: at least two readings must answer and all that answer must agree.
5. Publish the agreed address.

```mermaid
flowchart TD
    P[init_pid_ns] --> A[pid_namespace.user_ns]
    C[init_task.cred] --> B[cred.user_ns]
    S[symbol table value] --> R[image-residency gate]
    A --> R
    B --> R
    R --> K{two or more answer and all agree?}
    K -->|yes| U[init_user_ns published]
    K -->|no| D[refused]
```

## Why the answer is unique

The two structural routes are written by different subsystems, the PID namespace code and the
credential code. On a booted kernel both hold `&init_user_ns`, so their agreement is evidence
rather than a tautology. The symbol table, when it has the name, is a third independent reading.
The rule has no tie-break: a disagreement refuses.

Unlike `init_pid_ns`, no structural check of the `user_namespace` itself follows the agreement.
The acceptance rests on corroboration and image residency alone.

### When it declines

- `CORROBORATION_NO_SOURCE_WARNING`: no reading produced an address. A refused `init_pid_ns` or
  `init_cred` appears here with its own reason, not as an unexplained silence.
- `CORROBORATION_SINGLE_SOURCE_WARNING`: only one reading answered.
- `CORROBORATION_DISAGREEMENT_WARNING`: the readings that answered disagree.
- `OFF_IMAGE_SILENCE` / `NO_IMAGE_WINDOW_SILENCE` (inside the above): a reading lay outside the
  kernel image, or the image window could not be placed.
- `_dereference` silences name the failing hop: a member BTF does not describe, an owner that does
  not translate, or a field that is not a kernel pointer.

See [regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/namespaces.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- Tests: [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
