---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n]
arch: [x86_64, aarch64]
technique: [code-anchored]
source:
  - src/pakunoda/recovery/ftrace_ops.py
  - src/pakunoda/symbol_synthesis/static_objects.py
  - src/pakunoda/symbol_synthesis/config_gate.py
tests:
  - tests/unit/recovery/test_ftrace_ops.py
  - tests/unit/test_r242_wiring.py
---

# `ftrace_ops_list` and `ftrace_list_end`

`ftrace_ops_list` is the head of the registered function-tracer list, and
`ftrace_list_end` is the static sentinel that ends it. Volatility's
`linux.tracing.ftrace.CheckFtrace` requires both (`core/vol3_contract.py`).
It reads the head and then asks for the sentinel with no fallback, so
Pakunoda publishes the pair whole or refuses it whole.

## At a glance

| | |
|---|---|
| Kernel object | `struct ftrace_ops __rcu *ftrace_ops_list` ([`ftrace_ops_list`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L125)) and `struct ftrace_ops ftrace_list_end` ([`ftrace_list_end`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L88)) |
| Used when | `KALLSYMS_ALL=n`: the table names the list walker and the registration function but not the two objects |
| Architectures | x86_64 and aarch64, the architectures with an instruction decoder |
| Kernel versions | Kernels built with `CONFIG_FUNCTION_TRACER`. The sentinel's flags differ before 5.11, and both forms are accepted. |
| Pakunoda function | `recovery.ftrace_ops.recover_ftrace_pair` |

## What it is in the kernel

[`ftrace_list_end`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L88)
is a static
[`struct ftrace_ops`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L326)
whose initialiser sets `.func = ftrace_stub`, `.flags = FTRACE_OPS_FL_STUB` and
`INIT_OPS_HASH(ftrace_list_end)`, which points its `func_hash` at its own
`local_hash`. In 5.10 and earlier the flags were
[`ftrace_list_end`](https://elixir.bootlin.com/linux/v5.10/source/kernel/trace/ftrace.c#L81)
`FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_STUB`.

[`ftrace_ops_list`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L125)
starts out pointing at `&ftrace_list_end`.
[`__register_ftrace_function`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L331)
calls the inlined
[`add_ftrace_ops`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L287),
which loads the head and stores a new one. The list walker
[`arch_ftrace_ops_list_func`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7920)
loads the head and stops at the sentinel through
[`while_for_each_ftrace_op`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L367).
Before 6.x the walker was named `ftrace_ops_list_func`.

Pakunoda reads these `struct ftrace_ops` members from BTF:
[`func`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L327),
[`next`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L328),
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L329),
[`local_hash`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L333) and
[`func_hash`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L334).
The value of
[`FTRACE_OPS_FL_STUB`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L238)
is read from the BTF enum, never hard-coded.

## How Pakunoda finds it

1. Resolve the `struct ftrace_ops` layout and the `FTRACE_OPS_FL_STUB` value
   from BTF. `flags` must be 4 bytes or one word wide.
2. Read the walker by name (`arch_ftrace_ops_list_func`, else
   `ftrace_ops_list_func`) and `__register_ftrace_function`.
3. **Head.** Take the addresses that `__register_ftrace_function` both loads
   and stores and that the walker loads. Exactly one must remain.
4. **Sentinel.** Take the addresses the walker compares against: a
   sign-extended immediate on x86_64, an `adrp`+`add` pair on AArch64. Keep
   those with the static initialiser's shape: `next == NULL`, `func_hash`
   pointing at the candidate's own `local_hash`, `func` set, and `flags`
   exactly `STUB` (or `STUB | RECURSION_SAFE` when BTF still defines
   `FTRACE_OPS_FL_RECURSION_SAFE`). Exactly one must remain.
5. **Cross-check.** Follow `next` from the value stored at the head. The chain
   must reach the sentinel within 256 steps.

```mermaid
flowchart TD
    A["BTF: struct ftrace_ops + STUB flag"] --> B["__register_ftrace_function<br/>load+store targets"]
    A --> C["list walker: loads<br/>and compare targets"]
    B --> D{"one head loaded by both?"}
    C --> D
    C --> E{"one sentinel-shaped<br/>compare target?"}
    D -->|yes| F{"next chain from head<br/>reaches sentinel?"}
    E -->|yes| F
    F -->|yes| G["both names published"]
    D -->|no| X["both refused"]
    E -->|no| X
    F -->|no| X
```

## Why the answer is unique

The head has a code route only. The module docstring explains why a
structural search fails: the one image word equal to `&ftrace_list_end` is the
`function_trace_op` decoy, and the real head may already point at a heap
`ftrace_ops`. Requiring a load and a store in the registration path and a load
in the walker leaves the single list head.

The sentinel test is an exact match on the initialiser. The flags are compared
against an exact set, not a "STUB bit set" test, so `global_ops`, which also
passes the self-hash test, is rejected by its flags. A word-wide `flags` is
read as a plain word, because a pointer read would reject a small value such
as `FTRACE_OPS_FL_STUB`. The final chain check proves the head and the
sentinel belong to one list.

### When it declines

Both names always carry the same refusal.

- The step runs only when BTF defines `struct ftrace_ops`; without it both
  names are not applicable (`config_gate.py`). `FTRACE_ABSENT_BY_CONFIG_WARNING`
  states the same reason inside the recovery.
- `FTRACE_NO_CODE_ROUTE_WARNING`: neither walker or no
  `__register_ftrace_function` could be read. `CONFIG_FUNCTION_TRACER` selects
  `CONFIG_KALLSYMS`, so a `KALLSYMS=n` kernel has no ftrace names to read.
- `FTRACE_NO_BTF_LAYOUT_WARNING`: a member is missing, or `flags` has an
  unexpected width.
- `FTRACE_NO_STUB_FLAG_WARNING`: no BTF enum defines exactly one value for
  `FTRACE_OPS_FL_STUB`.
- `FTRACE_OPS_LIST_NOT_UNIQUE_WARNING`: zero or several head candidates.
- `FTRACE_LIST_END_NOT_UNIQUE_WARNING`: zero or several sentinel-shaped
  candidates.
- `FTRACE_CHAIN_BROKEN_WARNING`: the `next` chain from the head does not reach
  the sentinel.

See [Kernel regimes](../../how-it-works/regimes.md) and the
[symbol index](index.md).

## Source and tests

- [`recovery/ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py)
- [`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py) (`_STATIC_OBJECT_ROUTES`)
- [`symbol_synthesis/config_gate.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/config_gate.py)
- Tests: [`recovery/test_ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
