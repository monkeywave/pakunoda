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
  - tests/unit/recovery/test_ftrace_ops_r249.py
  - tests/unit/test_r242_wiring.py
---

# `ftrace_ops_list` and `ftrace_list_end`

The pointer `ftrace_ops_list` identifies the first entry in the list of registered function
tracers. The static sentinel `ftrace_list_end` marks the end. Volatility's
`linux.tracing.ftrace.CheckFtrace` requires both symbols (see `core/vol3_contract.py`). After
reading the head, the plugin has no alternative if it cannot locate the sentinel. The recovery
function therefore returns both addresses or rejects the pair. The synthesis step keeps only the
results or refusals for the names that it requested.

## At a glance

| | |
|---|---|
| Kernel object | `struct ftrace_ops __rcu *ftrace_ops_list` ([`ftrace_ops_list`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L125)) and `struct ftrace_ops ftrace_list_end` ([`ftrace_list_end`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L88)) |
| Used when | With `KALLSYMS_ALL=n`, kallsyms retains the names of the list walker and the registration function and omits the two data objects. |
| Architectures | x86_64 and aarch64. Both have an instruction decoder. |
| Kernel versions | This method requires `CONFIG_FUNCTION_TRACER` and `CONFIG_DYNAMIC_FTRACE`. On aarch64 before v5.16, it also requires `CONFIG_DYNAMIC_FTRACE_WITH_REGS`. The sentinel flags changed in v5.11. Pakunoda accepts both forms where BTF permits them. |
| Pakunoda function | `recovery.ftrace_ops.recover_ftrace_pair` |

## What it is in the kernel

In v6.12, the kernel defines
[`ftrace_list_end`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L88) as
a global
[`struct ftrace_ops`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L326).
Its initialiser sets `.func = ftrace_stub` and `.flags = FTRACE_OPS_FL_STUB`. The macro
`INIT_OPS_HASH(ftrace_list_end)` sets `func_hash` to the address of the object's own
`local_hash`. From v3.9 to v5.10, the flags of
[`ftrace_list_end`](https://elixir.bootlin.com/linux/v5.10/source/kernel/trace/ftrace.c#L81)
were `FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_STUB`.

Initially,
[`ftrace_ops_list`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L125)
points to `&ftrace_list_end`. The function
[`__register_ftrace_function`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L331)
calls the inlined
[`add_ftrace_ops`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L287),
which reads the current head and stores the address of the new first entry. The walker
[`arch_ftrace_ops_list_func`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7920)
reads the head and uses
[`while_for_each_ftrace_op`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L367)
to stop at the sentinel.

Before v5.16, the walker was called `ftrace_ops_list_func`. On aarch64 builds of these kernels
without `CONFIG_DYNAMIC_FTRACE_WITH_REGS`, the architecture lacks
[`ARCH_SUPPORTS_FTRACE_OPS`](https://elixir.bootlin.com/linux/v5.15/source/arch/arm64/include/asm/ftrace.h#L16).
The kernel then uses
[`ftrace_ops_no_ops`](https://elixir.bootlin.com/linux/v5.15/source/kernel/trace/ftrace.c#L7038).
As Pakunoda does not examine this function, the result is `FTRACE_NO_CODE_ROUTE_WARNING`.

BTF supplies the offsets of
[`func`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L327),
[`next`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L328),
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L329),
[`local_hash`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L333) and
[`func_hash`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L334) in
`struct ftrace_ops`. Pakunoda also reads the value of
[`FTRACE_OPS_FL_STUB`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L238)
from the BTF enumeration. The value can thus vary with the build.

## How Pakunoda finds it

1. **Read the layout.** Use BTF to locate the members of `struct ftrace_ops` and obtain the
   value of `FTRACE_OPS_FL_STUB`. The width of `flags` must be 4 bytes or the width of a
   pointer.
2. **Locate the functions.** Try `arch_ftrace_ops_list_func` first. If it is unavailable, try
   `ftrace_ops_list_func`. Also read `__register_ftrace_function`.
3. **Identify the head.** Find the addresses that `__register_ftrace_function` both reads and
   writes. Exactly one of these addresses must also be the target of a load in the walker.
4. **Identify the sentinel.** Collect the addresses that the walker constructs and the
   comparison immediates that represent addresses in the upper half of the address space.
   Typical examples are a sign-extended immediate on x86_64 and an `adrp` followed by `add` on
   aarch64. Exclude the head. For each candidate, check for a NULL `next`, a `func_hash` that
   points to its own `local_hash` and a non-NULL `func`. The value of `flags` must equal `STUB`.
   If BTF defines `FTRACE_OPS_FL_RECURSION_SAFE`, `STUB | RECURSION_SAFE` is also valid. Exactly
   one candidate must pass all four checks.
5. **Check the chain.** Start at the address stored in the head. The walk must reach the
   sentinel after at most 255 `next` links.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(BTF layout, sweep both bodies) --> B(loaded+stored and loaded)
    B --> C{one head?}
    C -->|yes| D(compared, sentinel-shaped)
    D --> E{one sentinel?}
    E -->|yes| F(next chain reaches it)
    F -->|yes| P[both addresses returned]
    A -->|missing| X[both refused]
    C -->|no| X
    E -->|no| X
    F -->|no| X
```

## Details

Pakunoda first checks the [config witness](tty_drivers.md#config-witness). If BTF lacks
`struct ftrace_ops`, it treats
[`FUNCTION_TRACER`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/Kconfig#L200) as
disabled and skips both names. For the procedure that reads and decodes each function, see
[Decoding the function that names the object](tty_drivers.md#code-anchored-step). The recovery
function reports the same reason for both symbols on failure
([`_refuse_both`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L184)).

### The BTF layout and the stub flag

**What is read.** This step needs only BTF. In
[`struct ftrace_ops`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L326),
Pakunoda looks up
[`func`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L327),
[`next`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L328),
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L329),
[`local_hash`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L333) and
[`func_hash`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L334). It
also reads the value of
[`FTRACE_OPS_FL_STUB`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L238),
which is `BIT(5)` in v6.12.

**The check.** The function
[`_ops_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L189)
requires all five members and a `flags` field of 4 bytes or one pointer width. If either
condition fails, Pakunoda reports `FTRACE_NO_BTF_LAYOUT_WARNING`.

The function
[`_enumerator_value`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L218)
examines both named and anonymous BTF enumerations. If `FTRACE_OPS_FL_STUB` has no value or
several distinct values, the result is `FTRACE_NO_STUB_FLAG_WARNING`. Pakunoda also looks up
`FTRACE_OPS_FL_RECURSION_SAFE`. This value is optional. The kernel removed it in v5.11.

**Why these.** BTF describes the actual layout of the build. The kernel declares `local_hash`
and `func_hash` only with `CONFIG_DYNAMIC_FTRACE`. Without this option, the layout check fails
even if the kernel has a function tracer. In v6.12, `flags` is an `unsigned long`. The width
check allows Pakunoda to select the appropriate read.

**Pinned by.** In
[`test_ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops.py#L240),
see `test_missing_struct_is_absent_by_config`, `test_missing_member_refuses_layout` and
`test_missing_or_conflicting_stub_flag_refuses`.

### The head: stored by registration, loaded by the walker

**What is read.** Pakunoda examines the bodies of
[`__register_ftrace_function`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L331)
and the first available list walker. The order in
[`_LIST_FUNCS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L58)
gives precedence to
[`arch_ftrace_ops_list_func`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7920)
over the older
[`ftrace_ops_list_func`](https://elixir.bootlin.com/linux/v5.10/source/kernel/trace/ftrace.c#L6994)
(v5.10).

Registration calls
[`add_ftrace_ops`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L358)`(&ftrace_ops_list, ops)`.
The assignment
[`rcu_assign_pointer`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L290)`(ops->next, *list)`
reads the old head. The subsequent assignment
[`rcu_assign_pointer`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L298)`(*list, ops)`
replaces it. In the walker, the inlined function
[`__ftrace_ops_list_func`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7863)
reads the head through
[`do_for_each_ftrace_op`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7879)`(op, ftrace_ops_list)`.

Neither the registration function nor the walker is exported. A
[`__ksymtab`](../../reference/glossary.md#ksymtab) carve therefore cannot supply their names.
The kernel configuration for `FUNCTION_TRACER` includes
[`select KALLSYMS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/Kconfig#L203).
With `CONFIG_KALLSYMS=n`, the function tracer is thus unavailable. If BTF lacks
`struct ftrace_ops`, the configuration check excludes both symbols.

**The check.** The function
[`_list_head`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L232)
computes `loaded_and_stored(register) ∩ LOAD targets(walker)`. The intersection must contain
exactly one address. Otherwise, `FTRACE_OPS_LIST_NOT_UNIQUE_WARNING` lists the candidates.

**Why code only.** As the module docstring explains, the value `&ftrace_list_end` alone is
ambiguous. Both the head and
[`function_trace_op`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L99)
can contain this address. Once a tracer is registered, the head can also point to an
`ftrace_ops` on the heap. The load in the walker lets us exclude addresses that only the
registration function reads and writes.

**Pinned by.** In
[`test_ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops.py#L200),
see `test_function_trace_op_decoy_is_never_the_head`, `test_two_load_store_targets_refuse_both`,
`test_head_not_loaded_by_list_func_refuses_both` and `test_no_code_route_refuses_both`. The
cases `test_pre_6x_walker_name_alone_recovers_pair` and
`test_6x_walker_name_is_preferred_when_both_exist` are in
[`test_ftrace_ops_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops_r249.py#L61).

### The sentinel: a compared address with the initialiser's shape

**What is read.** In the walker,
[`while_for_each_ftrace_op`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7898)
tests whether the next entry is non-NULL and `op != &ftrace_list_end` (see the definition of
[`while_for_each_ftrace_op`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L367)).
The comparison typically uses a sign-extended 32-bit immediate on x86_64. On aarch64, an `adrp`
and an `add` can construct the address.

Pakunoda examines the addresses that the walker constructs or uses in a comparison. It excludes
the head and checks `next`, `func_hash`, `flags` and `func` at each candidate.

**The check.** The function
[`compared_addresses`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L266)
collects the addresses that the walker constructs. It also reduces each comparison immediate
modulo `2^(8 × pointer size)`, where the pointer size is in bytes. Only values in the upper half
of the resulting address space qualify as additional candidates.

The function
[`_is_list_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L255)
requires `next == 0` and `func_hash == candidate + offsetof(local_hash)`. In addition, `func`
must contain a non-NULL kernel pointer. The only permitted value of `flags` is `STUB`, unless
BTF also supplies a unique value for `FTRACE_OPS_FL_RECURSION_SAFE`. In this case, the permitted
set is `{STUB, STUB | RECURSION_SAFE}`.

The function
[`_flags`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L265)
reads a 4-byte `flags` field as a `u32` and a wider field as an unsigned word. Exactly one
candidate must pass all checks. Otherwise, the result is `FTRACE_LIST_END_NOT_UNIQUE_WARNING`.

**Why this shape.** The initialiser of
[`ftrace_list_end`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L88)
sets `.func = ftrace_stub` and `.flags = FTRACE_OPS_FL_STUB`. The macro
[`INIT_OPS_HASH`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L75)
points `func_hash` to the object's own `local_hash`. As the sentinel has no successor, `next`
remains NULL. In v5.10, the flags of
[`ftrace_list_end`](https://elixir.bootlin.com/linux/v5.10/source/kernel/trace/ftrace.c#L81)
were `RECURSION_SAFE | STUB`.

The exact value of `flags` helps distinguish the sentinel from
[`global_ops`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L1069). This
object also refers to its own hash, but has the flags `INITIALIZED | PID`. A pointer read would
reject a small integer such as `0x20`, so Pakunoda reads the flags as an integer. The upper-half
check excludes comparisons with small positive counts. None of these checks needs a calibrated
limit.

![Only the head is a target of both a load and a store in __register_ftrace_function and a load in the walker. The sentinel has a non-NULL func, a NULL next and the STUB flag. Its func_hash at +0x58 points to local_hash at +0x28 in the same object. The next chain connects the head to the sentinel.](../../assets/diagrams/ftrace-ops-head-sentinel.svg)

**Worked example.** In the figure, the x86_64 walker contains `cmp rax, -0x7c9b73c0`. Modulo
`2^64`, the immediate gives `0xffffffff83648c40`. At this address, `next` is zero, `func`
contains `0xffffffff810c2e10` and `flags` is `0x20` (`FTRACE_OPS_FL_STUB`).

In this x86_64 v6.12 layout, `local_hash` is at offset `0x28`. Adding the offset to the
candidate address gives `0xffffffff83648c68`, which agrees with `func_hash`. The addresses are
illustrative.

**Pinned by.** In
[`test_ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops.py#L176),
see `test_x86_compare_immediate_recovers_pair`, `test_arm_address_of_recovers_pair`,
`test_global_ops_decoy_rejected_by_flags`, `test_two_sentinel_shaped_candidates_refuse_both`,
`test_each_sentinel_validator_refuses` and `test_word_flags_not_kernel_pointer_still_validates`.
The test `test_golden_arm64_swept_bodies_recover_pair` uses actual arm64 function bodies. The
cases `test_recursion_safe_sentinel_accepted_when_btf_defines_it` and
`test_recursion_safe_sentinel_rejected_on_5_11_plus_btf` are in
[`test_ftrace_ops_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops_r249.py#L78).

### The chain from head to sentinel

**What is read.** Pakunoda reads the pointer at the head and then follows the `next` pointer of
each entry.

**The check.** The function
[`_chain_reaches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L277)
compares at most 256 addresses with the sentinel
([`_MAX_CHAIN_STEPS`](../../reference/thresholds.md#ftrace-ops-max-chain-steps)). The first
comparison uses `*head`. If no tracer is registered, this value already points to the sentinel
and the walk follows no links.

For a successful walk, the sentinel must be reached after at most 255 `next` links. After the
last unsuccessful comparison, the loop can still read one more link, but it does not compare the
result. A NULL or unreadable pointer before the sentinel or a failure to reach it within the
limit gives `FTRACE_CHAIN_BROKEN_WARNING`.

**Why 256.** A running system usually has few registered `ftrace_ops` objects. The limit is a
heuristic without empirical calibration. A smaller value could exclude a valid pair on a host
with many tracers. A larger one could prolong the walk of a cycle. Only the walk establishes
that the head and the sentinel belong to the same list.

**Worked example.** Suppose `*head` contains `0xffff888103a2f000`, the address of a registered
`ftrace_ops` on the heap. Its `next` pointer contains `0xffffffff83648c40`. The second
comparison thus reaches the sentinel. Pakunoda accepts both names and records
`recovery.ftrace_ops` as the source.

**Pinned by.** See `test_head_pointing_straight_at_sentinel_is_accepted` and
`test_chain_not_reaching_sentinel_refuses_both` in
[`test_ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops.py#L184).

## Why the answer is unique

We cannot identify the head from its contents alone. Before registration, `function_trace_op`
can contain the same address, `&ftrace_list_end`. After registration, the head can refer to an
`ftrace_ops` on the heap. The code must identify a single address that the registration function
reads and writes and that the walker also reads.

For the sentinel, Pakunoda checks the initial values of the members. The `func_hash` pointer of
`global_ops` also refers to its own `local_hash`, but the flags exclude this object. Pakunoda
compares the entire `flags` value with the permitted values. It reads a full-width field as an
unsigned word so that a small value such as `FTRACE_OPS_FL_STUB` remains valid. Finally, the
walk must connect the head to the sentinel.

### When it declines

If recovery fails, `recover_ftrace_pair` gives the same reason for both names. When one symbol
is already available, `resolve_static_objects` retains only the reason for the missing symbol.

- If BTF lacks `struct ftrace_ops`, the pipeline skips both symbols (see `config_gate.py`). Only
  a direct call to `recover_ftrace_pair` can give `FTRACE_ABSENT_BY_CONFIG_WARNING` in this
  case.
- `FTRACE_NO_CODE_ROUTE_WARNING` indicates that neither list walker was available or that
  Pakunoda could not read `__register_ftrace_function`. Before v5.16, an aarch64 build without
  `CONFIG_DYNAMIC_FTRACE_WITH_REGS` uses `ftrace_ops_no_ops` and fails this check. As
  `CONFIG_FUNCTION_TRACER` selects `CONFIG_KALLSYMS`, a kernel with `KALLSYMS=n` has no function
  tracer and normally skips this step.
- `FTRACE_NO_BTF_LAYOUT_WARNING` reports a missing member or an unexpected width of `flags`.
- `FTRACE_NO_STUB_FLAG_WARNING` means that the BTF enumerations give `FTRACE_OPS_FL_STUB` no
  value or several distinct values.
- `FTRACE_OPS_LIST_NOT_UNIQUE_WARNING` reports zero or several candidates for the head.
- `FTRACE_LIST_END_NOT_UNIQUE_WARNING` indicates that zero or several candidates passed the
  sentinel checks.
- `FTRACE_CHAIN_BROKEN_WARNING` means that the `next` chain from the head failed to reach the
  sentinel within the limit.

See [Kernel regimes](../../how-it-works/regimes.md) for the conditions under which the method
runs. The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`recovery/ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py)
- [`symbol_synthesis/static_objects.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/static_objects.py) (`_STATIC_OBJECT_ROUTES`)
- [`symbol_synthesis/config_gate.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/config_gate.py)
- Tests: [`recovery/test_ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops.py),
  [`recovery/test_ftrace_ops_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops_r249.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
