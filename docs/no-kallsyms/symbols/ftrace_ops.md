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
| Kernel versions | Kernels built with `CONFIG_FUNCTION_TRACER` and `CONFIG_DYNAMIC_FTRACE`, and on aarch64 before 5.16 also with `CONFIG_DYNAMIC_FTRACE_WITH_REGS`. The sentinel's flags differ before 5.11, and both forms are accepted. |
| Pakunoda function | `recovery.ftrace_ops.recover_ftrace_pair` |

## What it is in the kernel

[`ftrace_list_end`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L88)
is a global
[`struct ftrace_ops`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L326)
whose initialiser sets `.func = ftrace_stub`, `.flags = FTRACE_OPS_FL_STUB` and
`INIT_OPS_HASH(ftrace_list_end)`, which points its `func_hash` at its own
`local_hash`. From 3.9 to 5.10 the flags were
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
Before 5.16 the walker was named `ftrace_ops_list_func`. An aarch64 build before 5.16 without
`CONFIG_DYNAMIC_FTRACE_WITH_REGS` has no such function: it lacks
[`ARCH_SUPPORTS_FTRACE_OPS`](https://elixir.bootlin.com/linux/v5.15/source/arch/arm64/include/asm/ftrace.h#L16)
and walks with
[`ftrace_ops_no_ops`](https://elixir.bootlin.com/linux/v5.15/source/kernel/trace/ftrace.c#L7038).
Pakunoda does not read that function, so it refuses such a build with `FTRACE_NO_CODE_ROUTE_WARNING`.

Pakunoda reads these `struct ftrace_ops` members from BTF:
[`func`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L327),
[`next`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L328),
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L329),
[`local_hash`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L333) and
[`func_hash`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L334).
Pakunoda reads the value of
[`FTRACE_OPS_FL_STUB`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L238)
from the BTF enum and never hard-codes it.

## How Pakunoda finds it

1. Resolve the `struct ftrace_ops` layout and the `FTRACE_OPS_FL_STUB` value
   from BTF. `flags` must be 4 bytes or one word wide.
2. Read the walker by name (`arch_ftrace_ops_list_func`, else
   `ftrace_ops_list_func`) and `__register_ftrace_function`.
3. **Head.** Take the addresses that `__register_ftrace_function` both loads
   and stores and that the walker loads. Exactly one must remain.
4. **Sentinel.** Take the addresses the walker refers to other than the head.
   These are every address it builds and every upper-half compare immediate: in
   practice a sign-extended immediate on x86_64, an `adrp`+`add` pair on aarch64. Keep
   those with the static initialiser's shape: `next == NULL`, `func_hash`
   pointing at the candidate's own `local_hash`, `func` set, and `flags`
   exactly `STUB` (or `STUB | RECURSION_SAFE` when BTF still defines
   `FTRACE_OPS_FL_RECURSION_SAFE`). Exactly one must remain.
5. **Cross-check.** Follow `next` from the value stored at the head. The chain
   must reach the sentinel within 255 steps.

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
    F -->|yes| P[both names published]
    A -->|missing| X[both refused]
    C -->|no| X
    E -->|no| X
    F -->|no| X
```

## Details

The [config witness](tty_drivers.md#config-witness) runs first: a kernel whose BTF has no
`struct ftrace_ops` was built without
[`FUNCTION_TRACER`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/Kconfig#L200), and
both names are not applicable. How a body is read and decoded is explained once under
[Decoding the function that names the object](tty_drivers.md#code-anchored-step). The recovery
files every refusal below under both names
([`_refuse_both`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L184)).

### The BTF layout and the stub flag

**What is read.** BTF only. The
[`struct ftrace_ops`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L326)
members [`func`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L327),
[`next`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L328),
[`flags`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L329),
[`local_hash`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L333) and
[`func_hash`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L334), and the
value of the enumerator
[`FTRACE_OPS_FL_STUB`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L238)
(`BIT(5)` at v6.12).

**The check** ([`_ops_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L189)).
All five members must resolve, and `flags` must be 4 bytes or one pointer wide, or
`FTRACE_NO_BTF_LAYOUT_WARNING` refuses. Across all BTF enums, named or not, `FTRACE_OPS_FL_STUB`
must have exactly one value
([`_enumerator_value`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L218)),
or `FTRACE_NO_STUB_FLAG_WARNING` refuses. Pakunoda reads `FTRACE_OPS_FL_RECURSION_SAFE` the same
way. It can be absent, as it is from 5.11 on.

**Why these.** The offsets are the build's own statement, so Pakunoda assumes no layout. `local_hash`
and `func_hash` are declared only under `CONFIG_DYNAMIC_FTRACE`, so a tracer built without it
refuses here. `flags` is `unsigned long` at v6.12, a word, and the width test reads it either way.

**Pinned by.** [`test_ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops.py#L240):
`test_missing_struct_is_absent_by_config`, `test_missing_member_refuses_layout`,
`test_missing_or_conflicting_stub_flag_refuses`.

### The head: stored by registration, loaded by the walker

**What is read.** The swept bodies of
[`__register_ftrace_function`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L331)
and of the list walker, tried in the order of
[`_LIST_FUNCS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L58):
[`arch_ftrace_ops_list_func`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7920),
else the older [`ftrace_ops_list_func`](https://elixir.bootlin.com/linux/v5.10/source/kernel/trace/ftrace.c#L6994)
(v5.10). Registration calls
[`add_ftrace_ops`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L358)`(&ftrace_ops_list, ops)`,
which reads `*list` ([`rcu_assign_pointer`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L290)`(ops->next, *list)`)
and writes it ([`rcu_assign_pointer`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L298)`(*list, ops)`).
The walker's inlined
[`__ftrace_ops_list_func`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7863)
starts with [`do_for_each_ftrace_op`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7879)`(op, ftrace_ops_list)`,
a load of the head. Neither function is exported, so the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve cannot name them.
A `CONFIG_KALLSYMS=n` kernel has no function tracer, because `FUNCTION_TRACER` does
[`select KALLSYMS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/Kconfig#L203).
Its BTF then has no `struct ftrace_ops` definition, and the config witness marks both names not
applicable.

**The check** ([`_list_head`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L232)).
The candidates are `loaded_and_stored(register) ∩ LOAD targets(walker)`. Exactly one must remain,
or `FTRACE_OPS_LIST_NOT_UNIQUE_WARNING` refuses and lists them.

**Why code only.** The module docstring explains that a data search fails: an image word
equal to `&ftrace_list_end` is as often
[`function_trace_op`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L99) as
the head. The head can also already point at a heap `ftrace_ops`. The walker's load is a second
witness: it removes any other address that registration loads and stores.

**Pinned by.** [`test_ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops.py#L200):
`test_function_trace_op_decoy_is_never_the_head`, `test_two_load_store_targets_refuse_both`,
`test_head_not_loaded_by_list_func_refuses_both`, `test_no_code_route_refuses_both`.
[`test_ftrace_ops_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops_r249.py#L61):
`test_pre_6x_walker_name_alone_recovers_pair`, `test_6x_walker_name_is_preferred_when_both_exist`.

### The sentinel: a compared address with the initialiser's shape

**What is read.** Every address the walker builds or compares against, other than the head: the
[`while_for_each_ftrace_op`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L7898)
loop runs while `op != &ftrace_list_end`
([`while_for_each_ftrace_op`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ftrace.h#L367)).
On x86_64 that address is usually a sign-extended 32-bit compare immediate; on aarch64 it is built
by `adrp`+`add`. For each candidate, Pakunoda reads the words at `next`, `func_hash`, `flags`
and `func`.

**The check.** [`compared_addresses`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L266)
returns the walker's address-building references. It adds every compare immediate that lies in
the upper half of the address space once wrapped modulo 2^(8 × pointer size).
[`_is_list_end`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L255)
keeps a candidate when all four hold: `next == 0`; `func_hash == candidate + offsetof(local_hash)`;
`flags` is in the exact set `{STUB}`, or `{STUB, STUB | RECURSION_SAFE}` when BTF still defines
`FTRACE_OPS_FL_RECURSION_SAFE`; and `func` reads as a non-NULL kernel pointer. Pakunoda reads a
4-byte `flags` as a `u32` and a word-wide one as a plain word, not as a pointer
([`_flags`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L265)).
Exactly one candidate must pass, or `FTRACE_LIST_END_NOT_UNIQUE_WARNING` refuses.

**Why this shape.** It is the static initialiser of
[`ftrace_list_end`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L88):
`.func = ftrace_stub`, `.flags = FTRACE_OPS_FL_STUB`, and
[`INIT_OPS_HASH`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L75), which
points `func_hash` at the object's own `local_hash`. Nothing ever links the sentinel, so `next`
stays NULL. At v5.10 the flags were
[`ftrace_list_end`](https://elixir.bootlin.com/linux/v5.10/source/kernel/trace/ftrace.c#L81)
`RECURSION_SAFE | STUB`. The set is exact rather than "STUB bit set" because
[`global_ops`](https://elixir.bootlin.com/linux/v6.12/source/kernel/trace/ftrace.c#L1069) also
points `func_hash` at itself but carries `INITIALIZED | PID`. Reading a word-wide `flags` as a
pointer would turn the small value `0x20` into "unreadable". The upper-half rule keeps a 32-bit
compare of a small count out of the candidates. No calibrated number is involved.

![The head as the one address that __register_ftrace_function loads and stores and the walker loads; the sentinel candidate's func, next and flags words and its func_hash at +0x58 pointing at its own local_hash at +0x28; the next chain from the head reaching the sentinel](../../assets/diagrams/ftrace-ops-head-sentinel.svg)

**Worked example** (illustrative). The x86_64 walker holds `cmp rax, -0x7c9b73c0`. Wrapped modulo
2^64 that is `0xffffffff83648c40`. There `next` reads 0, `func` reads `0xffffffff810c2e10` and
`flags` reads `0x20` (`FTRACE_OPS_FL_STUB`). `func_hash` reads `0xffffffff83648c68`: the
candidate plus `0x28`, the offset of `local_hash` at v6.12 on x86_64.

**Pinned by.** [`test_ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops.py#L176):
`test_x86_compare_immediate_recovers_pair`, `test_arm_address_of_recovers_pair`,
`test_global_ops_decoy_rejected_by_flags`, `test_two_sentinel_shaped_candidates_refuse_both`,
`test_each_sentinel_validator_refuses`,
`test_word_flags_not_kernel_pointer_still_validates`, and
`test_golden_arm64_swept_bodies_recover_pair` on real arm64 bodies.
[`test_ftrace_ops_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops_r249.py#L78):
`test_recursion_safe_sentinel_accepted_when_btf_defines_it`,
`test_recursion_safe_sentinel_rejected_on_5_11_plus_btf`.

### The chain from head to sentinel

**What is read.** The pointer stored at the head, then `next` of each node.

**The check** ([`_chain_reaches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ftrace_ops.py#L277)).
Starting from `*head`, follow `next` until the node equals the sentinel. The walk compares at
most [`_MAX_CHAIN_STEPS`](../../reference/thresholds.md#ftrace-ops-max-chain-steps) = 256 nodes,
`*head` included, so it follows `next` at most 255 times. A NULL or unreadable node, or no
arrival, refuses with `FTRACE_CHAIN_BROKEN_WARNING`. With no tracer registered `*head` is the
sentinel and the chain has zero steps.

**Why 256.** A heuristic bound, not calibrated. It counts registered `ftrace_ops`, which are few
on a running system. A smaller bound would refuse a genuine pair on a host with many tracers. A
larger one only makes the walk follow a loop longer before it refuses. The check proves that head and sentinel belong
to one list, which neither code test shows alone.

**Worked example** (illustrative). `*head` reads `0xffff888103a2f000`, a registered ops in the
heap; its `next` reads `0xffffffff83648c40`, the sentinel. Pakunoda publishes both names under
the route `recovery.ftrace_ops`.

**Pinned by.** [`test_ftrace_ops.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops.py#L184):
`test_head_pointing_straight_at_sentinel_is_accepted` and
`test_chain_not_reaching_sentinel_refuses_both`.

## Why the answer is unique

The head has a code route only. The module docstring explains why a
structural search fails: an image word equal to `&ftrace_list_end` is as often
the `function_trace_op` decoy as the head. The real head can also already point
at a heap `ftrace_ops`. Requiring a load and a store in the registration path and a load
in the walker leaves the single list head.

The sentinel test is an exact match on the initialiser. The check compares the
flags against an exact set, not a "STUB bit set" test. So `global_ops`, which
also passes the self-hash test, fails on its flags. The check reads a word-wide
`flags` as a plain word, because a pointer read would reject a small value such
as `FTRACE_OPS_FL_STUB`. The final chain check proves the head and the
sentinel belong to one list.

### When it declines

Both names always carry the same refusal.

- The step runs only when BTF defines `struct ftrace_ops`; without it both
  names are not applicable (`config_gate.py`). `recover_ftrace_pair` returns
  `FTRACE_ABSENT_BY_CONFIG_WARNING` for this case only when it is called
  directly. A pipeline run never files it.
- `FTRACE_NO_CODE_ROUTE_WARNING`: Pakunoda found no body for either list walker, or no
  body for `__register_ftrace_function`. An aarch64 build before 5.16 without
  `CONFIG_DYNAMIC_FTRACE_WITH_REGS` gets this refusal, because its walker is
  `ftrace_ops_no_ops`. A `KALLSYMS=n` kernel never reaches it:
  `CONFIG_FUNCTION_TRACER` selects `CONFIG_KALLSYMS`, so such a kernel has no
  function tracer.
- `FTRACE_NO_BTF_LAYOUT_WARNING`: a member is missing, or `flags` has an
  unexpected width.
- `FTRACE_NO_STUB_FLAG_WARNING`: the BTF enums give `FTRACE_OPS_FL_STUB` no
  value, or more than one distinct value.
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
  [`recovery/test_ftrace_ops_r249.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ftrace_ops_r249.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
