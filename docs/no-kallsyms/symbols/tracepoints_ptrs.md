---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [table carve]
source:
  - src/pakunoda/recovery/kernel_tables.py
  - src/pakunoda/pipeline_stages/kernel_tables.py
  - src/pakunoda/pipeline_stages/table_carves.py
  - src/pakunoda/core/constants.py
tests:
  - tests/unit/recovery/test_kernel_tables.py
  - tests/unit/test_pipeline_tracepoints.py
---

# `__start___tracepoints_ptrs` and `__stop___tracepoints_ptrs`

The two linker symbols that bound the kernel's table of tracepoint references. Volatility 3's
`linux.tracing.tracepoints.CheckTracepoints` requires both (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `tracepoint_ptr_t __start___tracepoints_ptrs[]` and `__stop___tracepoints_ptrs[]`, declared in [`__start___tracepoints_ptrs`](https://elixir.bootlin.com/linux/v6.12/source/kernel/tracepoint.c#L25) |
| Used when | the no-BTF branch runs and the bounds are missing, and only when `--force-recovery tracepoints` (or `all`) asks for the carve; see below |
| Architectures | x86_64, aarch64 and x86_32. The carve reads pointer and 32-bit widths from the architecture; the unit tests cover x86_64 and aarch64. |
| Kernel versions | PREL32 entries from 4.19 on architectures with `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`, absolute pointers before that |
| Pakunoda function | `recovery.kernel_tables.carve_tracepoint_anchors`, driven by `pipeline_stages.table_carves._merge_tracepoints` |

## What it is in the kernel

Every tracepoint compiled into the kernel is a
[`struct tracepoint`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L32)
whose first member is [`name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L33),
a pointer to a string in the image. Each tracepoint also places one element in the
`__tracepoints_ptrs` section. With PREL32 relocations an element is a 32-bit displacement
from the element to its struct
([`tracepoint_ptr_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L45),
emitted by the [`asm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint.h#L139)
block). Otherwise it is an absolute pointer
([`tracepoint_ptr_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L47)).
Kernel 4.18 had only the absolute form
([`__tracepoints_ptrs`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/tracepoint.h#L240)).

The linker script gathers the section and brackets it with the two symbols through
[`BOUNDED_SECTION_BY`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L457).
At v4.18 the bounds are spelled out:
[`__start___tracepoints_ptrs`](https://elixir.bootlin.com/linux/v4.18/source/include/asm-generic/vmlinux.lds.h#L328)
and [`__stop___tracepoints_ptrs`](https://elixir.bootlin.com/linux/v4.18/source/include/asm-generic/vmlinux.lds.h#L330).
The kernel walks the table with
[`for_each_tracepoint_range`](https://elixir.bootlin.com/linux/v6.12/source/kernel/tracepoint.c#L790).
Both bounds are data, so a `CONFIG_KALLSYMS_ALL=n` table does not name them.

## How Pakunoda finds it

1. **Gate.** The carve runs only when a still-missing Volatility-required symbol is one it can
   supply (`TRACEPOINTS_SUPPLIABLE`), or when `--force-recovery tracepoints` forces it. The two
   bounds are not in `VOL3_REQUIRED_SYMBOLS` today, so in practice only the forced tier runs it.
   The `constants.py` comment records why: the full-dump sweep is slow, and nothing else reads
   the roughly 460 `__tracepoint_*` names it yields.
2. **Delta.** The carve needs an image delta (`VA − PA`) to read names. It takes the one the
   `__ksymtab` rung came away with. Without one the tier is skipped.
3. **Locate PREL32.** Every 4-aligned word of the dump is read as a displacement. An element
   is valid when its target is pointer-aligned, mapped, and holds a first word (`name`) inside
   the kernel-image window. The longest run of at least 32 consecutive valid elements
   (`_MIN_RUN_TRACEPOINTS`) is the table. This step needs no delta.
4. **Locate absolute.** Only when no PREL32 run was found, and only with a delta, every
   pointer-aligned word is read as a struct address in the image window, translated through the
   delta, and checked the same way.
5. **Name.** Each element's `name` pointer is translated with the delta and must read back as
   a C identifier of at most 128 characters. Each one gives a `__tracepoint_<name>` anchor.
6. **Bounds.** When naming passes, `__start___tracepoints_ptrs` is `table_start + delta`, and
   `__stop___tracepoints_ptrs` adds `entry_count` × the entry size (4 bytes for PREL32, the
   pointer size otherwise). Both are de-shifted and gap-filled; a name kallsyms gave is kept.

```mermaid
flowchart TD
    A{bound missing and demanded, or forced?} -->|no| S[tier skipped]
    A -->|yes| B{ksymtab delta?}
    B -->|no| S
    B -->|yes| C[sweep for PREL32 run of 32+]
    C -->|none| D[sweep for absolute run of 32+ under the delta]
    D -->|none| X[rejected: not found]
    C -->|found| E[read names through the delta]
    D -->|found| E
    E --> F{8+ names and a majority?}
    F -->|no| Y[located, naming declined]
    F -->|yes| R[start and stop bounds adopted]
```

## Why the answer is unique

Each element is checked twice: its target must look like a `struct tracepoint`, and that
struct's `name` must read back as an identifier. A real table names essentially every entry,
so naming needs both at least 8 names (`_MIN_NAMED_TRACEPOINTS`) and names for at least half
the run. A wrong delta shifts every name read into unrelated bytes and fails that majority.
The run must be at least 32 elements long, and the longest run wins. The absolute layout is
never tried without a delta, because without content checks any long pointer array, such as
`sys_call_table`, would out-run the real table. When two elements name the same tracepoint,
the earlier one keeps the name.

### When it declines

- Not demanded and not forced: *"__tracepoints_ptrs skipped: no unsatisfied Vol3-required
  symbol is one the carve supplies (--force-recovery tracepoints runs it)"*.
- No delta: *"__tracepoints_ptrs skipped: requires va_pa_delta"*.
- No run found: *"no __tracepoints_ptrs carved: no run of >= 32 consecutive elements resolving
  to pointer-aligned tracepoint structs in the kernel image"*, recorded as a rejected tier.
- Names fail under the delta: *"__tracepoints_ptrs located (… entries) but its names did not
  read back as identifiers with the supplied delta -- likely a wrong delta; naming declined"*.
  The extent is still recorded under the `tracepoints_adopted` metadata key, with no bound adopted.
- The architecture cannot state its image window: both sweeps decline at once.
- A read error during the sweep: *"__tracepoints_ptrs carve failed: …"*.

See [regimes](../../how-it-works/regimes.md) for the no-BTF branch, and the
[symbol index](index.md) for the other recovered names.

## Source and tests

- [`recovery/kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py)
- [`pipeline_stages/kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py)
- [`pipeline_stages/table_carves.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py)
- [`core/constants.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py)
- [`test_kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kernel_tables.py)
- [`test_pipeline_tracepoints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_tracepoints.py)
