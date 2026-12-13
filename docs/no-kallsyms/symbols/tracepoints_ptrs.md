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

The linker defines two symbols for the start and end of the kernel's tracepoint reference table.
Volatility 3 needs both to run `linux.tracing.tracepoints.CheckTracepoints`
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `tracepoint_ptr_t __start___tracepoints_ptrs[]` and `__stop___tracepoints_ptrs[]`, declared in [`__start___tracepoints_ptrs`](https://elixir.bootlin.com/linux/v6.12/source/kernel/tracepoint.c#L25) |
| Used when | On the no-BTF branch, `--force-recovery tracepoints` or `--force-recovery all` requests the scan. The [`__ksymtab`](../../reference/glossary.md#ksymtab) step must supply an [image delta](../../reference/glossary.md#image-delta). Typically, the bounds are missing with `CONFIG_KALLSYMS=n` or, before v6.10, with `CONFIG_KALLSYMS_ALL=n`. A forced scan can also run when both symbols are present. |
| Architectures | x86_64, aarch64 and x86_32. Pakunoda uses the architecture's pointer width and byte order to decode the entries. The unit tests cover x86_64 and aarch64. |
| Kernel versions | From v4.19, kernels with `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS` use [PREL32](../../reference/glossary.md#prel32) entries. Earlier kernels and those without this option use absolute pointers. |
| Pakunoda function | `recovery.kernel_tables.carve_tracepoint_anchors`, driven by `pipeline_stages.table_carves._merge_tracepoints` |

## What it is in the kernel

For each tracepoint compiled into the kernel, a
[`struct tracepoint`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L32)
contains a pointer to a string in the image. This pointer,
[`name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L33), is
the first member. The kernel also places one reference to the structure in `__tracepoints_ptrs`.

With PREL32 relocations, a reference is a signed 32-bit displacement from the entry to the
structure (see
[`tracepoint_ptr_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L45)
and the [`asm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint.h#L139)
block that emits the entry). Otherwise,
[`tracepoint_ptr_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L47)
is an absolute pointer. In v4.18,
[`__tracepoints_ptrs`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/tracepoint.h#L240)
contained only absolute pointers.

The linker script collects the entries in one section and uses
[`BOUNDED_SECTION_BY`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L457)
to define its bounds. In v4.18, the script defined
[`__start___tracepoints_ptrs`](https://elixir.bootlin.com/linux/v4.18/source/include/asm-generic/vmlinux.lds.h#L328)
and
[`__stop___tracepoints_ptrs`](https://elixir.bootlin.com/linux/v4.18/source/include/asm-generic/vmlinux.lds.h#L330)
explicitly. The kernel iterates over the entries with
[`for_each_tracepoint_range`](https://elixir.bootlin.com/linux/v6.12/source/kernel/tracepoint.c#L790).

Whether kallsyms includes these symbols depends on the release. Through v6.9,
`scripts/kallsyms.c` without `--all-symbols` retains only symbols in the text ranges
([`symbol_valid`](https://elixir.bootlin.com/linux/v6.9/source/scripts/kallsyms.c#L207)).
Consequently, `CONFIG_KALLSYMS_ALL=n` excludes both bounds.

From v6.10, kallsyms also retains the section boundaries whose names start with
[`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) or
`__stop_`. Both symbols then appear even with `CONFIG_KALLSYMS_ALL=n`. With `CONFIG_KALLSYMS=n`,
the kernel has no kallsyms table.

## How Pakunoda finds it

1. **Check the request.** The scan can run if `TRACEPOINTS_SUPPLIABLE` contains a missing symbol
   required by Volatility or if the user requests it with `--force-recovery tracepoints` or
   `--force-recovery all`. Neither bound belongs to `VOL3_REQUIRED_SYMBOLS`. In practice, the
   user must request the scan. A comment in `constants.py` explains that scanning the whole dump
   is expensive and that no contract uses the roughly 460 `__tracepoint_*` names it can recover.
2. **Obtain the delta.** To read the names, Pakunoda needs the image delta (`VA − PA`) from the
   `__ksymtab` step. Without it, the pipeline skips the scan.
3. **Look for PREL32 entries.** Treat each 4-byte-aligned word in the dump as a displacement.
   Its target must be pointer-aligned and mapped. The first word at that address, `name`, must
   point into the [kernel-image window](../../reference/glossary.md#kernel-image-window). The
   longest run of at least 32 consecutive valid entries identifies the table
   (`_MIN_RUN_TRACEPOINTS`). This calculation alone needs no delta.
4. **Try absolute pointers.** If the first scan finds no run and the delta is available, check
   each pointer-aligned word as a possible structure address within the image. Use the delta to
   locate the structure and check its first word as above.
5. **Read the names.** Translate each `name` pointer with the delta. A C identifier of up to 128
   characters yields a `__tracepoint_<name>` anchor. Count each name once. At least eight names must
   remain, and the total must reach at least half the number of entries.
6. **Calculate the bounds.** If the names pass both checks, `__start___tracepoints_ptrs` equals
   `table_start + delta`. To obtain `__stop___tracepoints_ptrs`, add `entry_count` times the
   entry size (4 bytes for PREL32 or the pointer width for absolute entries). Both addresses are
   [de-shifted](../../reference/glossary.md#de-shift). The symbol table is
   [gap-filled](../../reference/glossary.md#gap-only), so existing entries retain their values.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{gate open?} -->|yes| B{ksymtab delta?}
    B -->|yes| C(PREL32 run of 32+, else absolute run)
    C -->|found| E(names through the delta)
    E -->|8+ distinct names and at least half the run| R[fill missing bounds and names]
    A -->|no: tier skipped| X[skipped, rejected or declined]
    B -->|no: tier skipped| X
    C -->|none: rejected| X
    E -->|too few: naming declined| X
```

## Details

The figure shows how a relative displacement leads to a tracepoint and why reading its name
still requires the image delta. The constants below link to their entries in
[Thresholds](../../reference/thresholds.md).

![A PREL32 displacement in __tracepoints_ptrs leads to a pointer-aligned struct tracepoint in .data. Subtracting the image delta from its name pointer locates the identifier sched_switch in __tracepoints_strings.](../../assets/diagrams/tracepoints-ptrs-carve.svg)

### The demand gate

**What is read.** On the no-BTF branch, Pakunoda checks the symbol table after the `__ksymtab`
and `__kcrctab` steps
([`no_btf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L79)).
Symbols already recovered from `__ksymtab` count as present. The decision also depends on the
architecture, the kernel release and the list of methods specified with `--force-recovery`.

**The check.** The function
[`_tracepoints_gate_open`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L390)
returns true if `--force-recovery` includes `tracepoints` or `all`. Otherwise,
`unsatisfied_required_symbols` determines which entries in
[`VOL3_REQUIRED_SYMBOLS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L121)
are missing after accounting for alternatives, architecture exemptions and release ranges. At
least one missing symbol must belong to
[`TRACEPOINTS_SUPPLIABLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L194),
which contains only the two bounds.

Enabling `PakunodaConfig.verify_data_symbol_recovery` for evaluation leaves this decision
unchanged. There is no verification record for this scan. If the check fails, `_skip_tier`
records the following warning.

```text
__tracepoints_ptrs skipped: no unsatisfied Vol3-required symbol is one the carve supplies (--force-recovery tracepoints runs it)
```

The constant
[`TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/keys.py#L354)
defines this message. The `tracepoints` timing entry remains at 0.0, indicating that the
pipeline reached this step and skipped the scan.

**Why this gate.** Only the contract for `linux.tracing.tracepoints.CheckTracepoints` uses the
two bounds (`core/vol3_contract.py`). As neither appears in `VOL3_REQUIRED_SYMBOLS`, the
intersection with `TRACEPOINTS_SUPPLIABLE` is empty. The
[demand gate](../../reference/glossary.md#demand-gate) therefore remains closed by default. This
avoids reading the entire dump for symbols that the default profile does not require.

**Pinned by.** In
[`test_pipeline_tracepoints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_tracepoints.py#L541),
`TestDemandGate` checks that an unrelated missing symbol stops the scan before the delta check,
a forced scan can run with no missing names and a simulated requirement for the stop bound alone
is sufficient. It also checks that verification leaves the decision unchanged and that both
bounds belong to the `CheckTracepoints` contract. See also `TestCostGate` and
`test_runs_after_ksymtab` in `TestCallSiteOrdering`.

### The image delta from the `__ksymtab` rung

**What is read.** The function
[`_ksymtab_va_pa_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L37)
reads `result.ksymtab.va_pa_delta`, the [image delta](../../reference/glossary.md#image-delta)
available after the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve. With the absolute
layout used before v4.19, the carve derives this value itself. With PREL32, it returns the delta
it received, for example from the [VMCOREINFO](../../reference/glossary.md#vmcoreinfo) note.

**The check.** If the delta is missing,
[`_merge_tracepoints`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L247)
skips the scan and reports *"__tracepoints_ptrs skipped: requires va_pa_delta"*. As Pakunoda
checks demand first, a closed gate takes precedence over a missing delta.

**Why.** A PREL32 displacement suffices to locate a tracepoint structure. In both layouts,
however, `struct tracepoint.name` is an absolute virtual address. Without a delta, the scan
could locate a PREL32 run but could neither read the names nor publish the bounds. The pipeline
therefore avoids the full scan.

**Pinned by.** `TestDeltaPrecondition` and `TestDeltaPlumbing` in
[`test_pipeline_tracepoints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_tracepoints.py#L422).

### Locating a PREL32 run

**What is read.** Pakunoda reads each physical segment in chunks and examines 32-bit words at
4-byte intervals ([`_SCAN_STEP`](../../reference/thresholds.md#kernel-tables-scan-step)). The
function
[`_collect`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L688)
skips chunks that contain only zeros. For a plausible destination, the scan also reads the first
pointer-sized word at that address.

**The check.** For the signed displacement `disp` at physical address `entry`,
[`_decode_prel32_tracepoint`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L993)
applies the following tests in order, starting with the least expensive one.

1. The displacement must be non-zero (`disp != 0`).
2. The result of `target = entry + disp` must be positive and a multiple of the pointer size.
3. The address `target` must lie in a dump segment, and its first word must be readable.
4. The masked name pointer in this word must point into the kernel-image window.

The function
[`_longest_run`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L655)
groups valid entries exactly 4 bytes apart. A run must contain at least 32 entries
([`_MIN_RUN_TRACEPOINTS`](../../reference/thresholds.md#tracepoints-min-run)). Pakunoda selects
the longest run. If several have the same maximum length, it selects the one with the lowest
start address.

To check the first word,
[`carve_tracepoint_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L956)
obtains the architecture's link-time window from
`kernel_image_va_range(va_bits, kernel_version)`. Without a window, neither scan can proceed.
The function leaves the window at its link-time address regardless of the KASLR
[slide](../../reference/glossary.md#slide).

This matters on arm64, where the window spans 128 MiB. In v6.12, when KASLR randomises the
image,
[`kaslr_early_init`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/pi/kaslr_early.c#L42)
moves it at least a quarter of the distance from `KIMAGE_VADDR` to `VMALLOC_END`. This distance
far exceeds 128 MiB, placing the `name` pointers outside the window.

Each scan stops once it has collected
[`_MAX_SEEDS`](../../reference/thresholds.md#bug-table-max-seeds) valid entries. Pakunoda logs a
warning if it reaches this limit and uses the entries collected so far.

**Why this works on physical addresses.** With `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`, the
assembler emits
[`.long __tracepoint_<name> - .`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint.h#L141).
The kernel uses
[`offset_to_ptr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/compiler.h#L235)
to resolve this signed 32-bit displacement. The table lies in
[`.rodata`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L451)
and the structures lie in `.data`
([`__tracepoints`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L358)).
Both belong to the same kernel image. Since `VA − PA` is constant throughout the image, the
distance between the entry and the structure is the same in physical and virtual memory.

Linux v4.19 introduced the relative entry
([`tracepoint_ptr_t`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/tracepoint-defs.h#L39)).
Both x86, including x86_32
([`HAVE_ARCH_PREL32_RELOCATIONS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L199)),
and arm64
([`HAVE_ARCH_PREL32_RELOCATIONS`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Kconfig#L184))
select this option.

The first member of
[`struct tracepoint`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L32)
is the pointer
[`name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L33). We
therefore expect the target to be pointer-aligned and its first word to point into the image. A
random 32-bit value rarely passes all four checks. A sequence of 32 matches, each 4 bytes apart,
provides evidence of a table.

**Why 32.** The `bug_table` carve accepts runs of eight entries, but the check for verbose
entries also reads a source path. Each tracepoint entry provides less evidence. A code comment
estimates that actual tables contain hundreds to thousands of entries. This estimate has no
corresponding measurement.

A smaller minimum could admit a short sequence of coincidental matches if the actual table is
damaged. Increasing it could exclude kernels built with few tracepoints.

**Worked example** (illustrative, x86_64). Assume a delta of `0xffffffff80000000`. At physical
address `0x2a01000`, the displacement is `0x007bf0c8`. Adding it gives `0x31c00c8`, a mapped
address aligned to 8 bytes. The first word there, `0xffffffff82a073a0`, lies in the 1 GiB window
starting at `0xffffffff80000000`. The next entry at `0x2a01004` contains `0x007bf114` and thus
points to `0x31c0118`. In this example, 1,842 consecutive entries pass the checks.

**Pinned by.** In
[`test_kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kernel_tables.py#L885),
`TestTracepointPrel32RoundTrip` covers x86_64 and aarch64. See also
`TestTracepointAddressWidthWindow` and `TestTracepointLocateGatesRefuse`. The latter checks that
a name pointer outside the image excludes the entry during the search.

### Locating an absolute run

**What is read.** The scan reads pointer-sized words at pointer-aligned addresses. For each
plausible pointer, it also reads the first word of the target structure.

**The check.** Pakunoda calls
[`_decode_abs_tracepoint`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L1054)
only if the PREL32 scan found no run and a delta is available. After masking, the pointer must
lie in the image window and be pointer-aligned. Subtracting the delta (`struct = word − delta`)
must give a positive physical address in a dump segment. At that address, the first word must be
readable and, after masking, lie in the image window.

Here, the distance between consecutive entries is the pointer size. The same selection rule
applies. A run needs at least 32 valid entries, and the longest run wins. The lowest start
address resolves a tie.

**Why the delta is required.** Before v4.19 and on architectures without PREL32 relocations, an
entry contains the absolute pointer
[`&__tracepoint_<name>`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint.h#L151)
(see
[`__tracepoints_ptrs`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/tracepoint.h#L240)
in v4.18). Many arrays contain aligned pointers into the image. A longer array, such as
`sys_call_table`, could therefore take precedence over the tracepoint table. With the delta,
Pakunoda can follow the pointer and check the structure's `name` just as it does for a relative
entry.

**Pinned by.** `TestTracepointAbsoluteLayout` in
[`test_kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kernel_tables.py#L1090).

### Reading the names and calculating the bounds {#naming-the-run-and-the-bounds}

**What is read.** For each entry, Pakunoda masks the `name` pointer and subtracts the delta. It
reads up to 129 bytes at the resulting physical address.

**The check.** The function
[`_name_tracepoints`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L1172)
accepts a NUL-terminated ASCII string if it is a C identifier with at most 128 characters
([`_MAX_NAME_LEN`](../../reference/thresholds.md#tracepoints-max-name-len),
[`_is_tracepoint_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L1192)).
Each distinct identifier yields a `__tracepoint_<name>` symbol at the runtime address of the
structure, `struct_phys + delta`. If a name occurs more than once, the first entry determines
the address.

The function
[`_gate_named_tracepoints`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L1134)
counts distinct names. It requires at least eight
([`_MIN_NAMED_TRACEPOINTS`](../../reference/thresholds.md#tracepoints-min-named)), and the
number of names must be at least half the number of entries (`2 × named >= count`). If either
check fails, Pakunoda discards all names and reports *"__tracepoints_ptrs located (N entries)
but its names did not read back as identifiers with the supplied delta -- likely a wrong delta;
naming declined"*.

If both checks pass,
[`_tracepoint_bounds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L426)
calculates the following bounds in the [live frame](../../reference/glossary.md#link-frame).

```text
__start___tracepoints_ptrs = table_start + delta
__stop___tracepoints_ptrs  = table_start + delta + entry_count × entry_size   (4 for PREL32, else the pointer size)
```

The function
[`_adopt_tracepoint_facts`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L445)
[de-shifts](../../reference/glossary.md#de-shift) each address once and adds only missing
symbols, with `__tracepoints_ptrs carve` as their provenance. The `tracepoints_adopted` record
contains `provenance`, `layout`, `entry_count`, `named_count` and `symbols`, even when the scan
adds no symbols.

A run that fails the name checks supplies neither bound. If the scan finds no run at all, the
pipeline records a rejection with *"__tracepoints_ptrs rejected: no __tracepoints_ptrs carved:
…"*.

**Why these values.** The linker script places
[`__tracepoints_strings`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L458)
after the table in `.rodata`. For each tracepoint,
[`__tpstrtab_##_name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint.h#L323)
stores the identifier that the trace macro received. With the correct delta, we thus expect to
read an identifier for nearly every entry. An incorrect delta directs the reads to unrelated
bytes, where an occasional valid identifier is unlikely to satisfy the requirement for half the
run.

The minimum of eight names comes from the `bug_table` minimum run length (`_MIN_RUN`) and has no
separate derivation. Since the tracepoint scan requires at least 32 entries, the condition on
half the run already requires at least 16 distinct names.

The 128-character limit is a heuristic. A lower limit can exclude long names, whereas a higher
limit can admit unrelated strings that resemble identifiers. The calculation of the bounds
follows the linker script, which places one symbol at each end of the section
([`BOUNDED_SECTION_BY`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L457)).

Volatility infers the entry layout from the type of the array in the ISF. For the two bounds,
`core/vol3_contract.py` specifies an array of `int` from v4.19 and an array of pointers for
earlier versions. The profile supplies this type. The carve supplies addresses.

**Worked example** (illustrative, continued). For entry 0, `name − delta = 0x2a073a0`. This
address lies beyond the end of the table at `0x2a02cc8` and contains `sched_switch\0`. The
runtime address of `__tracepoint_sched_switch` is therefore
`0x31c00c8 + delta = 0xffffffff831c00c8`.

With 1,840 distinct names for 1,842 entries, the run meets both conditions. Its start,
`__start___tracepoints_ptrs`, is `0xffffffff82a01000`. Its end, `__stop___tracepoints_ptrs`, is
`0xffffffff82a01000 + 4 × 1842 = 0xffffffff82a02cc8`. Pakunoda de-shifts both addresses before
it stores them.

**Pinned by.** In
[`test_kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kernel_tables.py#L973),
`TestTracepointNamingDeclinesRatherThanGuesses` covers a missing or incorrect delta, too few
valid names, a string that is not an identifier, an overlong name and a duplicate. See also
`TestSectionBoundsAdoption`, `TestLocatedButUnnamed` and `TestDeshiftIntoLinkFrame` in
[`test_pipeline_tracepoints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_tracepoints.py#L277).

## Why the answer is unique

The scan checks each entry twice. First, its target must have the alignment and first word
expected for a `struct tracepoint`. Then Pakunoda tries to read the name as an identifier. A
valid table usually yields names for almost all entries. The scan requires at least eight
distinct names (`_MIN_NAMED_TRACEPOINTS`) and at least half as many names as entries. An
incorrect delta is unlikely to meet the second condition.

Among runs of at least 32 entries, Pakunoda selects the longest and breaks ties by the lowest
start address. A duplicate name belongs to its first occurrence.

The absolute layout always requires a delta. Otherwise, a longer pointer array such as
`sys_call_table` could pass the address checks and take precedence over the tracepoint table.

### When it declines

- If no required symbol calls for the scan and the user has not requested it, Pakunoda reports
  *"__tracepoints_ptrs skipped: no unsatisfied Vol3-required symbol is one the carve supplies
  (--force-recovery tracepoints runs it)"*.
- A missing delta gives *"__tracepoints_ptrs skipped: requires va_pa_delta"*.
- If the scan finds no run, the pipeline records a rejection with *"no __tracepoints_ptrs
  carved: no run of >= 32 consecutive elements resolving to pointer-aligned tracepoint structs
  in the kernel image"*.
- If too few names pass, the message is *"__tracepoints_ptrs located (… entries) but its names
  did not read back as identifiers with the supplied delta -- likely a wrong delta; naming
  declined"*. The physical start remains in `result.tracepoints.table_start`. The
  `tracepoints_adopted` record gives the layout and entry count, with `named_count` set to 0 and
  `symbols` empty. Pakunoda adds neither bound.
- Without an image window for the architecture, both scans stop immediately. The pipeline
  reports the same message as for a missing run.
- If the carve raises a `PakunodaError`, Pakunoda reports *"__tracepoints_ptrs carve failed:
  …"*.

See [regimes](../../how-it-works/regimes.md) for the no-BTF branch. The [symbol index](index.md)
lists the other symbols.

## Source and tests

- [`recovery/kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py)
- [`pipeline_stages/kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py)
- [`pipeline_stages/table_carves.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py)
- [`core/constants.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py)
- [`test_kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kernel_tables.py)
- [`test_pipeline_tracepoints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_tracepoints.py)
