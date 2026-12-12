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
| Used when | the no-BTF branch runs, the bounds are missing (`CONFIG_KALLSYMS=n`, or `CONFIG_KALLSYMS_ALL=n` before 6.10), the [`__ksymtab`](../../reference/glossary.md#ksymtab) rung left an [image delta](../../reference/glossary.md#image-delta), and `--force-recovery tracepoints` (or `all`) asks for the carve; see below |
| Architectures | x86_64, aarch64 and x86_32. The carve reads pointer and 32-bit widths from the architecture; the unit tests cover x86_64 and aarch64. |
| Kernel versions | [PREL32](../../reference/glossary.md#prel32) entries from 4.19 on architectures with `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`, absolute pointers before that |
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

Whether kallsyms names the bounds depends on the version. Up to v6.9, `scripts/kallsyms.c`
without `--all-symbols` keeps only symbols inside the text ranges
([`symbol_valid`](https://elixir.bootlin.com/linux/v6.9/source/scripts/kallsyms.c#L207)), so a
`CONFIG_KALLSYMS_ALL=n` table drops both. From v6.10 it keeps every
[`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and `__stop_`
symbol as a section boundary. A `CONFIG_KALLSYMS_ALL=n` table then names both bounds, and only a
`CONFIG_KALLSYMS=n` kernel lacks them.

## How Pakunoda finds it

1. **Gate.** The carve runs only when a still-missing Volatility-required symbol is one it can
   supply (`TRACEPOINTS_SUPPLIABLE`), or when `--force-recovery tracepoints` forces it. The two
   bounds are not in `VOL3_REQUIRED_SYMBOLS`, so by default only the forced tier runs it.
   The `constants.py` comment records why: the full-dump sweep is expensive, and nothing reads
   the roughly 460 `__tracepoint_*` names it yields.
2. **Delta.** The carve needs an image delta (`VA − PA`) to read names. It takes the one the
   `__ksymtab` rung came away with. Without one the tier is skipped.
3. **Locate PREL32.** Every 4-aligned word of the dump is read as a displacement. An element
   is valid when its target is pointer-aligned, mapped, and holds a first word (`name`) inside
   the [kernel-image window](../../reference/glossary.md#kernel-image-window). The longest run of at least 32 consecutive valid elements
   (`_MIN_RUN_TRACEPOINTS`) is the table. This step needs no delta.
4. **Locate absolute.** This step runs only when no PREL32 run was found and a delta is known.
   It reads every pointer-aligned word as a struct address in the image window, translates it
   through the delta, and checks it the same way.
5. **Name.** Each element's `name` pointer is translated with the delta and must read back as
   a C identifier of at most 128 characters. Each one gives a `__tracepoint_<name>` anchor.
6. **Bounds.** When naming passes, `__start___tracepoints_ptrs` is `table_start + delta`, and
   `__stop___tracepoints_ptrs` adds `entry_count` × the entry size (4 bytes for PREL32, the
   pointer size otherwise). Both are [de-shifted](../../reference/glossary.md#de-shift) and
   [gap-filled](../../reference/glossary.md#gap-only); a name the symbol table already holds is kept.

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
    E -->|8+ and half the run| R[start and stop adopted]
    A -->|no: tier skipped| X[skipped, rejected or declined]
    B -->|no: tier skipped| X
    C -->|none: rejected| X
    E -->|too few: naming declined| X
```

## Details

The five steps below follow the chart and the numbered list. Each says what is read, the exact
check, where every number comes from, and which test pins it. The constants link to their rows
in [Thresholds](../../reference/thresholds.md).

![One PREL32 element of __tracepoints_ptrs: its displacement leads to a pointer-aligned struct tracepoint in .data whose name word is a kernel-image address; that address minus the image delta reads sched_switch, a C identifier, in __tracepoints_strings](../../assets/diagrams/tracepoints-ptrs-carve.svg)

### The demand gate

**What is read.** Only the symbol table as it stands after the `__ksymtab` and `__kcrctab` rungs,
the architecture, the release, and the `--force-recovery` list. The tier runs on the no-BTF
branch only, after `__ksymtab`, so gaps that carve filled already count as satisfied
([`no_btf.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L79)).

**The check** ([`_tracepoints_gate_open`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L390)).
If `--force-recovery` names `tracepoints` (or `all`), the gate is open. Otherwise it computes
`unsatisfied_required_symbols`: the [`VOL3_REQUIRED_SYMBOLS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L121)
still missing, after alternatives, architecture exemptions and release windows. The gate opens only
if one of them is in
[`TRACEPOINTS_SUPPLIABLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L194),
the set of the two bounds. Evaluation-mode verification (`PakunodaConfig.verify_data_symbol_recovery`)
does not lift this gate, because there is no verification record for this carve to write. A closed gate records, through `_skip_tier`, the
run warning

```text
__tracepoints_ptrs skipped: no unsatisfied Vol3-required symbol is one the carve supplies (--force-recovery tracepoints runs it)
```

([`TRACEPOINTS_SKIPPED_NO_DEMAND_WARNING`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/keys.py#L354)),
and keeps the `tracepoints` timing key at 0.0 so the rung reads as reached.

**Why this gate.** The two bounds are read only by `linux.tracing.tracepoints.CheckTracepoints`
(`core/vol3_contract.py`). Neither bound is in `VOL3_REQUIRED_SYMBOLS`, so `TRACEPOINTS_SUPPLIABLE`
is disjoint from it. On a default run the gate is therefore always closed: this is a
[demand gate](../../reference/glossary.md#demand-gate) with no standing demand. The sweep reads
the whole dump, so running it for names nothing consumes would cost time and add nothing to a
default profile.

**Pinned by.** [`test_pipeline_tracepoints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_tracepoints.py#L541)
(`TestDemandGate`: an unrelated missing symbol closes the gate before the delta check; a forced
tier runs with nothing missing; the stop bound alone opens it; verification does not lift it; the
suppliable bounds are in the `CheckTracepoints` contract), `TestCostGate`, and
`TestCallSiteOrdering` (`test_runs_after_ksymtab`).

### The image delta from the `__ksymtab` rung

**What is read.** `result.ksymtab.va_pa_delta`
([`_ksymtab_va_pa_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L37)):
the [image delta](../../reference/glossary.md#image-delta) the
[`__ksymtab`](../../reference/glossary.md#ksymtab) carve came away with. The absolute (pre-4.19)
`__ksymtab` layout derives one itself; a PREL32 carve echoes the delta it was handed, for example
the [VMCOREINFO](../../reference/glossary.md#vmcoreinfo) note's.

**The check** ([`_merge_tracepoints`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L247)).
No delta skips the tier with *"__tracepoints_ptrs skipped: requires va_pa_delta"*. The demand
check runs first, so a closed gate always wins over a missing delta.

**Why.** The PREL32 sweep can locate the table without a delta. But `struct tracepoint.name`
is an absolute virtual address on every layout, so the carve cannot read a name without a delta.
Only a named run yields bounds. Skipping saves the full-dump sweep.

**Pinned by.** `TestDeltaPrecondition` and `TestDeltaPlumbing` in
[`test_pipeline_tracepoints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_tracepoints.py#L422).

### Locating a PREL32 run

**What is read.** Every 4-byte-aligned ([`_SCAN_STEP`](../../reference/thresholds.md#kernel-tables-scan-step))
32-bit word of every physical segment, read in chunks; a chunk that is all zero is skipped
([`_collect`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L688)).
For each candidate, the pointer-sized first word of its target is read too.

**The check** ([`_decode_prel32_tracepoint`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L993)),
cheapest test first, for the word `disp` at physical `entry`:

1. `disp != 0`;
2. `target = entry + disp` is positive and a multiple of the pointer size;
3. `target` lies inside a dump segment, and its first word reads;
4. that word, masked, lies in the kernel-image window.

Then [`_longest_run`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L655)
chains valid elements spaced exactly 4 bytes apart and keeps the longest chain of at least
[`_MIN_RUN_TRACEPOINTS`](../../reference/thresholds.md#tracepoints-min-run) = 32. A tie goes to
the lowest start.

The window is the architecture's link-time
`kernel_image_va_range(va_bits, kernel_version)`
([`carve_tracepoint_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L956));
with no window both sweeps decline at once. The carve does not move this window by the KASLR
[slide](../../reference/glossary.md#slide). On arm64 the window spans 128 MiB. At v6.12,
[`kaslr_early_init`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/pi/kaslr_early.c#L42)
moves a slid image at least a quarter of the way from `KIMAGE_VADDR` to `VMALLOC_END`, far
beyond 128 MiB. The `name` words of a slid arm64 image therefore fall outside the window. The sweep stops at
[`_MAX_SEEDS`](../../reference/thresholds.md#bug-table-max-seeds) valid elements and logs that it
was truncated.

**Why this works on physical addresses.** With `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS` each element
is [`.long __tracepoint_<name> - .`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint.h#L141),
a signed 32-bit distance from the element to its struct, which the kernel resolves with
[`offset_to_ptr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/compiler.h#L235).
The table (in [`.rodata`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L451))
and the structs (in `.data`,
[`__tracepoints`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L358))
are both in the kernel image. The kernel maps the image at one constant `VA − PA`, so the same
distance holds between their physical copies. x86 ([`HAVE_ARCH_PREL32_RELOCATIONS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L199),
x86_32 included) and arm64 ([`HAVE_ARCH_PREL32_RELOCATIONS`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Kconfig#L184))
both select the option; 4.19 introduced the relative element
([`tracepoint_ptr_t`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/tracepoint-defs.h#L39)).
[`struct tracepoint`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L32)
opens with the pointer [`name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint-defs.h#L33),
so the target must be pointer-aligned and its first word must be an image address. A random
32-bit word rarely passes all four tests, and 32 passing in a row at a 4-byte stride is the
signature of a table.

**Why 32.** The `bug_table` carve accepts runs of 8, but its entries also carry a source-path
read. This per-entry gate is weaker, and a real table holds hundreds to thousands of entries (the
row's basis is the code comment, not a measurement). A smaller floor would let a short
coincidental run win when the real table is damaged. A larger one would miss a kernel with few
tracepoints compiled in.

**Worked example** (illustrative, x86_64, delta `0xffffffff80000000`). At physical `0x2a01000` the
word reads `0x007bf0c8`. The target `0x31c00c8` is 8-aligned and mapped, and its first word
`0xffffffff82a073a0` lies in the 1 GiB window from `0xffffffff80000000`. The next element at
`0x2a01004` reads `0x007bf114`, target `0x31c0118`, and so on for 1,842 elements.

**Pinned by.** [`test_kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kernel_tables.py#L885)
(`TestTracepointPrel32RoundTrip` on each architecture, `TestTracepointAddressWidthWindow`,
`TestTracepointLocateGatesRefuse`: a name pointer outside the image rejects at locate time).

### Locating an absolute run

**What is read.** Every pointer-aligned, pointer-sized word, and the first word of the struct it
would point to.

**The check** ([`_decode_abs_tracepoint`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L1054))
runs only when no PREL32 run was found and a delta is known. The masked word must lie in the
image window and be pointer-aligned. `struct = word − delta` must be positive and inside a dump
segment. The struct's first word, masked, must lie in the image window. Runs are chained at the pointer size, with
the same floor of 32 and the longest run winning.

**Why the delta is required.** Before 4.19, and on any architecture without PREL32 relocations,
each element is [`&__tracepoint_<name>`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint.h#L151),
an absolute pointer ([`__tracepoints_ptrs`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/tracepoint.h#L240)
at v4.18). An aligned image address alone is no test, because every pointer array in the image
passes it. A longer one, such as `sys_call_table`, would out-run the real table. Following the pointer
through the delta and checking the struct's `name` restores the content check the PREL32 path
gets for free.

**Pinned by.** `TestTracepointAbsoluteLayout` in
[`test_kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kernel_tables.py#L1090).

### Naming the run, and the bounds

**What is read.** For each element in the run, the bytes at `name − delta`, up to 129 bytes.

**The check.** [`_name_tracepoints`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L1172)
reads a NUL-terminated ASCII string there and keeps it when it is a bare C identifier of at most
[`_MAX_NAME_LEN`](../../reference/thresholds.md#tracepoints-max-name-len) = 128 characters
([`_is_tracepoint_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L1192)).
Each kept name gives `__tracepoint_<name>` at the struct's runtime address,
`struct_phys + delta`; on a duplicate name the earlier element keeps it.
[`_gate_named_tracepoints`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py#L1134)
then requires at least [`_MIN_NAMED_TRACEPOINTS`](../../reference/thresholds.md#tracepoints-min-named) = 8 names **and** names for at least half the
run (`2 × named >= count`). If either fails, it drops every name with *"__tracepoints_ptrs
located (N entries) but its names did not read back as identifiers with the supplied delta --
likely a wrong delta; naming declined"*.

When naming passes, [`_tracepoint_bounds`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L426)
adds the bounds in the [live frame](../../reference/glossary.md#link-frame):

```text
__start___tracepoints_ptrs = table_start + delta
__stop___tracepoints_ptrs  = table_start + delta + entry_count × entry_size   (4 for PREL32, else the pointer size)
```

[`_adopt_tracepoint_facts`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L445)
[de-shifts](../../reference/glossary.md#de-shift) every name once, gap-fills the table with
provenance `__tracepoints_ptrs carve`, and writes `tracepoints_adopted` (`provenance`, `layout`,
`entry_count`, `named_count`, `symbols`) even when nothing was adopted. A run that is located
but not named adopts no bound. A carve that finds no run is recorded as a rejected tier,
*"__tracepoints_ptrs rejected: no __tracepoints_ptrs carved: …"*.

**Why these values.** The names live in
[`__tracepoints_strings`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L458),
which the linker script places after the table in `.rodata`.
[`__tpstrtab_##_name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/tracepoint.h#L323)
writes one per tracepoint, from the identifier passed to the trace macro. So a correct delta reads
back an identifier for essentially every element. A wrong delta shifts every read into unrelated bytes, where an
occasional identifier cannot reach half the run.

The floor of 8 reuses the `bug_table` run floor
(`_MIN_RUN`); it has no derivation of its own. The 128-character cap is a heuristic bound: too
small would refuse a long name, too large would admit arbitrary text. The bound arithmetic
follows the linker script, which brackets exactly the section's elements with the two symbols
([`BOUNDED_SECTION_BY`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L457)).

The ISF must type the bounds as an `int` array from 4.19 and as a pointer array before.
Volatility reads the element layout from that type. This typing is a property of the profile, not
of the carve (`core/vol3_contract.py`).

**Worked example** (illustrative, continued). Element 0's `name − delta = 0x2a073a0`, past the
table's end at `0x2a02cc8`, reads
`sched_switch\0`, so `__tracepoint_sched_switch` is `0x31c00c8 + delta = 0xffffffff831c00c8`.
With 1,842 elements, 1,840 named, the run passes both floors. `__start___tracepoints_ptrs` is
`0xffffffff82a01000` and `__stop___tracepoints_ptrs` is `0xffffffff82a01000 + 4 × 1842 =
0xffffffff82a02cc8`, both de-shifted before they are stored.

**Pinned by.** `TestTracepointNamingDeclinesRatherThanGuesses` (no delta, a wrong delta, the
fractional floor, a non-identifier, an overlong name, a duplicate name) in
[`test_kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kernel_tables.py#L973),
and `TestSectionBoundsAdoption`, `TestLocatedButUnnamed`, `TestDeshiftIntoLinkFrame` in
[`test_pipeline_tracepoints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_tracepoints.py#L277).

## Why the answer is unique

Each element is checked twice: its target must look like a `struct tracepoint`, and that
struct's `name` must read back as an identifier. A real table names essentially every entry,
so naming needs both at least 8 names (`_MIN_NAMED_TRACEPOINTS`) and names for at least half
the run. A wrong delta shifts every name read into unrelated bytes and fails that majority.

The run must be at least 32 elements long, and the longest run wins. The carve never tries the
absolute layout without a delta. Without content checks, any long pointer array, such as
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
- The architecture cannot state its image window: both sweeps decline at once, with the no-run
  message above.
- The carve raises a `PakunodaError`: *"__tracepoints_ptrs carve failed: …"*.

See [regimes](../../how-it-works/regimes.md) for the no-BTF branch, and the
[symbol index](index.md) for the other recovered names.

## Source and tests

- [`recovery/kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kernel_tables.py)
- [`pipeline_stages/kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py)
- [`pipeline_stages/table_carves.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py)
- [`core/constants.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py)
- [`test_kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kernel_tables.py)
- [`test_pipeline_tracepoints.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_tracepoints.py)
