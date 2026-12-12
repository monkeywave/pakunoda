---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64]
technique: [pointer chain, fingerprint]
source:
  - src/pakunoda/symbol_synthesis/hardware.py
  - src/pakunoda/recovery/idt_descr.py
  - src/pakunoda/recovery/hardware_anchors.py
tests:
  - tests/unit/recovery/test_idt_descr.py
  - tests/unit/recovery/test_hardware_anchors.py
  - tests/unit/test_data_symbols_carved_symbols.py
---

# `idt_table`

The x86_64 Interrupt Descriptor Table: 256 gate descriptors that tell the CPU where each
exception and interrupt handler lives. Volatility 3's `linux.check_idt` requires it
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static gate_desc idt_table[IDT_ENTRIES]` defined in [`idt_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L173) |
| Used when | [kallsyms](../../reference/glossary.md#kallsyms) does not name it: it is a `.bss` object, so a [`CONFIG_KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all) table drops it, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | x86_64 only. aarch64 has no IDT; the carve finds its vector table, but that table is not `idt_table` |
| Kernel versions | every release; the descriptor alias sits in the fixmap on 3.10 to 4.14 and in the CPU entry area from 4.15 (module docstring). Without an alias, as before 3.10, only the carve can answer |
| Pakunoda function | `hardware.HardwareTablesStep`, `idt_descr.recover_idt_table_via_descr`, `hardware_anchors.carve_hardware_anchors` |

## What it is in the kernel

[`idt_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L173) is an
array of [`IDT_ENTRIES`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L222)
(256) [`gate_desc`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L145),
a typedef of [`struct gate_struct`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L134).
Each 16-byte gate splits the handler address across
[`offset_low`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L135),
[`offset_middle`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L138)
and [`offset_high`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L140).
It also carries a code [`segment`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L136)
selector, type and present bits in
[`struct idt_bits`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L119),
and a [`reserved`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L141)
dword. The table is page-aligned and exactly one 4 KiB page. Up to v3.10, x86_64 declared
[`idt_table`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/head_64.S#L517) in
`.bss` with only cache-line alignment, so its page alignment depended on where the linker put it.
From v3.11 the declaration page-aligns it
([`idt_table`](https://elixir.bootlin.com/linux/v3.11/source/arch/x86/kernel/traps.c#L77)).

The CPU finds the table through `lidt`, which loads a
[`struct desc_ptr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L164):
a packed `{u16 size; unsigned long address}`. The kernel keeps one in memory,
[`idt_descr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L175), whose
`size` is the table size minus one. At boot
[`idt_map_in_cea`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L268) maps
the table read-only into the CPU entry area and rewrites `idt_descr.address` to that alias,
[`CPU_ENTRY_AREA_RO_IDT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L278).
Older kernels kept byte copies with the same shape, for example
[`debug_idt_table`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/kernel/idt.c#L178),
which disappears from v5.8. From v5.8 `idt_table` is also `static`; on v5.7 it was still a global
[`idt_table`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/kernel/idt.c#L169).

## How Pakunoda finds it

`HardwareTablesStep` runs after Pakunoda builds the page-table walker, because the alias in the CPU
entry area is reachable only by a walk.

1. **Descriptor route.** In the [data window](../../reference/glossary.md#data-window), search
   2-byte-aligned positions for the limit `0x0fff` followed by a kernel virtual address. Each hit
   is a candidate `desc_ptr`.
2. **Validate the target.** The target must be page-aligned and translate through the page
   tables. The page there must pass the gate-table validator. Its physical address must map back,
   under the [image delta](../../reference/glossary.md#image-delta), to a page-aligned address
   inside the kernel image.
3. **Confirm handlers by name.** When the symbol table names exception entry points, the route
   checks vectors 0, 3, 13 and 14. Each of them whose names the table holds must carry one of their
   known spellings (`asm_exc_divide_error` or `divide_error`, and so on). At least two vectors must
   confirm.
4. **Keep only the alias.** A descriptor that points straight into the kernel image can be a debug or
   trace copy. A kernel that maps no alias also leaves its live `idt_descr` pointing there. Only
   descriptors whose target lies *outside* the image, the read-only alias, can name `idt_table`, and
   they must all reach one table.
5. **Page carve, when needed.** If the descriptor route is silent, the step asks for the
   [hardware-anchor](../../reference/glossary.md#hardware-anchor) carve. It visits
   every page-aligned frame of the dump and keeps the highest-scoring gate table. It stops at the
   first page that scores 1.0: all 256 gates valid, and a text base that the architecture accepts.
   The step also compares a carve result that the run already holds, even when the descriptor route
   answered.
6. **Reconcile.** Two answers must agree. One answer stands alone. The result must also lie in the
   [kernel-image window](../../reference/glossary.md#kernel-image-window) before Pakunoda publishes it.

Both routes share the gate-table validator. Every populated gate must carry selector
[`__KERNEL_CS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L213)
(`0x10`) and one of the attributes `0x8E`, `0x8F`, `0xEE`, `0xEF`. It must also hold a zero
reserved dword and a handler inside kernel text. At least 32 gates must be populated. A single malformed populated
gate rejects the whole page.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(scan data window for desc_ptr) --> B(validate page, check names)
    B --> C(keep the one alias table)
    C --> E(earlier carve, or carve if no answer)
    E --> F{answers agree?}
    F -->|agree, or only one| G{in image window?}
    G -->|yes| R[published]
    G -->|no| X[refused]
    F -->|disagree, or none| X
```

## Details

The steps below follow the chart. The descriptor route is
[`recover_idt_table_via_descr`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py#L83);
the carve is the x86_64 strategy in
[`hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L396).
The descriptor scan and the on-demand carve run only when `idt_table` is still unsatisfied, or when
the `hardware` [demand gate](../../reference/glossary.md#demand-gate) is lifted
([`_seeks_hardware_tables`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L235)).
Two settings lift it: `PakunodaConfig.verify_data_symbol_recovery` and `--force-recovery hardware`.
The step uses a carve made earlier in the run, for example for
[KASLR](../../reference/glossary.md#kaslr), whenever it exists. Constants with a
row in [Thresholds](../../reference/thresholds.md) link to it.

![The figure splits one 16-byte IDT gate into offset_low, segment, ist, attr, offset_middle, offset_high and reserved. It reassembles the handler from the three offset fields and lists the four checks that every populated gate must pass. Below, the 10-byte idt_descr holds the limit 0x0fff and the address of the read-only alias, which a page walk resolves to the page of idt_table.](../../assets/diagrams/idt-gate-descriptor.svg)

### Scanning the data window for `idt_descr`

**What is read.** The kernel keeps the operand of `lidt` in memory:
[`idt_descr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L175), a packed
[`struct desc_ptr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L164)
of a 16-bit [`size`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L165)
and an [`address`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L166).
Its size is [`IDT_TABLE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L176)
minus one. Pakunoda reads the synthesis [data window](../../reference/glossary.md#data-window) in
[1 MiB](../../reference/thresholds.md#window-chunk) chunks. Each read runs 9 bytes past its chunk,
one byte less than the 10-byte descriptor. So a descriptor on a chunk seam is whole in the earlier
chunk, and the scan finds it once.

**The check**
([`_descriptors_in_chunk`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py#L138)).
The needle is the limit `0x0fff` in the architecture's byte order (`ff 0f`). A hit counts only at
an even address, and only when the 8 bytes after it read as a kernel virtual address. Without a
data window the route is silent with *"no linearly mapped data window was established to scan for
the descriptor pointer"*.

**Why these values.** The limit is geometry:
[`IDT_ENTRIES`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L222)
(256) gates of 16 bytes make 4096 bytes, and the CPU's limit is the size minus one. Packing puts
`address` right after `size`, with no padding. The stride of 2 is the code's assumption that
`idt_descr` sits at an even address; packing alone guarantees only byte alignment. At an odd
address the descriptor route stays silent, and the step asks for the carve.

**Pinned by.**
[`test_odd_address_descriptor_is_not_scanned`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L220),
[`test_wrong_limit_is_not_a_descriptor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L229)
and
[`test_descriptor_straddling_chunk_boundary_found_once`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L251).

### Validating the target page: the gate fingerprint

**What is read.** The 4096 bytes at the descriptor's target, through the page-table walk, as 256
gates. Each gate is a
[`struct gate_struct`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L134).
Bytes 0–1 hold [`offset_low`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L135),
bytes 2–3 [`segment`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L136)
and bytes 4–5 [`struct idt_bits`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L119).
Byte 4 holds `ist`, and byte 5 holds `type`, `dpl` and the present bit `p`. Bytes 6–7 hold
[`offset_middle`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L138),
bytes 8–11 [`offset_high`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L140)
and bytes 12–15 [`reserved`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L141).
The layout is the same at v3.10, where the type is
[`struct gate_struct64`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/include/asm/desc_defs.h#L51)
and the last dword is [`zero1`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/include/asm/desc_defs.h#L57).

**The check** ([`_read_gate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L485),
[`validate_gate_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L449)).
A gate whose byte 5 has bit 7 clear is empty and skipped. A populated gate must have
`segment == 0x0010`, byte 5 in `{0x8E, 0x8F, 0xEE, 0xEF}` and `reserved == 0`. Its handler is
`offset_low | offset_middle << 16 | offset_high << 32`, the same sum as the kernel's
[`gate_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L148).
The handler must lie in the x86_64 text window
[`0xffffffff80000000`](../../reference/thresholds.md#x86-64-text-window-low) to
[`0xffffffffc0000000`](../../reference/thresholds.md#x86-64-text-window-high), both ends inclusive.
One malformed populated gate rejects the page, and at least
[`_X86_MIN_VALID_GATES`](../../reference/thresholds.md#idt-min-valid-gates) (32) gates must be
populated.

Before it reads the page, the descriptor route needs the target page-aligned and translatable.
After the page validates, its physical address plus the image delta must be a page-aligned image
address. That address must translate back to the same physical address
([`_resolve`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py#L164)).
The name check below comes last. The route counts each failure by its reason.

**Why these values.** [`__KERNEL_CS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L213)
is [`GDT_ENTRY_KERNEL_CS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L170)
(2) times 8. Byte 5 is `p << 7 | dpl << 5 | type`. An x86_64 kernel writes only
[`GATE_INTERRUPT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L91)
(`0xE`) gates, with DPL 0 ([`INTG`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L33))
or DPL 3 ([`SYSG`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L37)), so a
live table holds only `0x8E` and `0xEE`. `int3` is a DPL 3 gate
([`asm_exc_int3`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L65)), and
v3.10 wrote the same two values
([`GATE_INTERRUPT`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/include/asm/desc.h#L375)).
The validator also accepts the
[`GATE_TRAP`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L92)
(`0xF`) values `0x8F` and `0xEF`, which x86_64 never writes into `idt_table`. Long mode has no task
gates.

The 32-gate floor is a heuristic, not calibrated. A higher floor misses an IDT with damaged gates;
a lower floor lets a page that only opens like a gate table pass.

A native kernel fills all 256 vectors:
[`idt_setup_early_handler`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L320)
fills vectors 0 to 31, and
[`idt_setup_apic_and_irq_gates`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L284)
fills the rest. A Xen PV (paravirtualised) guest never calls the second function
([`xen_init_IRQ`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/xen/irq.c#L58)). From
v6.9, a kernel that runs FRED (Flexible Return and Event Delivery) does not call it either
([`X86_FEATURE_FRED`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/irqinit.c#L100)).
Their tables leave nearly all of vectors 32 to 255 empty. A Xen PV guest calls
[`idt_setup_early_handler`](https://elixir.bootlin.com/linux/v4.15/source/arch/x86/xen/enlighten_pv.c#L1289)
only from 4.15; before that, its table falls below the 32-gate floor.

**Worked example** (illustrative values). Gate 14 at byte `14 × 16 = 0xe0` reads
`10 0a 10 00 00 8e 00 82 ff ff ff ff 00 00 00 00`. Selector `0x0010`, attribute `0x8e` (present,
DPL 0, interrupt gate), reserved 0. The handler is `0x0a10 | 0x8200 << 16 | 0xffffffff << 32 =
0xffffffff82000a10`, inside the text window.

**Pinned by.**
[`test_x86_rejects_bad_selector`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_hardware_anchors.py#L208),
the attribute, reserved-dword and non-kernel-handler tests after it, and
[`test_validate_gate_table_decodes_every_vector`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L344).

### Confirming handlers by name

**What is read.** The handler of four vectors in the validated page, and the runtime addresses of
the recipe names the symbol table holds
([`_idt_handler_names`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py#L281)).
The check looks up only these exception entry points, never `idt_table` itself.

| Vector | Names accepted |
|---|---|
| 0 (#DE) | `asm_exc_divide_error`, `divide_error` |
| 3 (#BP) | `asm_exc_int3`, `int3`, `xen_asm_exc_int3`, `xen_int3` |
| 13 (#GP) | `asm_exc_general_protection`, `general_protection`, `xen_asm_exc_general_protection`, `xen_general_protection` |
| 14 (#PF) | `asm_exc_page_fault`, `page_fault`, `async_page_fault`, `xen_asm_exc_page_fault`, `xen_page_fault` |

**The check**
([`_handler_mismatch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py#L190)).
A vector is checkable when the table names at least one of its spellings. Every checkable vector's
handler must equal one of them (*"handler name mismatch at vector N"*). If one to
[`_MIN_CONFIRMED_HANDLERS`](../../reference/thresholds.md#idt-descr-confirmed-handlers) − 1
vectors are checkable, the check refuses the page (*"too few handlers confirmable by name"*). With
no checkable vector, as on a `CONFIG_KALLSYMS=n` kernel, the route skips the check.

**Why these vectors.** Their handler names change rarely, and the recipe lists every spelling that
a release has used. The kernel installs them as
[`asm_exc_divide_error`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L85),
[`asm_exc_int3`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L65),
[`asm_exc_general_protection`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L94)
and [`asm_exc_page_fault`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L246).
The bare names are the pre-5.8 spellings, and the `xen_` names are the Xen PV trampolines. Before
5.8, a KVM guest whose host offers
[`KVM_FEATURE_ASYNC_PF`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/kernel/kvm.c#L635)
replaces the #PF gate with
[`async_page_fault`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/kernel/kvm.c#L597).
The floor of two is a heuristic, not calibrated. A floor of one lets a coincidental name match
confirm a wrong table; a higher floor refuses a kernel that names few handlers.

**Pinned by.**
[`test_matching_handler_names_confirm`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L277)
through
[`test_unknown_naming_scheme_skips_confirmation`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L299).

### Keeping only the alias

**What is read.** Whether each surviving descriptor's target lies inside the kernel-image window.

**The check**
([`_select`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py#L222)).
Only survivors whose target lies *outside* the image count. None: the route is silent (*"N
descriptor(s) point directly into the image and none through the read-only alias"*). Alias
survivors that reach two or more table addresses: silent (*"ambiguous: alias descriptors reach
tables …"*). Otherwise the one table's image address is the answer.

**Why.** At boot
[`idt_map_in_cea`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L268) maps the
table read-only at
[`CPU_ENTRY_AREA_RO_IDT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L278)
and points `idt_descr.address` there. On 3.10 to 4.14 the alias was the fixmap slot
[`FIX_RO_IDT`](https://elixir.bootlin.com/linux/v4.14/source/arch/x86/kernel/traps.c#L940). The
byte copies, such as
[`debug_idt_table`](https://elixir.bootlin.com/linux/v4.14/source/arch/x86/kernel/idt.c#L177) with
its [`debug_idt_descr`](https://elixir.bootlin.com/linux/v4.14/source/arch/x86/kernel/idt.c#L197),
pass the gate-table validator just as well. The kernel never re-points their descriptors, so they
point straight into the image. So the alias, and only the alias, names the live table.

Some kernels map no alias, and there the descriptor route is silent. Kernels before 3.10 have none.
From 3.10 to v5.7, `trap_init` maps the alias on every kernel
([`CPU_ENTRY_AREA_RO_IDT`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/kernel/traps.c#L977)).
From v5.8 only
[`idt_setup_apic_and_irq_gates`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L284)
calls [`idt_map_in_cea`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L308).
A Xen PV guest never runs it
([`xen_init_IRQ`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/xen/irq.c#L58)), and from
v6.9 neither does a kernel that runs FRED
([`X86_FEATURE_FRED`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/irqinit.c#L100)).
On those kernels only the carve can answer.

**Pinned by.**
[`test_debug_decoy_loses_to_alias_descriptor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L152),
[`test_direct_descriptor_alone_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L158)
and
[`test_two_alias_descriptors_to_distinct_tables_refuse`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L165).

### The page carve

**What is read.** Every page-aligned 4 KiB frame inside the dump's physical ranges
([`carve`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L359)).
The carve reads only gate 0 (16 bytes) first, and the full page only when gate 0 passes.

**The check.** Gate 0 must be populated, well-formed and point into the text window
([`_prefix_ok`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L428)),
because a real IDT always fills #DE. The page must then pass the gate-table validator above. Each
passing page scores `0.6 + 0.4 × valid_gates / 256`, halved when the architecture rejects the
[slide](../../reference/glossary.md#slide) the lowest handler implies. A page replaces the best only with a strictly higher score, and the sweep
stops at the first page scoring 1.0.

The step then adds the [image delta](../../reference/glossary.md#image-delta) to the page's
physical address. The translator must map that address back to the same physical address
([`_recover_hardware_anchor_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py#L90)).
The code calls this a regime-membership test, not a second reading. It fails when the address is
not a kernel-image address, or when the translator walks there and the walk maps it elsewhere
([comparing translations](../../how-it-works/address-frames.md#comparing-translations)). When the
round trip fails, the carve is silent with *"the table carved at physical … reads as …"*. The step
never uses the slide bound that the carve also reports for this.

**Why.** The carve needs no symbol. On a `CONFIG_KALLSYMS=n` kernel the descriptor route runs too,
but without the name check. Either answer becomes `idt_table` only inside the synthesis, and the
no-BTF leg runs no synthesis. The carve runs on demand only when the descriptor route is silent,
because it sweeps the whole dump. A carve already made earlier in the run (for KASLR) is still
compared. The score weights are heuristics, not calibrated; they only rank pages that already
passed the gate-table validator.

**Pinned by.**
[`test_x86_carves_idt_and_recovers_text_base`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_hardware_anchors.py#L129),
[`test_x86_declines_on_noise`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_hardware_anchors.py#L195)
and
[`TestHardwareAnchorTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L286).

### Reconciling the two routes

**The check**
([`_reconcile_table_routes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py#L190)).
Both answer and agree: published. Both answer and differ: refused with *"two independent routes
that disagree publish neither"*. One answers: it stands. Neither: the step reports both silences.
The answer then passes the [residency gate](../../reference/glossary.md#residency-gate)
([`adopt_static_global`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L187))
and is [de-shifted](../../reference/glossary.md#de-shift).

**Pinned by.**
[`TestRecoverHardwareTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L830)
and
[`TestReconcileTableRoutes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L856).

## Why the answer is unique

The descriptor route and the carve are independent. One follows the kernel's own `lidt` operand,
the other judges every page by gate geometry. The byte copies of the table pass the geometry check
just as well, so the geometry alone cannot tell them apart. What separates them is the alias: the
kernel re-points only `idt_descr` at the read-only alias. Every copy's descriptor points straight
at its own table inside the image. When the two routes both answer and
disagree, one of them landed on a copy, and Pakunoda publishes neither.

Neither route needs [corroboration](../../reference/glossary.md#corroboration), by design,
because either route can be silent on a given dump. The descriptor route needs a data window, a
walker and an alias, and the carve can find no page. So a lone answer stands, and two answers must
agree. The carve result does pass a round trip. The page's physical address plus the image delta
must translate back to the same physical address. That stops a physical offset reaching the profile
as a virtual address.

### When it declines

- The scan found no candidate: *"no descriptor survived (no descriptor in window)"*.
- No descriptor survived, with the counted reasons (*"target not page-aligned"*, *"target
  untranslatable"*, *"page is not a gate table"*, *"page not in the kernel image"*, *"handler name
  mismatch at vector …"*, *"too few handlers confirmable by name"*).
- Only direct descriptors survived: *"… point directly into the image and none through the
  read-only alias; a direct table may be a debug/trace copy"*.
- Alias descriptors reach several tables: *"ambiguous: alias descriptors reach tables …"*.
- No data window: *"no linearly mapped data window was established to scan for the descriptor
  pointer"*.
- The carve never ran or validated nothing: *"no CPU-mandated table was carved from this dump …"*.
  On aarch64 the carve finds the exception vectors instead: *"the carve produced …, whose table is
  not 'idt_table'"*.
- The carved page fails the round trip: *"the table carved at physical … reads as … under the
  kernel-image delta, and translating that back gives …"*.
- The routes disagree: *"two independent routes that disagree publish neither"*.
- The answer fails the residency gate: *"it read as …, which is outside the kernel-image window
  […]"*. When the architecture cannot place the image, the reason is *"… the architecture declines
  to place the kernel image at this address width …"*.

The step files each one as *"'idt_table' was not recovered from hardware geometry: … -- …"*. See
[regimes](../../how-it-works/regimes.md) and [page tables](../../how-it-works/page-tables.md) for
the walker, and the [symbol index](index.md) for the other recovered names.

## Source and tests

- [`symbol_synthesis/hardware.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py)
- [`recovery/idt_descr.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py)
- [`recovery/hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py)
- [`test_idt_descr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py)
- [`test_hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_hardware_anchors.py)
- [`test_data_symbols_carved_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py)
