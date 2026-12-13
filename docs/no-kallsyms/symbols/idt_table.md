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

The x86_64 Interrupt Descriptor Table (IDT) contains 256 gate descriptors. Each populated gate
gives the CPU the address of an exception or interrupt handler. Volatility 3 needs `idt_table`
for `linux.check_idt` (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static gate_desc idt_table[IDT_ENTRIES]` defined in [`idt_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L173) |
| Used when | [kallsyms](../../reference/glossary.md#kallsyms) omits `idt_table`. The object lies in `.bss`, so a table built with [`CONFIG_KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all) excludes it. With `CONFIG_KALLSYMS=n`, there is no table. |
| Architectures | x86_64 only. On aarch64, the carve locates the exception vector table. This architecture has no IDT. |
| Kernel versions | All releases. From v3.10 to v4.14, the read-only alias lies in the fixmap. From v4.15 onwards, it lies in the CPU entry area. Without an alias, as before v3.10, only the page carve can locate the table (see the module docstring). |
| Pakunoda function | `hardware.HardwareTablesStep`, `idt_descr.recover_idt_table_via_descr`, `hardware_anchors.carve_hardware_anchors` |

## What it is in the kernel

The array
[`idt_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L173) contains
256 entries
([`IDT_ENTRIES`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L222))
of type
[`gate_desc`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L145),
a typedef for
[`struct gate_struct`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L134).
Each gate occupies 16 bytes. Three fields,
[`offset_low`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L135),
[`offset_middle`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L138)
and
[`offset_high`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L140),
hold the handler address. The remaining fields include the code
[`segment`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L136)
selector, the type and present bits in
[`struct idt_bits`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L119)
and a
[`reserved`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L141)
double word.

The array occupies 4 KiB, the size of one page. Up to and including v3.10, the x86_64
declaration of
[`idt_table`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/kernel/head_64.S#L517) in
`.bss` specified only cache-line alignment. Whether the table started on a page boundary
depended on the linker. Since v3.11, the declaration of
[`idt_table`](https://elixir.bootlin.com/linux/v3.11/source/arch/x86/kernel/traps.c#L77) has
required page alignment.

The `lidt` instruction loads the table limit and base address from a packed
[`struct desc_ptr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L164).
The kernel stores this operand in
[`idt_descr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L175). Its
`u16 size` field gives the table size minus one. The field `unsigned long address` follows
immediately.

At boot,
[`idt_map_in_cea`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L268)
maps the table read-only in the CPU entry area and sets `idt_descr.address` to the address of
this alias,
[`CPU_ENTRY_AREA_RO_IDT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L278).
Older kernels also kept copies of the table, e.g.
[`debug_idt_table`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/kernel/idt.c#L178). In
v5.8, the kernel removed this copy and declared `idt_table` as `static`. In v5.7,
[`idt_table`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/kernel/idt.c#L169) still had
global linkage.

## How Pakunoda finds it

To reach the alias in the CPU entry area, Pakunoda must walk the page tables. Thus,
`HardwareTablesStep` runs after Pakunoda sets up the walker.

1. **Find descriptor pointers.** Search the
   [data window](../../reference/glossary.md#data-window) for the limit `0x0fff` at even
   addresses. If a kernel virtual address follows the limit, the pair is a candidate `desc_ptr`.
2. **Validate the target.** The target must start on a page boundary and the page-table walk
   must succeed. Check the gates on this page. Adding the
   [image delta](../../reference/glossary.md#image-delta) to its physical address must give a
   page-aligned address in the kernel image.
3. **Compare the handler addresses.** For vectors 0, 3, 13 and 14, look up the known entry
   points, e.g. `asm_exc_divide_error` or `divide_error` for vector 0. If the symbol table names
   any of them, at least two vectors must be verifiable and every verifiable handler must match.
4. **Select the alias.** A descriptor that points directly into the image can refer to a debug
   or trace copy. Even the live `idt_descr` points there on a kernel without an alias. Keep only
   the descriptors whose targets lie *outside* the image. All these aliases must resolve to the
   same table.
5. **Carve pages if necessary.** If the descriptor scan gives no address, request the
   [hardware-anchor](../../reference/glossary.md#hardware-anchor) carve. It examines
   page-aligned frames in the dump and retains the page with the highest score. The scan stops
   at the first page with a score of 1.0, i.e. 256 valid gates and a text base that the
   architecture accepts. If an earlier step already carved a table, Pakunoda compares that
   result even when the descriptor scan succeeds.
6. **Compare the results.** One address suffices. If both methods give an address, they must
   agree. Before publication, the address must also lie in the
   [kernel-image window](../../reference/glossary.md#kernel-image-window).

Both methods use the same gate checks. At least 32 gates must be present. Each of these gates
must contain the selector
[`__KERNEL_CS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L213)
(`0x10`), an attribute byte of `0x8E`, `0x8F`, `0xEE` or `0xEF` and a zero in the reserved
double word. The handler address must lie in kernel text. One malformed populated gate
invalidates the entire page.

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

The function
[`recover_idt_table_via_descr`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py#L83)
follows the descriptor pointer. The x86_64 implementation in
[`hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L396)
examines the pages of the dump.

The `hardware` [demand gate](../../reference/glossary.md#demand-gate) controls the descriptor
scan and the on-demand carve (see
[`_seeks_hardware_tables`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L235)).
Pakunoda requests these operations if it still needs `idt_table`. Either
`PakunodaConfig.verify_data_symbol_recovery` or `--force-recovery hardware` lifts this
restriction. The step always uses an available result from an earlier carve, e.g. for
[KASLR](../../reference/glossary.md#kaslr). The constants link to their entries in
[Thresholds](../../reference/thresholds.md).

![The figure splits one 16-byte IDT gate into offset_low, segment, ist, attr, offset_middle, offset_high and reserved. It reassembles the handler from the three offset fields and lists the four checks that every populated gate must pass. Below, the 10-byte idt_descr holds the limit 0x0fff and the address of the read-only alias, which a page walk resolves to the page of idt_table.](../../assets/diagrams/idt-gate-descriptor.svg)

### Scanning the data window for `idt_descr`

**What is read.** The `lidt` operand
[`idt_descr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L175) is a
packed
[`struct desc_ptr`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L164).
The 16-bit
[`size`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L165)
field contains
[`IDT_TABLE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L176)
minus one. An 8-byte
[`address`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L166)
follows it.

Pakunoda reads the [data window](../../reference/glossary.md#data-window) in chunks of
[1 MiB](../../reference/thresholds.md#window-chunk). Each read extends up to 9 bytes into the
next chunk, one byte less than the size of the descriptor. Thus, the earlier read includes any
descriptor that starts in its chunk and crosses the boundary. The scan counts each descriptor
once.

**The check.** The function
[`_descriptors_in_chunk`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py#L138)
searches for `0x0fff` in the architecture's byte order (`ff 0f`). The first byte must be at an
even address, and the next 8 bytes after the limit must form a kernel virtual address. Without a
data window, the method reports *"no linearly mapped data window was established to scan for the
descriptor pointer"*.

**Why these values.** With 256 gates
([`IDT_ENTRIES`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L222))
of 16 bytes each, the table occupies 4096 bytes. The CPU uses the offset of the last byte as the
limit, i.e. 4096 − 1. The packed structure has no padding between `size` and `address`, but the
compiler guarantees only byte alignment.

The scan assumes that `idt_descr` starts at an even address. If it starts at an odd address,
this method misses it and Pakunoda can still try the page carve.

**Pinned by.**
[`test_odd_address_descriptor_is_not_scanned`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L220),
[`test_wrong_limit_is_not_a_descriptor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L229)
and
[`test_descriptor_straddling_chunk_boundary_found_once`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L251).

### Validating the target page: the gate fingerprint

**What is read.** After translating the target address through the page tables, Pakunoda reads
4096 bytes and interprets them as 256 gates. Each
[`struct gate_struct`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L134)
starts with
[`offset_low`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L135)
in bytes 0–1 and
[`segment`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L136)
in bytes 2–3. The next two bytes hold
[`struct idt_bits`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L119).
Byte 4 contains `ist`. Byte 5 contains `type`, `dpl` and the present bit `p`.

The remaining fields are
[`offset_middle`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L138)
(bytes 6–7),
[`offset_high`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L140)
(bytes 8–11) and
[`reserved`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L141)
(bytes 12–15). In v3.10,
[`struct gate_struct64`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/include/asm/desc_defs.h#L51)
had the same layout. The last double word was called
[`zero1`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/include/asm/desc_defs.h#L57).

**The check.** The function
[`_read_gate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L485)
treats a gate as empty if bit 7 of byte 5 is clear. For a populated gate, it requires
`segment == 0x0010`, an attribute byte in `{0x8E, 0x8F, 0xEE, 0xEF}` and `reserved == 0`.

As in the kernel's
[`gate_offset`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L148),
the handler address is `offset_low | offset_middle << 16 | offset_high << 32`. The function
[`validate_gate_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L449)
checks that this address lies in the inclusive x86_64 text window from
[`0xffffffff80000000`](../../reference/thresholds.md#x86-64-text-window-low) to
[`0xffffffffc0000000`](../../reference/thresholds.md#x86-64-text-window-high). It rejects the
page if any populated gate is malformed or if fewer than 32 gates
([`_X86_MIN_VALID_GATES`](../../reference/thresholds.md#idt-min-valid-gates)) are present.

Before reading the page,
[`_resolve`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py#L164)
checks the target for page alignment and translates it. Once the gates pass validation, the
function adds the image delta to the physical address. The resulting address must lie in the
kernel image, start on a page boundary and translate back to the same physical address. The
handler names are checked last. Pakunoda counts the failures for each reason.

**Why these values.** The selector
[`__KERNEL_CS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L213)
is eight times the index
[`GDT_ENTRY_KERNEL_CS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L170).
With an index of 2, the selector is `0x10`. The expression `p << 7 | dpl << 5 | type` gives byte
5. Linux on x86_64 installs
[`GATE_INTERRUPT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L91)
gates (`0xE`) with DPL 0
([`INTG`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L33)) or DPL 3
([`SYSG`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L37)). The
resulting attribute bytes are `0x8E` and `0xEE`, respectively. For example, `int3` has DPL 3
([`asm_exc_int3`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L65)). The
kernel already used these two values in v3.10
([`GATE_INTERRUPT`](https://elixir.bootlin.com/linux/v3.10/source/arch/x86/include/asm/desc.h#L375)).

The validator also accepts `0x8F` and `0xEF` for
[`GATE_TRAP`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L92)
(`0xF`), although the x86_64 kernel does not install these gates in `idt_table`. Long mode has
no task gates.

The minimum of 32 populated gates is a heuristic. We have no calibration for this value. A
higher minimum can exclude a damaged IDT with fewer present gates. A lower one can admit a page
in which only the first few entries resemble gates.

A native kernel that uses the conventional IDT fills all 256 vectors. First,
[`idt_setup_early_handler`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L320)
sets up vectors 0 to 31. Then
[`idt_setup_apic_and_irq_gates`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L284)
installs the remaining gates.

A Xen PV (paravirtualised) guest skips the second call (see
[`xen_init_IRQ`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/xen/irq.c#L58)). From
v6.9 onwards, a kernel that uses Flexible Return and Event Delivery (FRED) also skips it
([`X86_FEATURE_FRED`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/irqinit.c#L100)).
In both cases, almost all vectors from 32 to 255 remain empty. Xen PV guests have called
[`idt_setup_early_handler`](https://elixir.bootlin.com/linux/v4.15/source/arch/x86/xen/enlighten_pv.c#L1289)
only since v4.15. On earlier releases, their tables fall below the minimum of 32 gates.

**Worked example.** Suppose gate 14 at byte offset `14 × 16 = 0xe0` contains
`10 0a 10 00 00 8e 00 82 ff ff ff ff 00 00 00 00`. Its selector is `0x0010`. The attribute
`0x8e` identifies a present interrupt gate with DPL 0, and the reserved field is zero. Combining
the three offsets gives `0x0a10 | 0x8200 << 16 | 0xffffffff << 32 = 0xffffffff82000a10`. This
address lies in the text window.

**Pinned by.** See
[`test_x86_rejects_bad_selector`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_hardware_anchors.py#L208),
the subsequent tests for the attribute byte, the reserved double word and a handler outside
kernel text, and
[`test_validate_gate_table_decodes_every_vector`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L344).

### Confirming handlers by name

**What is read.** Pakunoda compares the handler addresses for four vectors on the validated page
with the runtime addresses of the corresponding symbols. The function
[`_idt_handler_names`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py#L281)
looks up only the following exception entry points. It never looks up `idt_table` itself.

| Vector | Names accepted |
|---|---|
| 0 (#DE) | `asm_exc_divide_error`, `divide_error` |
| 3 (#BP) | `asm_exc_int3`, `int3`, `xen_asm_exc_int3`, `xen_int3` |
| 13 (#GP) | `asm_exc_general_protection`, `general_protection`, `xen_asm_exc_general_protection`, `xen_general_protection` |
| 14 (#PF) | `asm_exc_page_fault`, `page_fault`, `async_page_fault`, `xen_asm_exc_page_fault`, `xen_page_fault` |

**The check.** A vector is verifiable if the table contains at least one of its listed names.
For each such vector,
[`_handler_mismatch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py#L190)
requires the handler address to match the address of one of these symbols. A missing or
different handler gives *"handler name mismatch at vector N"*.

If no vector is verifiable, as can occur with `CONFIG_KALLSYMS=n`, Pakunoda skips this check.
Otherwise, at least two vectors
([`_MIN_CONFIRMED_HANDLERS`](../../reference/thresholds.md#idt-descr-confirmed-handlers)) must
match. A single match with no other verifiable vector gives *"too few handlers confirmable by
name"*.

**Why these vectors.** The handler names rarely change. Linux installs
[`asm_exc_divide_error`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L85),
[`asm_exc_int3`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L65),
[`asm_exc_general_protection`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L94)
and
[`asm_exc_page_fault`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L246).
The table above also lists the names used before v5.8 and the `xen_` names of the Xen PV
trampolines. On kernels before v5.8, a KVM guest replaced the #PF handler with
[`async_page_fault`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/kernel/kvm.c#L597) if
its host offered
[`KVM_FEATURE_ASYNC_PF`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/kernel/kvm.c#L635).

The minimum of two matches is a heuristic for which we have no calibration. A single name can
match by chance, whereas a higher minimum would exclude kernels that expose few handler names.

**Pinned by.**
[`test_matching_handler_names_confirm`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L277)
through
[`test_unknown_naming_scheme_skips_confirmation`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L299).

### Keeping only the alias

**What is read.** For each descriptor that passes the checks, Pakunoda determines whether its
target lies inside the kernel-image window.

**The check.** The function
[`_select`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py#L222)
considers only descriptors whose targets lie *outside* the image. If all valid descriptors point
into the image, the result is *"N descriptor(s) point directly into the image and none through
the read-only alias"*. If the aliases resolve to different tables, the function reports
*"ambiguous: alias descriptors reach tables …"*. Otherwise, it returns the image address of the
one table that the aliases identify.

**Why.** During boot,
[`idt_map_in_cea`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L268)
maps the table read-only at
[`CPU_ENTRY_AREA_RO_IDT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L278)
and stores this address in `idt_descr.address`. From v3.10 to v4.14, the kernel used the fixmap
slot [`FIX_RO_IDT`](https://elixir.bootlin.com/linux/v4.14/source/arch/x86/kernel/traps.c#L940)
for this purpose.

A copy such as
[`debug_idt_table`](https://elixir.bootlin.com/linux/v4.14/source/arch/x86/kernel/idt.c#L177)
can pass the same gate checks as the live table. Its descriptor
[`debug_idt_descr`](https://elixir.bootlin.com/linux/v4.14/source/arch/x86/kernel/idt.c#L197)
continues to point directly into the image. Only the live table's descriptor refers to the
read-only alias.

Without an alias, this method cannot locate the table. Kernels before v3.10 had no alias. From
v3.10 to v5.7, `trap_init` set up the mapping on all kernels (see
[`CPU_ENTRY_AREA_RO_IDT`](https://elixir.bootlin.com/linux/v5.7/source/arch/x86/kernel/traps.c#L977)).

From v5.8 onwards, only
[`idt_setup_apic_and_irq_gates`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L284)
calls
[`idt_map_in_cea`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L308).
Xen PV guests skip this step
([`xen_init_IRQ`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/xen/irq.c#L58)), as do
kernels that use FRED from v6.9 onwards
([`X86_FEATURE_FRED`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/irqinit.c#L100)).
In these cases, only the page carve can return an address.

**Pinned by.**
[`test_debug_decoy_loses_to_alias_descriptor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L152),
[`test_direct_descriptor_alone_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L158)
and
[`test_two_alias_descriptors_to_distinct_tables_refuse`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py#L165).

### The page carve

**What is read.** The function
[`carve`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L359)
examines page-aligned 4 KiB frames that lie entirely within a physical range of the dump. It
reads the first 16 bytes of each frame. Only if gate 0 passes the initial check does the
function read the entire page.

**The check.** A real IDT has a handler for vector 0 (#DE). Thus,
[`_prefix_ok`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py#L428)
requires a valid, populated gate 0 with a handler in the text window. The full page must then
pass the same gate checks as in the descriptor scan.

Each valid page receives a score of `0.6 + 0.4 × valid_gates / 256`. If the architecture rejects
the [slide](../../reference/glossary.md#slide) inferred from the lowest handler address,
Pakunoda halves this score. A page replaces the current candidate only if its score is higher.
The first score of 1.0 ends the scan.

The function
[`_recover_hardware_anchor_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py#L90)
adds the [image delta](../../reference/glossary.md#image-delta) to the physical address of the
selected page and masks the result as a kernel pointer. The translator must map this address
back to the original physical address. This round trip tests whether the address belongs to the
expected mapping. It supplies no independent measurement.

An address outside the kernel-image mapping or a page-table walk to a different physical page
can fail the test (see
[comparing translations](../../how-it-works/address-frames.md#comparing-translations)). In this
case, the method reports *"the table carved at physical … reads as …"*. The upper bound on the
slide that the carve also returns plays no part in this conversion.

**Why.** The carve requires no symbols. With `CONFIG_KALLSYMS=n`, the descriptor scan can also
run, although it usually has no handler names to check. Only symbol synthesis turns either
result into `idt_table`, and the no-BTF leg skips synthesis.

A page scan can cover the entire dump. Thus, Pakunoda requests one only when the descriptor scan
gives no address. If an earlier step already scanned the dump, e.g. for KASLR, Pakunoda compares
the available result. The weights in the score are uncalibrated heuristics. They rank only pages
that have passed the gate checks.

**Pinned by.**
[`test_x86_carves_idt_and_recovers_text_base`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_hardware_anchors.py#L129),
[`test_x86_declines_on_noise`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_hardware_anchors.py#L195)
and
[`TestHardwareAnchorTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L286).

### Reconciling the two routes

**The check.** The function
[`_reconcile_table_routes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py#L190)
accepts a single address or two identical addresses. If the results differ, it reports *"two
independent routes that disagree publish neither"*. If neither method returns an address, the
report gives both reasons. A candidate must pass the
[residency gate](../../reference/glossary.md#residency-gate) in
[`adopt_static_global`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L187)
before its address is [de-shifted](../../reference/glossary.md#de-shift).

**Pinned by.**
[`TestRecoverHardwareTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L830)
and
[`TestReconcileTableRoutes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L856).

## Why the answer is unique

The two methods examine different evidence. One follows the kernel's `lidt` operand. The other
checks the layout of the gates on each page. A copy can have the same layout as the live table.
Only `idt_descr` refers to the read-only alias, whereas each copy's descriptor points directly
to its table in the kernel image. A disagreement can therefore indicate that one method found a
copy. Pakunoda then publishes neither address.

Neither method requires [corroboration](../../reference/glossary.md#corroboration). The
descriptor scan needs a data window, a page-table walker and an alias. The page carve can fail
to find a valid frame. Thus, a single result suffices, but two results must agree.

Even a single result from the carve must pass the round trip. After adding the image delta, the
resulting virtual address must translate back to the original physical address. This check
prevents Pakunoda from writing a physical offset to the profile as a virtual address.

### When it declines

- If the scan finds no descriptor, it reports *"no descriptor survived (no descriptor in
  window)"*.
- If all descriptors fail, the report gives the count for each reason. The possible reasons are
  *"target not page-aligned"*, *"target untranslatable"*, *"page is not a gate table"*, *"page
  not in the kernel image"*, *"handler name mismatch at vector …"* and *"too few handlers
  confirmable by name"*.
- If only direct descriptors remain, the message reads *"… point directly into the image and
  none through the read-only alias; a direct table may be a debug/trace copy"*.
- Aliases that resolve to several tables give *"ambiguous: alias descriptors reach tables …"*.
- A missing data window gives *"no linearly mapped data window was established to scan for the
  descriptor pointer"*.
- The message *"no CPU-mandated table was carved from this dump …"* can mean that the scan never
  ran or that no page passed the checks. On aarch64, the carve locates the exception vectors and
  reports *"the carve produced …, whose table is not 'idt_table'"*.
- A failed round trip gives *"the table carved at physical … reads as … under the kernel-image
  delta, and translating that back gives …"*.
- If the methods disagree, the report states *"two independent routes that disagree publish
  neither"*.
- An address outside the image fails the residency check with *"it read as …, which is outside
  the kernel-image window […]"*. If the architecture cannot locate the image, the reason is *"…
  the architecture declines to place the kernel image at this address width …"*.

The step records each failure in the form *"'idt_table' was not recovered from hardware
geometry: … -- …"*. See [regimes](../../how-it-works/regimes.md) for the conditions under which
it runs and [page tables](../../how-it-works/page-tables.md) for the walker. The
[symbol index](index.md) lists the other symbols.

## Source and tests

- [`symbol_synthesis/hardware.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py)
- [`recovery/idt_descr.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py)
- [`recovery/hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py)
- [`test_idt_descr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py)
- [`test_hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_hardware_anchors.py)
- [`test_data_symbols_carved_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py)
