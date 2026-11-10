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

The x86-64 Interrupt Descriptor Table: 256 gate descriptors that tell the CPU where each
exception and interrupt handler lives. Volatility 3's `linux.check_idt` requires it
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `static gate_desc idt_table[IDT_ENTRIES]` defined in [`idt_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L173) |
| Used when | kallsyms does not name it: it is a `.bss` object, so a `CONFIG_KALLSYMS_ALL=n` table drops it, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | x86_64 only. aarch64 has no IDT; its vector table is carved, but it is not `idt_table` |
| Kernel versions | every release; the descriptor alias sits in the fixmap on 3.10 to 4.14 and in the CPU entry area from 4.15 (module docstring) |
| Pakunoda function | `hardware.HardwareTablesStep`, `idt_descr.recover_idt_table_via_descr`, `hardware_anchors.carve_hardware_anchors` |

## What it is in the kernel

[`idt_table`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/idt.c#L173) is an
array of [`IDT_ENTRIES`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L222)
(256) [`gate_desc`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L145),
a typedef of [`struct gate_struct`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L134).
Each 16-byte gate splits the handler address across
[`offset_low`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L135),
[`offset_middle`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L138)
and [`offset_high`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L140),
and carries a code [`segment`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L136)
selector, type and present bits in
[`struct idt_bits`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L119),
and a [`reserved`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/desc_defs.h#L141)
dword. The table is page-aligned and exactly one 4 KiB page.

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

`HardwareTablesStep` runs after the page-table walker is built, because the alias in the CPU
entry area is reachable only by a walk.

1. **Descriptor route.** In the kernel's linear data window, search 2-byte-aligned positions for
   the limit `0x0fff` followed by a kernel virtual address. Each hit is a candidate `desc_ptr`.
2. **Validate the target.** The target must be page-aligned and translate through the page
   tables. The page there must pass the gate-table validator. Its physical address must map back,
   under the image delta, to a page-aligned address inside the kernel image.
3. **Confirm handlers by name.** When the symbol table names exception entry points, vectors 0, 3,
   13 and 14 must hold one of their known spellings (`asm_exc_divide_error` or `divide_error`, and
   so on). At least two such vectors must confirm.
4. **Keep only the alias.** A descriptor that points straight into the kernel image is a debug or
   trace copy, or a stale initialiser. Only descriptors whose target lies *outside* the image, the
   read-only alias, can name `idt_table`, and they must all reach one table.
5. **Page carve, when needed.** If the descriptor route is silent, the hardware-anchor carve is
   asked for. It visits every page-aligned frame of the dump and keeps the page that validates
   best as a gate table. A carve result the run already holds is compared even when the descriptor
   route answered.
6. **Reconcile.** Two answers must agree. One answer stands alone. The result must also lie in the
   kernel image window before it is published.

The gate-table validator is shared by both routes. Every populated gate must carry selector
[`__KERNEL_CS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/segment.h#L213)
(`0x10`), one of the attributes `0x8E`, `0x8F`, `0xEE`, `0xEF`, a zero reserved dword, and a
handler inside kernel text. At least 32 gates must be populated. A single malformed populated
gate rejects the whole page.

```mermaid
flowchart TD
    A[desc_ptr hits: limit 0xfff + kernel VA] --> B{target translates to a valid gate page in the image?}
    B -->|no| N[rejected]
    B -->|yes| C{recipe handlers confirm by name?}
    C -->|no| N
    C -->|yes| D{target is the alias outside the image?}
    D -->|no| N
    D -->|yes| E{one table among alias descriptors?}
    E -->|yes| F[descriptor answer]
    E -->|no| G[descriptor silent]
    N -->|no survivor| G
    G --> H[carve every page by gate geometry]
    F --> I{carve, if held, agrees?}
    H --> I
    I -->|yes or lone answer| R[idt_table VA]
    I -->|disagree| Y[refused]
```

## Why the answer is unique

The descriptor route and the carve are independent. One follows the kernel's own `lidt` operand,
the other judges every page by gate geometry. The byte copies of the table pass the geometry check
just as well, so the geometry alone cannot tell them apart. What separates them is the alias: the
kernel re-points only `idt_descr` at the read-only CPU entry area mapping, while every copy's
descriptor points straight at its own table inside the image. When the two routes both answer and
disagree, one of them landed on a copy, and Pakunoda publishes neither.

The carve's answer is not corroborated by a second source, by design. A `CONFIG_KALLSYMS=n` kernel
has no second source, and a corroboration gate would refuse the symbol in exactly the regime the
carve exists for. What the carve result does pass is a round trip: the page's physical address
plus the image delta must translate back to the same physical address. That stops a physical
offset reaching the profile as a virtual address.

### When it declines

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

Each is filed as *"'idt_table' was not recovered from hardware geometry: … -- …"*. See
[regimes](../../how-it-works/regimes.md) and [page tables](../../how-it-works/page-tables.md) for
the walker, and the [symbol index](index.md) for the other recovered names.

## Source and tests

- [`symbol_synthesis/hardware.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/hardware.py)
- [`recovery/idt_descr.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/idt_descr.py)
- [`recovery/hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/hardware_anchors.py)
- [`test_idt_descr.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_idt_descr.py)
- [`test_hardware_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_hardware_anchors.py)
- [`test_data_symbols_carved_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py)
