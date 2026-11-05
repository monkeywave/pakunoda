# Page tables

How Pakunoda finds the kernel page-table root, proves it, and walks it.

Most kernel pointers can be translated without a page table. An address inside the kernel image
is the image delta away from its physical copy ([KASLR](kaslr.md)), and a direct-map address is a
fixed distance from physical address 0. Everything else (vmalloc, module space, per-CPU areas on
some kernels) is mapped only by the page tables. To follow those pointers, Pakunoda walks the
tables the way the MMU does.

## A virtual address is a list of indexes

The MMU splits a virtual address into fixed-width index fields. Each field selects one
descriptor in one table. The descriptor holds the physical address of the next table. The last
descriptor, the leaf, holds the physical address of the page. The low bits are the offset inside
that page.

![A 48-bit virtual address split into four 9-bit indexes and a 12-bit offset, walking PGD, PUD, PMD and PTE tables to a 4 KiB page](../assets/diagrams/page-walk.svg)

On x86_64 with four levels each index is 9 bits wide, because a 4 KiB table holds 512 eight-byte
descriptors ([`PTRS_PER_PTE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L97)).
The shifts are 12, 21 ([`PMD_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L91)),
30 ([`PUD_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L84))
and 39 ([`PGDIR_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L75)).
A walk can stop early: a PUD or PMD entry with the `PS` bit set is itself a leaf, and maps a
1 GiB or 2 MiB page.

## One format, described as data

Pakunoda's walker is generic. It knows nothing about any architecture. Each architecture hands
it a [`PagingFormat`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/pagetable.py),
a frozen record with these fields:

| Field | Meaning |
|---|---|
| `levels` | number of table levels |
| `page_shift` | width of the page offset (12 for 4 KiB pages) |
| `index_bits` | width of every index field |
| `descriptor_size` | 4 or 8 bytes |
| `pa_mask` | bits of a descriptor that hold the next physical address |
| `leaf_flag_mask`, `leaf_when_set` | how a block or large-page leaf is recognised above the last level |
| `leaf_required_bits` | bits a last-level descriptor must carry |
| `nx_leaf_mask`, `nx_table_mask` | the no-execute bits, when the format states them |

The virtual-address width follows from the record: `va_bits = page_shift + index_bits * levels`.
The record rejects shapes it cannot read: a descriptor that is not 4 or 8 bytes, or a `pa_mask`
with bits below the page shift.

`PageTableWalker.walk(va)` starts at the root, reads one descriptor per level, and stops at the
first leaf. A clear valid bit ends the walk. Every failure returns `None`, so a caller cannot
mistake an unmapped address for physical address 0.

## The formats Pakunoda models

| Architecture | Levels | Index bits | Descriptor | VA width | Notes |
|---|---|---|---|---|---|
| x86_64 | 4 | 9 | 8 bytes | 48 | `PS` (bit 7) marks a 2 MiB or 1 GiB leaf; NX is bit 63 |
| x86_64 LA57 | 5 | 9 | 8 bytes | 57 | adds the P4D level ([`P4D_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L62)) |
| aarch64, 4 KiB granule | 4 or 3 | 9 | 8 bytes | 48 or 39 | a block descriptor has bit 1 clear; PXN is bit 53 |
| x86_32, non-PAE | 2 | 10 | 4 bytes | 32 | `PS` marks a 4 MiB leaf; no NX bit |

On x86_64 the depth is chosen at boot. LA57 is a CPU feature the kernel turns on when
[`X86_5LEVEL`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L1506) is built in
and the CPU has it, which is why the kernel keeps
[`pgdir_shift`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64_types.h#L44)
as a variable. The only statement of the depth in memory is vmcoreinfo's
`NUMBER(`[`pgtable_l5_enabled`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L14)`)`
([vmcoreinfo](vmcoreinfo.md)). Volatility 3 has no five-level
layer, so Pakunoda warns when it finds an LA57 image.

On aarch64 the shift of each level is a formula of the granule,
[`ARM64_HW_PGTABLE_LEVEL_SHIFT`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable-hwdef.h#L41).
Pakunoda models only the 4 KiB granule. The 16 KiB and 64 KiB granules return no format, and
the code states the granule dimension as unmodelled. The width comes from `NUMBER(VA_BITS)`.

On 32-bit x86 without PAE the split is 10/10/12: 1024 four-byte entries per table
([`PTRS_PER_PGD`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable-2level_types.h#L30)).

### Why PAE declines

PAE keeps 32-bit virtual addresses but changes the split to 2/9/9/12 with 8-byte descriptors.
The top level is a four-entry PDPT
([`PTRS_PER_PGD`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable-3level_types.h#L38)).
`PagingFormat` carries one `index_bits` for every level, and `12 + 3n = 32` has no integer
solution. No uniform-stride format even approximates PAE. Guessing would index a 32-byte
PDPT as if it were a 4 KiB directory and read arbitrary bytes as descriptors.

So `X86_32Arch.paging_format` returns `None` when PAE is stated, and the architecture reports the
`page_table_walk` capability gap: *"no page-table walk: virtual addresses outside the linear map
cannot be translated"*. The run records the gap under `arch_caveats`, with `PAGE_TABLE_WALK` in
its `gaps` list. It is deliberately not a warning: the CLI shows it on the terminal and in the
`--json` payload. The same docstring names a neighbour
that is blocked for a similar reason: PSE-36 stores physical-address bits 39..32 below the leaf's
own shift, which one contiguous `pa_mask` cannot express. Pakunoda has no PSE-36 format.

!!! note
    The PAE decline is visible on purpose. It is a modelling limit, not a defect in the image.

## Finding the root

The root is a physical address: `CR3` on x86_64, `TTBR1` on aarch64. The kernel's own root is a
static table in the image. It is called
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_64.S#L612)
on x86_64 (formerly `init_level4_pgt`) and
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmlinux.lds.S#L223)
on aarch64. On 32-bit x86 it is also
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head_32.S#L440).

[`paging_root.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/paging_root.py)
collects candidates from every name for the root, `swapper_pg_dir` plus the architecture's
aliases, in every symbol table it has: kallsyms and vmcoreinfo. Each candidate is a virtual
address in the image, so it becomes physical through the image delta:
`phys = va - image_delta`. The image delta comes from the first of these that is known:

1. the VA-to-PA delta measured at `init_task` ([init_task](init-task.md)),
2. the architecture's reading of vmcoreinfo (`phys_base` on x86_64, `kimage_voffset` on aarch64),
3. a fixed delta (x86_32, where it is `PAGE_OFFSET`).

```mermaid
flowchart TD
    S[root names: swapper_pg_dir, init_top_pgt, init_level4_pgt] --> C[candidate VAs from kallsyms and vmcoreinfo]
    D[image delta] --> P[candidate physical roots]
    C --> P
    P --> W{walk init_task VA from this root}
    W -->|lands on init_task PA| V[verified root]
    W -->|lands elsewhere| N[next candidate]
    N --> W
    W -->|no candidate verifies| U[first candidate, verified = false]
```

### Proving the root

A walk from a wrong root still returns numbers. So Pakunoda proves the root the way it proves
everything else: it walks a virtual address whose physical address it already knows by other
means, and requires the walk to land exactly there (`PageTableWalker.self_test`).

The strong known mapping is `init_task`: its virtual address and its physical address are both
measured. A weaker one is the root's own address, where both ends come from the one image delta.
The depth is proven the same way. When the architecture lists several widths (48 and 57 on
x86_64), Pakunoda walks the root at each and keeps a width only when exactly one reproduces the
known mapping. Otherwise the default stands, and the result says the width was assumed.

The result is a `PagingResult` with `pgd_phys`, `levels`, `va_bits`, `page_size`, `source`,
`la57_source` (`vmcoreinfo`, `caller`, `self_test` or `assumed`) and `verified`.

!!! tip
    The library exposes this as [`find_page_table_root`](../library/probes.md). It returns `None`
    when no root is found, when the image delta is unknown, or when the architecture declines.
    The extraction pipeline's own walkers do not consult it; it is a reporting surface.

## Related pages

- [Address frames](address-frames.md): file offsets, physical and virtual addresses.
- [KASLR](kaslr.md): where the image delta comes from.
- [init_task](init-task.md): the mapping every proof walks.
