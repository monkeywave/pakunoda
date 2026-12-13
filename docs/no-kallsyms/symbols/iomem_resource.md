---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [data scan]
source:
  - src/pakunoda/symbol_synthesis/iomem.py
  - src/pakunoda/symbol_synthesis/sources.py
tests:
  - tests/unit/test_data_symbols_carved_symbols.py
  - tests/unit/test_symbol_synthesis_binding.py
---

# `iomem_resource`

Linux lists the registered I/O memory regions in `/proc/iomem`. To reconstruct this list,
Volatility's `linux.iomem.IOMem` needs `iomem_resource`, the root of the kernel's I/O memory
resource tree (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct resource iomem_resource` defined in [`iomem_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L43) |
| Used when | BTF is available and kallsyms omits `iomem_resource` (`KALLSYMS_ALL=n` or `KALLSYMS=n`). Since the kernel exports the symbol, Pakunoda can often recover its address from `__ksymtab`. Symbol synthesis uses that address as one source of evidence. The symbol table retains the value from `__ksymtab`. |
| Architectures | x86_64 and aarch64. The same scan works on both architectures. It requires BTF for `struct resource`. To follow the children, Pakunoda must also translate [direct-map](../../reference/glossary.md#direct-map) addresses. |
| Kernel versions | All kernels with BTF. The `"PCI mem"` initialiser and the layout of `start` and `end` remained the same from Linux 2.6 to 6.x. |
| Pakunoda function | `symbol_synthesis.iomem._recover_iomem_resource`, run by `IomemStep` |

## What it is in the kernel

The kernel defines
[`iomem_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L43) as a
global
[`struct resource`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L21) in
`.data`. Initially, `.name = "PCI mem"`, `.start = 0` and `.end = -1`. On x86,
[`setup_arch`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L729)
subsequently sets
[`iomem_resource.end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L835)
to the highest physical address that the CPU supports.

The neighbouring
[`ioport_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L35)
represents the root of the I/O port tree. Its name is `"PCI IO"` and its `end` is the I/O port
limit. Two other roots have the same initial bounds as `iomem_resource`. From v6.1, kernels with
`CONFIG_DEV_DAX_HMEM_DEVICES` define
[`hmem_active`](https://elixir.bootlin.com/linux/v6.12/source/drivers/dax/hmem/device.c#L13)
("HMEM devices"). Linux v7.0 added
[`soft_reserve_resource`](https://elixir.bootlin.com/linux/v7.0/source/kernel/resource.c#L51)
("Soft Reserved").

Each registered region occupies a node below the root. Examples include "System RAM", "Reserved"
and the PCI bus windows. When a function such as
[`request_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L274) or
[`insert_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L941)
inserts a node, it also sets the node's `parent`. Pakunoda reads the following members of
`struct resource`.

- [`start`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L22) and
  [`end`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L23) specify the
  bounds of the region.
- [`name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L24) points to
  its label.
- [`parent`, `sibling`, `child`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L27)
  link the node to the rest of the tree.

Every top-level child points back to the root through `parent`. However, Pakunoda must first
locate the root to reach these children. If it assigned the name `iomem_resource` to a child,
Volatility would report a single device's memory window as the entire address space. The search
therefore starts with the fields of the root itself.

## How Pakunoda finds it

Pakunoda requires [corroborated](../../reference/glossary.md#corroboration) evidence for
`iomem_resource`. It compares the result of a `.data` scan (steps 1 and 2) with the parent
pointers of the children (step 3) and the entry in the symbol table (step 4). At least two
sources must supply an address within the kernel image, and all addresses within that window
must agree (`_corroborate` in `symbol_synthesis/sources.py`).

1. **Determine the layout.** For the `.data` scan, `_scan_for_iomem_resource` obtains the
   offsets of `start`, `end`, `name` and `parent` from BTF. The distance between `start` and
   `end` gives the width of `resource_size_t`, either 4 or 8 bytes.
2. **Locate the root.** The scan normally covers 4 MiB on either side of `init_task`
   (`_IOMEM_SCAN_RADIUS`). Of all pointer-aligned slots, exactly one must have an `end` of the
   form `2^n − 1` with at least 32 set bits (`_IOMEM_MIN_END_BITS`), a `start` of 0, a NULL
   `parent` and a `name` that points to `PCI mem\0`.
3. **Check the children.** Starting at `child`, `_iomem_children_derivation` follows the
   `sibling` pointers and checks up to 4096 nodes. Each must point back to the candidate through
   `parent` and have a printable name with a NUL in the first 256 bytes. At least two children
   must pass (`_IOMEM_MIN_CHILDREN`). This step can only confirm the address from the scan.
4. **Look up the symbol.** If the table contains an address from kallsyms or the `__ksymtab`
   carve, `_published_derivation` converts it to the
   [live frame](../../reference/glossary.md#link-frame).
5. **Compare the addresses.** The function `_only_if_image_resident` excludes any result outside
   the [kernel-image window](../../reference/glossary.md#kernel-image-window). Pakunoda
   publishes the symbol if at least two addresses remain and all are identical.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(BTF offsets of struct resource) --> B(scan: one root slot)
    B --> C(walk the children)
    K(symbol table value) --> G(image-window gate)
    B --> G
    C --> G
    G --> H{2+ and all agree?}
    H -->|yes| P[iomem_resource published]
    H -->|no| X[refused]
```

## Details

The figure illustrates how
[`_recover_iomem_resource`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L489)
distinguishes the two neighbouring roots and checks the address of `iomem_resource` against the
children and the symbol table. Each constant links to its entry in
[Thresholds](../../reference/thresholds.md).

![Of two slots in .data, only iomem_resource has the expected end and name. The children Reserved, System RAM and a PCI bus point back to it. At least two sources must give an address in the image window, and all such addresses must agree.](../../assets/diagrams/iomem-resource-tree.svg)

### The scan for the one tree root

**What is read.** To obtain the layout,
[`_iomem_field_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L187)
reads the BTF offsets of
[`resource.start`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L22),
[`resource.end`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L23),
[`resource.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L24) and
`resource.parent`
([`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L27)). The
difference `end − start` between the first two offsets gives the width of
[`resource_size_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L167).
Only 4 and 8 bytes are valid.

In one physical read,
[`_read_iomem_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L376)
retrieves twice the value of
[`_IOMEM_SCAN_RADIUS`](../../reference/thresholds.md#iomem-scan-radius) (4 MiB) plus the bytes
needed to check the last slot. The read starts 4 MiB below the physical address of `init_task`
or at physical address 0 if the subtraction would give a negative address. Each pointer-aligned
slot is a possible start of the structure. Only if `end`, `start` and `parent` pass their
respective checks does Pakunoda read the 8 bytes at `name`.

**The check.** The function
[`_iomem_root_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L414)
starts with the least expensive test.

1. The value of `end` must be `2^n − 1`, where `n` is at least 32
   ([`_IOMEM_MIN_END_BITS`](../../reference/thresholds.md#iomem-min-end-bits),
   [`_is_all_ones`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L178)).
   If `end` has the same width as a pointer,
   [`_end_field_survivors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L448)
   unpacks all the `end` fields in a single operation and selects those with an accepted value.
2. `start` is 0.
3. `parent` is NULL.
4. The pointer `name` must be non-NULL and translate to a physical address. The 8 bytes there
   must match `PCI mem\0` exactly
   ([`_IOMEM_ROOT_NAME`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L138),
   [`_names_iomem_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L472)).

A single match identifies the candidate. Pakunoda adds the
[image delta](../../reference/glossary.md#image-delta) to its physical address to obtain the
runtime address. With no match, the scan reports `IOMEM_SCAN_NO_CANDIDATE_SILENCE`. If several
slots pass, `IOMEM_SCAN_AMBIGUOUS_SILENCE` lists their physical addresses.

The four fields suffice to distinguish `iomem_resource` from the other roots. Reading `flags` or
`desc` would introduce further dependencies on member names that can change between releases.

**Why these values.** The initialiser of
[`iomem_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L43) sets
[`name`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L44) to `"PCI mem"`,
[`start`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L45) to `0` and
[`end`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L46) to `-1`. On x86,
`setup_arch` limits the range to the physical address width of the CPU. The assignment
[`iomem_resource.end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L835)
`= (1ULL << boot_cpu_data.x86_phys_bits) - 1` preserves the sequence of set bits.

A root has no parent. When
[`request_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L274) or
[`insert_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L941) links
a child into the tree, it sets the child's `parent`.

The root
[`ioport_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L35) also
has `start == 0` and a NULL parent. On x86, its upper bound
[`IO_SPACE_LIMIT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/io.h#L343)
is `0xffff` (16 bits). On aarch64,
[`IO_SPACE_LIMIT`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/io.h#L128)
equals
[`PCI_IO_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/memory.h#L21)
minus 1, i.e. `0xffffff` (24 bits). Both values fall below 32 bits, the width of the smallest
memory bound on a 32-bit kernel without PAE. Independently of this limit, the name
[`"PCI IO"`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L36) also rules out
the I/O port tree.

For `hmem_active` and `soft_reserve_resource`, the checks on `end`, `start` and `parent` all
succeed. Only the name distinguishes these roots from `iomem_resource`.

The 4 MiB radius is an uncalibrated heuristic. A code comment places `iomem_resource` less than
0.5 MiB from `init_task` in the validation corpus. No recorded measurement confirms this
distance. Reducing the radius can exclude the root on larger builds. Increasing it adds slots to
the scan, and a second match makes the result ambiguous.

**Worked example** (illustrative). Consider two slots 64 bytes apart in `.data`. Both have
`start 0` and `parent NULL`. The first, with `name → "PCI IO"`, already fails because `end` is
`0xffff`. In the second slot, `end` is `0x3fffffffffff` (46 set bits) and `name → "PCI mem\0"`.
Only this slot passes all four checks.

**Pinned by.** [`TestScanForIomemResource`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L415)
(`test_ioport_resource_does_not_win`, `test_a_child_node_is_rejected_on_its_parent`,
`test_a_non_maximal_bound_is_rejected`, `test_two_roots_are_refused_rather_than_ranked`,
`test_an_implausible_field_width_is_refused`, `test_a_32_bit_bound_is_accepted`).

### The children walk

**What is read.** BTF supplies the offsets of `name` and the three links
[`parent`, `sibling`, `child`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L27).
From the candidate's `child` pointer,
[`_count_named_children`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L259)
follows the `sibling` chain and reads the `parent` and `name` of each top-level child.

For entries such as "System RAM", the kernel allocates the nodes through memblock or the slab
allocator. Their addresses lie in the [direct map](../../reference/glossary.md#direct-map). To
translate them, Pakunoda uses the verified walk of the
[page tables](../../how-it-works/page-tables.md) if available. Otherwise, it uses the arithmetic
translator.

**The check.** For each child that
[`_iomem_children_derivation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L201)
visits, `parent` must point to the candidate. The name must be non-empty and consist entirely of
printable ASCII characters. Spaces are permitted. The terminating NUL must occur within the
first 256 bytes ([`_IOMEM_CHILD_NAME_MAX`](../../reference/thresholds.md#iomem-child-name-max),
[`_child_defect`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L287)).
Each pointer must be readable, and each non-NULL value must be a kernel address. A repeated node
causes the check to fail.

The walk stops at a NULL link or after 4096 children
([`_IOMEM_MAX_CHILDREN`](../../reference/thresholds.md#iomem-max-children)). At the limit,
Pakunoda still requires a readable `sibling` pointer, but it keeps the count even if that
pointer is non-NULL. At least two children must pass
([`_IOMEM_MIN_CHILDREN`](../../reference/thresholds.md#iomem-min-children)).

Without a candidate, the walk reports `IOMEM_CHILDREN_NO_CANDIDATE_SILENCE`. Otherwise, it can
confirm only the address that the scan supplied. The contents of the names are immaterial once
they pass the string check. For example, the list need not contain "System RAM".

**Why these values.** The scan never reads the children's back-pointers. When
[`request_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L274) or
`insert_resource` inserts a child under the root, the child's `parent` points to that root. A
copy of the root would still lead to the original children, whose back-pointers identify the
original object. A stale initialiser has no such children.

One matching pointer could occur by chance. Requiring two is practical because a running kernel
registers several regions, including "System RAM", "Reserved" and the PCI windows.

A typical list of top-level resources is much shorter than 4096 entries. The limit bounds the
work on a long, corrupt chain. The walk detects loops separately.

The 256-byte limit is a heuristic. On platforms that use a device tree, resource labels can
include the device name and exceed 64 bytes. If even one label has no NUL within the limit, the
entire walk yields no address.

**Pinned by.** [`TestIomemChildrenDerivation`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L1046)
(`test_two_children_naming_the_root_confirm_it`, `test_one_child_is_too_few`,
`test_a_child_naming_another_parent_breaks_it`, `test_an_unprintable_child_name_breaks_it`,
`test_a_looping_chain_is_refused`).

### The symbol table's value

**What is read.** The current symbol table may contain `iomem_resource` from kallsyms or the
[`__ksymtab`](../../reference/glossary.md#ksymtab) carve. The latter is possible because the
kernel exports the name
([`EXPORT_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L49)). Since
the table stores [link-frame](../../reference/glossary.md#link-frame) addresses,
[`_published_derivation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L446)
converts the entry to its runtime address.

**The check.** A lookup suffices. If the table or the entry is missing, this source supplies no
address. The lookup reads no `struct resource` and is independent of both structural checks.

**Pinned by.** [`TestIomemCorroboratedWithoutTheSymbolTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L1119)
(`test_children_cannot_outvote_a_disagreeing_symbol_table`).

### Corroboration

**The check.** Each result must pass the
[residency gate](../../reference/glossary.md#residency-gate). The function
[`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110)
excludes addresses outside the
[kernel-image window](../../reference/glossary.md#kernel-image-window) with `OFF_IMAGE_SILENCE`.
If the architecture supplies no window, `NO_IMAGE_WINDOW_SILENCE` applies to all results.

For [corroboration](../../reference/glossary.md#corroboration),
[`_corroborate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L153)
requires at least two remaining sources, all of which must give the same address. If none
supplies an address, the warning is `CORROBORATION_NO_SOURCE_WARNING`. A single result gives
`CORROBORATION_SINGLE_SOURCE_WARNING`. When two addresses differ, Pakunoda reports
`CORROBORATION_DISAGREEMENT_WARNING` and declines to choose between them.

**Why.** As a global variable in `.data`, `iomem_resource` lies in the kernel image. A single
reading could still identify the wrong object if a BTF offset is incorrect or a pointer is
stale.

Even without a symbol table, the scan and the back-pointers of at least two children can
establish the root's address. However, the walk can only check the candidate that the scan
supplied. If the table gives a different address within the image, the two structural checks
cannot override it. Pakunoda declines to synthesise the name.

**Worked example** (illustrative). Suppose the scan finds `0xffffffff82a4c3c0` and 14 children
point back to this address. The symbol table lacks the name. Since two sources agree, Pakunoda
[de-shifts](../../reference/glossary.md#de-shift) the address and publishes it. If the table
instead gave a runtime address 64 bytes lower, the discrepancy would prevent synthesis.

**Pinned by.** `test_scan_plus_children_publish_without_a_symbol_table` in
[`TestIomemCorroboratedWithoutTheSymbolTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L1119),
and `test_the_two_iomem_derivations_agreeing_publishes_the_symbol` and
`test_one_iomem_derivation_alone_is_refused` in
[`TestTheThreeReachTheCaller`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L622).

## Why the answer is unique

A non-NULL `parent` immediately excludes a child. Two independent checks exclude
`ioport_resource`. Its upper bound (`0xffff` on x86 and `0xffffff` on aarch64) has fewer than 32
set bits, and its name is `"PCI IO"`. Either check would suffice.

Both `hmem_active` and `soft_reserve_resource` pass the checks on `end`, `start` and `parent`.
Their names differ from `"PCI mem"`. As the comparison includes the terminating NUL, a longer
name with this prefix also fails.

The tree has one root. If two slots match, the fields alone cannot identify it. Proximity to
`init_task` gives no reason to prefer either slot.

For a unique candidate, the children's back-pointers provide additional evidence that
distinguishes the root from a copy or a stale initialiser. Finally, `_corroborate` treats
conflicting addresses as evidence of an error and declines to choose between them.

### When it declines

The scan can fail for the following reasons.

- `IOMEM_NO_BTF_SILENCE` means that the type table lacks at least one of `start`, `end`, `name`
  and `parent`. Pakunoda uses a `BTFTypeTable` from `.BTF` or, with `--research`, the research
  table. Without a type table, the step does not run.
- `IOMEM_ODD_FIELD_WIDTH_SILENCE` means that the difference between the offsets of `end` and
  `start` is neither 4 nor 8 bytes.
- `IOMEM_SCAN_UNREADABLE_SILENCE` indicates that Pakunoda could not read the window around
  `init_task` from the dump.
- `IOMEM_SCAN_NO_CANDIDATE_SILENCE` means that no slot passes all four checks.
- `IOMEM_SCAN_AMBIGUOUS_SILENCE` identifies multiple matching slots.

The walk of the children reports a separate reason if it cannot confirm the root.

- `IOMEM_CHILDREN_NO_CANDIDATE_SILENCE` means that the scan supplied no address to check.
- `IOMEM_CHILDREN_NO_BTF_SILENCE` identifies a missing `name`, `parent`, `sibling` or `child`
  member in the type table.
- `IOMEM_CHILDREN_BROKEN_SILENCE` indicates an incorrect `parent`, an invalid name, a loop in
  the sibling chain or an unreadable pointer.
- `IOMEM_CHILDREN_TOO_FEW_SILENCE` means that fewer than two children point back to the
  candidate.

The residency check can also exclude a source. The reason is `OFF_IMAGE_SILENCE` for an address
outside the kernel image or `NO_IMAGE_WINDOW_SILENCE` if the architecture supplies no window.

If no source remains, Pakunoda records `CORROBORATION_NO_SOURCE_WARNING`. With one source, it
reports `CORROBORATION_SINGLE_SOURCE_WARNING` ("one reading is not a recovery"). Conflicting
addresses result in `CORROBORATION_DISAGREEMENT_WARNING`.

See [regimes](../../how-it-works/regimes.md) for the conditions under which this method runs.
The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`symbol_synthesis/iomem.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- Tests: [`test_data_symbols_carved_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
