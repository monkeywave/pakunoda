---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [data scan]
source:
  - src/pakunoda/symbol_synthesis/modules.py
  - src/pakunoda/recovery/kobject.py
tests:
  - tests/unit/recovery/test_kobject.py
  - tests/unit/test_symbol_synthesis_binding.py
---

# `module_kset`

The global pointer `module_kset` in `.bss` refers to the kset for `/sys/module`. Volatility
needs this symbol for `linux.check_modules`. If it is missing, `check_modules` prints only the
header and raises `TypeError`. The plugins `linux.kthreads` and `linux.malware.modxview` use the
symbol when available (see `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct kset *module_kset` defined in [`module_kset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L947) |
| Used when | BTF is available and the symbol table omits `module_kset`, as with `KALLSYMS_ALL=n` or `KALLSYMS=n`. |
| Architectures | x86_64 and aarch64. The scan has no architecture-specific restriction. It requires BTF and a verified page-table walker, which Pakunoda can also build on non-PAE x86_32. |
| Kernel versions | Kernels with `CONFIG_SYSFS` from v2.6.25 onwards. This release introduced [`module_kset`](https://elixir.bootlin.com/linux/v2.6.25/source/kernel/params.c#L692). BTF must supply all required offsets. |
| Pakunoda function | `symbol_synthesis.modules.ModuleKsetStep` calls `recovery.kobject.recover_module_kset`. |

## What it is in the kernel

At boot,
[`param_sysfs_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L967) calls
[`kset_create_and_add`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L969) to
create a kset named `"module"` and stores the result in
[`module_kset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L947). The kernel
allocates the kset on the heap, outside the kernel image.

Volatility dereferences the symbol once. Thus, the profile must contain the address of the
*pointer slot* in `.bss`. The value in that slot is the address of the
[`struct kset`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L168).

Pakunoda obtains the offsets of the following members from BTF.

- [`kset.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L169) and
  [`kset.kobj`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L171).
- [`kobject.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L65),
  [`kobject.entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L66)
  and
  [`kobject.kset`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L68).
- `list_head.next`.

Which of the pointers to this kset is the global variable? Each loaded module embeds a
[`module_kobject`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L45) in
[`mkobj`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L423). The loader
sets the embedded object's `kset` pointer to
[`module_kset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/sysfs.c#L361). For
built-in modules with sysfs parameters or a `MODULE_VERSION`,
[`locate_module_kobject`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L766)
makes the same assignment.

On x86_64, the scan also covers freed `__init` pages between `.data` and `.bss`. The slab
allocator can reuse these pages. As a result, a slot in the scan window can point to the correct
kset and still belong to another object.

## How Pakunoda finds it

The step `ModuleKsetStep` requires all six BTF offsets and a verified page-table walker. It
searches the memory above `init_task` for pointers to a kset named `"module"` and walks the ring
of kobjects that belong to this kset. Exactly one slot must pass two checks. The slot must not
be the `kobject.kset` field of any member on the ring. Its image address must also translate
back to its physical address.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(window above init_task) --> B(slots naming kset 'module')
    B --> C{one kset?}
    C -->|yes| D(walk the kset's ring)
    D -->|closes| E(ring test, image round-trip)
    E --> F{exactly one left?}
    F -->|yes| G[module_kset, de-shifted]
    A -->|no BTF offsets or walker| X[withheld or not recovered]
    B -->|none| X
    C -->|no| X
    D -->|open| X
    F -->|no| X
```

## Details

The following checks correspond to the steps in the chart. The constants link to their entries
in [Thresholds](../../reference/thresholds.md).

### The window above `init_task`

**What is read.** The function
[`_read_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L383)
reads one block from the physical address of `init_task`. If the symbol table contains both
`__bss_stop` and `init_task`, Pakunoda computes `__bss_stop - init_task`. The distance must be
positive and at most 256 MiB
([`_MAX_TRUSTED_SPAN`](../../reference/thresholds.md#kobject-trusted-span)). Otherwise, the
default is 20 MiB ([`_SCAN_SPAN`](../../reference/thresholds.md#kobject-scan-span)). See
[`ModuleKsetStep._max_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py#L583)
and
[`_resolve_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L371).

Pakunoda limits the read to the physical range that contains `init_task`.

In the regimes considered here, kallsyms omits `__bss_stop`. With `KALLSYMS_ALL=n`,
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204) retains
text symbols and, from v6.10 onwards, the `__start_` and `__stop_` section markers. Up to v6.9,
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.9/source/scripts/kallsyms.c#L207) omitted
these markers as well. With `KALLSYMS=n`, there is no table. Consequently, the scan normally
uses the default of 20 MiB.

Before reading the dump,
[`recover_module_kset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L150)
checks that BTF supplies the offsets of `kset.list`, `kset.kobj`, `kobject.name`,
`kobject.entry`, `kobject.kset` and `list_head.next`. A missing offset gives
`MODULE_KSET_NO_BTF_WARNING`. If no verified walker is available, the function reports
`MODULE_KSET_NO_WALKER_WARNING`.

**Why these values.** As an uninitialised global,
[`module_kset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L947) lies in
`[__bss_start, __bss_stop)`. The `.bss` section follows `.data`, which contains `init_task`. The
addresses of `__bss_stop` and `init_task` come from the same table, so their difference is
independent of the slide. Since the kernel maps the image linearly, the difference also gives
the physical distance.

The upper limit of 256 MiB protects against an incorrect value of `__bss_stop`. According to the
source comment, it is about ten times the largest distance observed. The default of 20 MiB is an
uncalibrated heuristic. A shorter window can miss `module_kset`, whereas a longer one can
include more unrelated pointers.

The declaration of
[`struct kset`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L168)
includes
[`__randomize_layout`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L173).
In addition, the source notes that KABI padding changes member offsets on RHEL 8. Thus, Pakunoda
obtains the offsets from BTF for the kernel under examination.

**Pinned by.** See
[`TestSpanBounding`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py#L566)
and `TestResolveSpan` for the scan limits and
[`TestModuleKsetMaxSpanDerivation`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_reporting.py#L508)
for `_max_span`. The prerequisite checks are covered by
`test_no_walker_declines_before_anything_is_read` and `test_any_missing_btf_offset_declines`.

### Slots naming the kset `"module"`

**What is read.** Pakunoda examines each pointer-aligned word in the window. For a candidate
kset, it adds the offsets of
[`kset.kobj`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L171) and
[`kobject.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L65) to
the candidate address, reads the pointer there and follows it to the name. The function
[`_walk_first`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L242)
tries a page-table walk first. If the walk fails, it calls the translator.

**The check.** The function
[`_scan_named_kset_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L331)
skips zero words. After tag masking, a candidate must be a kernel virtual address outside the
[kernel-image window](../../reference/glossary.md#kernel-image-window). The function
[`_kset_is_named_module`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L405)
reads up to 7 bytes from `kobj.name`. The string must equal `"module"`, so `"modules"` fails.

Pakunoda checks each distinct target once. To obtain the runtime address of a slot, it adds the
[image delta](../../reference/glossary.md#image-delta) to the slot's physical address. If no
slot qualifies, `MODULE_KSET_NOT_FOUND_WARNING` gives the requested span and indicates whether
Pakunoda measured it or used the default.

**Why.** The call to
[`kset_create_and_add`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L969)`("module", …)`
in [`param_sysfs_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L967)
allocates the kset on the heap. This excludes targets in the image. Among the fields of the
kset, only the name is needed for this check. Tests of other fields excluded no additional
candidates.

**Pinned by.** See `test_a_lone_slot_naming_the_kset_is_recovered`,
`test_an_image_resident_candidate_is_rejected_before_it_is_read` and
`test_the_answer_is_the_slot_not_the_kset` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py#L307).

### One kset

**The check.** All candidate slots must point to the same kset. If the addresses differ,
[`_sole_global_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L198)
reports `MODULE_KSET_MANY_KSETS_WARNING`.

**Why.** One initcall creates the kset named `"module"`. Two distinct addresses indicate that
the scan may be using the wrong address frame. Pakunoda can then identify neither the ring nor
the global slot reliably.

### Walking the kset's ring

**What is read.** The function
[`_ring_kobjects`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L430)
follows the ring at
[`kset.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L169). Each
node represents a
[`kobject.entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L66). To
obtain the physical address of the containing kobject, Pakunoda translates
`node - offsetof(kobject.entry)`.

**The check.** The walk must reach the head within 4096 iterations
([`_MAX_RING_KOBJECTS`](../../reference/thresholds.md#kobject-ring-walk)), including the
iteration that recognises the head. All nodes must be readable and their addresses must
translate. Otherwise, Pakunoda reports `MODULE_KSET_RING_OPEN_WARNING`.

**Why.** The function
[`kobj_kset_join`](https://elixir.bootlin.com/linux/v6.12/source/lib/kobject.c#L174) links each
kobject with a `kset` pointer into
[`kset.list`](https://elixir.bootlin.com/linux/v6.12/source/lib/kobject.c#L181). To exclude
every member's pointer from the scan results, Pakunoda must visit the entire ring. If the walk
stopped early, a pointer in an unvisited kobject could pass as the global.

The rings observed in practice contain a few hundred kobjects. The limit of 4096 bounds the walk
in corrupt data.

**Pinned by.** See `test_an_open_ring_is_a_refusal_not_an_empty_ring`,
`test_a_truncated_ring_never_accepts_the_impostor_it_did_not_reach` and
`test_the_ring_walk_is_bounded` in
[`TestAbstention`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py#L431).

### The ring test and the image round-trip

**The check.** The function
[`_is_the_global`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L261)
applies two conditions to each slot.

1. Subtract the offset of `kobject.kset` from the slot address. The result,
   `slot.phys - offsetof(kobject.kset)`, must differ from the physical address of every kobject
   on the ring.
2. Walk the page tables for the slot's image address. The walk must return the original physical
   address, i.e. `walk(slot.phys + image_delta) == slot.phys`.

**Why each.** The loader sets the
[`kset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/sysfs.c#L361) pointer of
every loaded module to the same value. For built-in modules with sysfs parameters or a
`MODULE_VERSION`,
[`locate_module_kobject`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L766-L780)
does the same. In each case, the pointer is the
[`kobject.kset`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L68)
field of an object on the ring. The first test excludes these fields. The global belongs to no
kobject.

On x86_64, the slab allocator can reuse freed `__init` pages in the scan window. A pointer on
such a page has a [direct-map](../../reference/glossary.md#direct-map) address. Applying the
image delta gives a second, possibly invalid, virtual address. Since both calculations start
from the same physical address, the ring test compares physical addresses.

The second test rejects a slot if the walk for its image address fails or reaches a different
physical address. On x86_64 before v4.19 or with page-table isolation (PTI) disabled, freed init
pages retain their image mapping. In this case, only the ring test can distinguish a member's
pointer from the global. Pakunoda applies both tests on every architecture.

![Three slots above init_task point to the kset named module. The ring test excludes a member's kset field, and the round trip excludes a slot on a recycled page. Only the global pointer in .bss passes both tests.](../../assets/diagrams/module-kset-slots.svg)

**Pinned by.** See `test_a_module_kobjects_own_kset_member_is_rejected`,
`test_ring_membership_is_compared_in_physical_space` and
`test_a_slot_that_fails_the_image_round_trip_is_rejected` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py#L307).

### Exactly one survivor

**The check.** Exactly one slot must pass both tests. Otherwise,
[`_sole_survivor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L220)
reports `MODULE_KSET_AMBIGUOUS_WARNING` with the number of candidates and the number that
passed. Pakunoda publishes the [de-shifted](../../reference/glossary.md#de-shift) address of the
remaining slot.

**Worked example.** Suppose `init_task` lies at physical address `0x02a0c140`. The table lacks
`__bss_stop`, so Pakunoda scans 20 MiB. Three slots contain `0xffff888100a6e400`, the address of
the kset named `"module"`.

The first slot belongs to a kobject on the ring. The image address of the second slot translates
to a different page. Only the third slot, at physical address `0x02f1a2b8`, passes both tests.
It lies about 5.06 MiB above `init_task`. Adding the image delta `0xffffffff80000000` gives
`0xffffffff82f1a2b8`. Pakunoda subtracts the slide from this address and records the result for
`module_kset`.

**Pinned by.** See `test_two_survivors_are_withheld_with_both_counts` and the test for the
step's binding in
[`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py).

## Why the answer is unique

Several pointers can refer to the correct kset. To identify the global, we check whether a slot
is the `kobject.kset` field of a member on the ring and whether its address belongs to the
kernel image.

**Not on the kset's own ring.** The list `kset->list` links the kobjects that point back to this
kset. For a member's `kset` field, subtracting the field offset gives the address of an object
on the ring. This cannot hold for the global in `.bss`. A recycled page can have a direct-map
address and an apparent image address, so Pakunoda compares physical addresses.

**Image round-trip.** For a slot in the kernel image, `walk(phys + image_delta) == phys`. The
walk can fail for a recycled page or reach a different address. However, the x86_64 kernel can
retain the image mapping after it frees the page. Only the ring test can then exclude a member's
pointer.

Up to v4.18,
[`free_initmem`](https://elixir.bootlin.com/linux/v4.18/source/arch/x86/mm/init.c#L776) retained
the mapping even with PTI enabled. From v4.19 onwards,
[`free_kernel_image_pages`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/init.c#L937)
removes it with
[`set_memory_np_noalias`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/init.c#L961)
when PTI is enabled. With PTI disabled, the mapping remains.

The walk must cover the entire ring. Otherwise, an unvisited member could supply a false
candidate. The name is the only field value that Pakunoda uses to identify the kset itself.

### When it declines

- `MODULE_KSET_NO_BTF_WARNING` indicates that BTF lacks a required member offset in `kset`,
  `kobject` or `list_head`.
- With `MODULE_KSET_NO_WALKER_WARNING`, Pakunoda could not verify a page-table walk (see
  [`_build_verified_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L209)).
  The root may be missing or untranslatable, the architecture may lack a paging layout, or the
  walk may fail to reproduce the mapping of `init_task`. Pakunoda has no paging layout for PAE
  on x86_32.
- If no slot points to a kset named `"module"`, `MODULE_KSET_NOT_FOUND_WARNING` gives the scan
  span and indicates whether it was measured or set to the default.
- `MODULE_KSET_MANY_KSETS_WARNING` indicates that the slots point to more than one kset. The
  address frame may be incorrect.
- A ring that fails to close gives `MODULE_KSET_RING_OPEN_WARNING`.
- If no slot or several slots pass both tests, Pakunoda reports `MODULE_KSET_AMBIGUOUS_WARNING`.

See [Kernel regimes](../../how-it-works/regimes.md) and the
[symbol index](index.md).

## Source and tests

- [`symbol_synthesis/modules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py) (`ModuleKsetStep`)
- [`recovery/kobject.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py)
- Tests: [`recovery/test_kobject.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
