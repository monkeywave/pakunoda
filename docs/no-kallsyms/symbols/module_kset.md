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

`module_kset` is the `.bss` pointer to the kset behind `/sys/module`.
Volatility's `linux.check_modules` requires it, and `linux.kthreads` and
`linux.malware.modxview` read it when present (`core/vol3_contract.py`).
Without it `check_modules` raises `TypeError` and
prints only a header.

## At a glance

| | |
|---|---|
| Kernel object | `struct kset *module_kset` defined in [`module_kset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L947) |
| Used when | The symbol table does not name `module_kset`: `KALLSYMS_ALL=n` or `KALLSYMS=n`, with BTF |
| Architectures | x86_64 and aarch64. The scan itself has no architecture-specific step and the step has no architecture gate. It needs BTF and a verified page-table walker; non-PAE x86_32 can also build that walker. |
| Kernel versions | All kernels with `CONFIG_SYSFS` from 2.6.25, which added [`module_kset`](https://elixir.bootlin.com/linux/v2.6.25/source/kernel/params.c#L692); every offset comes from BTF. |
| Pakunoda function | `recovery.kobject.recover_module_kset`, run by `symbol_synthesis.modules.ModuleKsetStep` |

## What it is in the kernel

[`module_kset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L947)
is a global pointer. At boot,
[`param_sysfs_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L967)
sets it with
[`kset_create_and_add`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L969)
for a kset named `"module"`. The kset itself is allocated on the heap, so it
is not in the kernel image.

Volatility dereferences the symbol once, so the profile must carry the address
of the *pointer slot* in `.bss`, not the address of the
[`struct kset`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L168).

Pakunoda reads these members, all from BTF:

- [`kset.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L169)
  and [`kset.kobj`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L171);
- [`kobject.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L65),
  [`kobject.entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L66)
  and [`kobject.kset`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L68);
- `list_head.next`.

The difficulty is that many words point at the same kset. Every loaded module
embeds a
[`module_kobject`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L45)
in [`mkobj`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L423),
and the loader sets its kset with
[`module_kset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/sysfs.c#L361).
Built-in modules that have sysfs parameters or a `MODULE_VERSION` get the same
assignment in
[`locate_module_kobject`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L766).
On x86_64 the freed `__init` pages lie between `.data` and `.bss`, inside the
scanned window. The slab allocator recycles them, so genuine pointers to the
right kset can sit in the wrong place.

## How Pakunoda finds it

`ModuleKsetStep` declines at once unless BTF gives every offset it reads and a verified
page-table walk exists. It then scans a window above `init_task` for slots that point at a kset
named `"module"`, and walks that kset's ring of kobjects. It keeps the one slot that is neither a
ring member's `kset` field nor a recycled page.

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

The subsections follow the chart. Constants link to their rows in
[Thresholds](../../reference/thresholds.md).

### The window above `init_task`

**What is read.** One physical read starting at `init_task`'s physical address
([`_read_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L383)).
Its length is `__bss_stop - init_task` when the table names both and the distance is positive
and at most [`_MAX_TRUSTED_SPAN`](../../reference/thresholds.md#kobject-trusted-span) (256 MiB).
Otherwise it is [`_SCAN_SPAN`](../../reference/thresholds.md#kobject-scan-span) (20 MiB)
([`_resolve_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L371),
[`ModuleKsetStep._max_span`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py#L583)).
The read stops at the end of the physical range that holds `init_task`.

In this page's regimes kallsyms does not name `__bss_stop`. Without `KALLSYMS_ALL`,
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204) keeps
only text symbols and, from v6.10, the `__start_`/`__stop_` section markers; up to v6.9
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.9/source/scripts/kallsyms.c#L207) drops the
markers too. With `KALLSYMS=n` there is no kallsyms table. So the scan normally uses the 20 MiB
default.

Before it reads anything, [`recover_module_kset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L150)
requires the BTF offsets of `kset.list`, `kset.kobj`, `kobject.name`, `kobject.entry`,
`kobject.kset` and `list_head.next` (`MODULE_KSET_NO_BTF_WARNING`), and a page-table walker
(`MODULE_KSET_NO_WALKER_WARNING`).

**Why these values.** [`module_kset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L947)
is an uninitialised global, so it lies in `[__bss_start, __bss_stop)`, and `.bss` follows the
`.data` that holds `init_task`. Both names come from one table, so their distance is the same in
every frame. The kernel maps its image linearly, so it is also the physical distance. The 256 MiB
ceiling guards against a misparsed `__bss_stop`; the code states it is about ten times the
largest distance seen. The 20 MiB fallback is a heuristic bound, not calibrated. Too small, and
`module_kset` lies beyond the scan; too large, and more impostor slots enter it.

Every member offset comes from BTF because
[`struct kset`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L168) is
[`__randomize_layout`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L173)
and the code notes KABI padding that moves members on RHEL 8.

**Pinned by.** [`TestSpanBounding`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py#L566)
and `TestResolveSpan`; [`TestModuleKsetMaxSpanDerivation`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_reporting.py#L508)
for `_max_span`; `test_no_walker_declines_before_anything_is_read` and
`test_any_missing_btf_offset_declines`.

### Slots naming the kset `"module"`

**What is read.** Every pointer-aligned word of the window, and for a candidate value the
pointer at [`kset.kobj`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L171)
plus [`kobject.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L65)
and the string it points at.
[`_walk_first`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L242)
resolves an address by the page-table walk first, then by the translator's formulas.

**The check** ([`_scan_named_kset_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L331)).
A word is a candidate when it is non-zero, is a kernel address after tag masking, and lies outside
the [kernel-image window](../../reference/glossary.md#kernel-image-window). The C string that
its kset's `kobj.name` points at must also be exactly `"module"`.
[`_kset_is_named_module`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L405)
reads at most 7 bytes, so `"modules"` does not match. The scan judges each distinct value once. The
slot's runtime address is its physical address plus the
[image delta](../../reference/glossary.md#image-delta). None found gives
`MODULE_KSET_NOT_FOUND_WARNING`, which names the window size and whether it was measured.

**Why.** At boot [`param_sysfs_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L967)
sets the global with
[`kset_create_and_add`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L969)`("module", …)`,
which allocates the kset on the heap. A pointer into the image cannot be it, and the name is the
only byte-level check: other kset fields rejected nothing more.

**Pinned by.** `test_a_lone_slot_naming_the_kset_is_recovered`,
`test_an_image_resident_candidate_is_rejected_before_it_is_read`,
`test_the_answer_is_the_slot_not_the_kset` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py#L307).

### One kset

**The check.** Every candidate slot must hold the same kset address; otherwise
`MODULE_KSET_MANY_KSETS_WARNING`
([`_sole_global_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L198)).

**Why.** The kernel creates one kset named `"module"`, in one initcall. Two distinct ones mean
that Pakunoda does not read the window in the kernel's frame, so neither the ring nor the slot is
determined.

### Walking the kset's ring

**What is read.** The ring at [`kset.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L169):
each node is a [`kobject.entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L66),
and the member's physical address is that of `node - offsetof(kobject.entry)`
([`_ring_kobjects`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L430)).

**The check.** The walk must return to the head within
[`_MAX_RING_KOBJECTS`](../../reference/thresholds.md#kobject-ring-walk) (4096) nodes, and every
node must read and translate. Anything else is `MODULE_KSET_RING_OPEN_WARNING`.

**Why.** [`kobj_kset_join`](https://elixir.bootlin.com/linux/v6.12/source/lib/kobject.c#L174) adds
every kobject whose `kset` is set to
[`kset.list`](https://elixir.bootlin.com/linux/v6.12/source/lib/kobject.c#L181), so the ring is the
complete set of kobjects that point back at this kset. A ring that does not close is a refusal,
not a pass: a truncated ring would accept the impostors it never reached. Real rings hold a few
hundred kobjects; 4096 only stops a walk over corrupt data.

**Pinned by.** `test_an_open_ring_is_a_refusal_not_an_empty_ring`,
`test_a_truncated_ring_never_accepts_the_impostor_it_did_not_reach`, `test_the_ring_walk_is_bounded`
in [`TestAbstention`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py#L431).

### The ring test and the image round-trip

**The check** ([`_is_the_global`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L261)).
A slot survives when both hold:

1. `slot.phys - offsetof(kobject.kset)` is not the physical address of any ring member;
2. walking the slot's image address returns its own physical address,
   `walk(slot.phys + image_delta) == slot.phys`.

**Why each.** Many words point at the kset. The loader sets every loaded module's
[`kset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/sysfs.c#L361) to it, and
built-in modules with sysfs parameters or a `MODULE_VERSION` get the same in
[`locate_module_kobject`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L766-L780).
Each such word is the [`kobject.kset`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/kobject.h#L68)
member of a kobject on the ring, so the first test drops it; the global is in no kobject.

On x86_64, freed `__init` pages that the slab allocator recycled into the window can also hold the
kset's address. Such a page has a [direct-map](../../reference/glossary.md#direct-map) address and the image
address that the delta arithmetic fabricates. Only its physical address is common to both, so the
ring test compares membership in physical space. The round-trip drops a recycled page whose image
address walks elsewhere or does not walk. On x86_64 without PTI, or before 4.19, freed init pages
stay mapped in the image alias, so there only the ring test separates them. Both tests therefore
run on every architecture.

![The window above init_task with three slots pointing at the kset named module: a ring member's kset field, a slot in a recycled page and the .bss global; the ring test drops the first, the round-trip the second](../../assets/diagrams/module-kset-slots.svg)

**Pinned by.** `test_a_module_kobjects_own_kset_member_is_rejected`,
`test_ring_membership_is_compared_in_physical_space`,
`test_a_slot_that_fails_the_image_round_trip_is_rejected` in
[`TestRecovery`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py#L307).

### Exactly one survivor

**The check.** Exactly one slot must pass both tests; zero or several give
`MODULE_KSET_AMBIGUOUS_WARNING` with both counts
([`_sole_survivor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py#L220)).
The survivor's runtime address is [de-shifted](../../reference/glossary.md#de-shift) and
published.

**Worked example** (illustrative). `init_task` sits at physical `0x02a0c140`. The table does not
name `__bss_stop`, so the window is the 20 MiB default. Three slots hold kset
`0xffff888100a6e400`, whose name reads `"module"`. Slot 1's container is a ring member; slot 2's
image address walks to another page. Slot 3, at physical `0x02f1a2b8` (5.06 MiB above
`init_task`) and image address `0xffffffff82f1a2b8` (image delta `0xffffffff80000000`), survives.
Pakunoda records that address, de-shifted, not the kset's.

**Pinned by.** `test_two_survivors_are_withheld_with_both_counts`; the binding of the step in
[`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py).

## Why the answer is unique

Two tests separate the global from the impostors, and each covers the other's
blind spot, so both run on every architecture.

**Not on the kset's own ring.** `kset->list` links exactly the kobjects whose
`kset` points back at it. A slot that is some kobject's `kset` member has its
container on that ring; the `.bss` global does not. The ring test compares
membership in physical space. A recycled page has a direct-map identity and a
fabricated image identity, and only the physical address is common to both.

**Image round-trip.** A slot genuinely in the kernel image satisfies
`walk(phys + image_delta) == phys`. A recycled page resolves somewhere else or
not at all. The code notes that x86_64 leaves freed init pages mapped in the
image alias, so there only the ring test can tell them apart. From 4.19 the
kernel does so only when PTI is off. With PTI,
[`free_kernel_image_pages`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/init.c#L937)
removes that mapping with
[`set_memory_np_noalias`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/mm/init.c#L961).
Up to 4.18,
[`free_initmem`](https://elixir.bootlin.com/linux/v4.18/source/arch/x86/mm/init.c#L776) keeps
the mapping with PTI too.

A ring that does not close is a refusal, never a pass: a truncated ring
accepts the impostors it never reached. The kset name is the only byte-level
check; Pakunoda sniffs no other field of the container.

### When it declines

- `MODULE_KSET_NO_BTF_WARNING`: BTF does not describe `kset`, `kobject` or
  `list_head` completely.
- `MODULE_KSET_NO_WALKER_WARNING`: Pakunoda could not build a verified
  page-table walk. There was no page-table root, the architecture gives no
  paging layout, the root did not translate, or no walk reproduced
  `init_task`'s mapping
  ([`_build_verified_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L209)).
  PAE x86_32 gives no paging layout.
- `MODULE_KSET_NOT_FOUND_WARNING`: no slot in the window points at a kset
  named `"module"`. The message gives the window size and whether it was
  measured or the default.
- `MODULE_KSET_MANY_KSETS_WARNING`: the candidate slots name more than one
  kset, so Pakunoda does not read the window in the kernel's own frame.
- `MODULE_KSET_RING_OPEN_WARNING`: the kobject ring did not close.
- `MODULE_KSET_AMBIGUOUS_WARNING`: zero or several slots survived both tests.

See [Kernel regimes](../../how-it-works/regimes.md) and the
[symbol index](index.md).

## Source and tests

- [`symbol_synthesis/modules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py) (`ModuleKsetStep`)
- [`recovery/kobject.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py)
- Tests: [`recovery/test_kobject.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
