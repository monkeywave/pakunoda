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
Volatility's `linux.check_modules` requires it, and `linux.lsmod`,
`linux.kthreads` and `linux.malware.modxview` read it when present
(`core/vol3_contract.py`). Without it `check_modules` raises `TypeError` and
prints only a header.

## At a glance

| | |
|---|---|
| Kernel object | `struct kset *module_kset` defined in [`module_kset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L947) |
| Used when | The symbol table does not name `module_kset`: `KALLSYMS_ALL=n` or `KALLSYMS=n`, with BTF |
| Architectures | x86_64 and aarch64. The scan itself has no architecture-specific step, but it needs a verified page-table walker. |
| Kernel versions | All kernels with sysfs module support; every offset comes from BTF. |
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
Built-in modules get the same assignment in
[`locate_module_kobject`](https://elixir.bootlin.com/linux/v6.12/source/kernel/params.c#L766).
Freed `__init` pages are also recycled by the slab allocator into the range
near `.bss`, so genuine pointers to the right kset can sit in the wrong place.

## How Pakunoda finds it

1. Decline at once unless BTF has every offset and a verified page-table walk
   exists.
2. Read a window upward from `init_task`'s physical address. The window is
   `__bss_stop - init_task` when the table names `__bss_stop` and the value is
   positive and at most 256 MiB, and 20 MiB otherwise.
3. Keep each pointer-aligned word that is a kernel address outside the image
   and points at a kset whose `kobj.name` reads `"module"`.
4. All surviving words must name the same kset.
5. Walk that kset's `list` ring of kobjects and record each member's physical
   address. The ring must close within 4096 nodes.
6. Keep only the slots that pass both tests below. Exactly one must remain.

```mermaid
flowchart TD
    A["BTF offsets + page-table walk"] --> B["Window above init_task<br/>(__bss_stop bound or 20 MiB)"]
    B --> C["Slots pointing at a kset<br/>whose kobj.name is 'module'"]
    C --> D{"one distinct kset?"}
    D -->|no| X1["withheld: many ksets"]
    D -->|yes| E{"kset->list ring<br/>closes?"}
    E -->|no| X2["withheld: ring open"]
    E -->|yes| F["Drop slots whose container<br/>is on the ring"]
    F --> G["Drop slots that fail the<br/>image round-trip"]
    G --> H{"exactly one left?"}
    H -->|yes| I["module_kset named"]
    H -->|no| X3["withheld: ambiguous"]
```

## Why the answer is unique

Two tests separate the global from the impostors, and each covers the other's
blind spot, so both run on every architecture.

**Not on the kset's own ring.** `kset->list` links exactly the kobjects whose
`kset` points back at it. A slot that is some kobject's `kset` member has its
container on that ring; the `.bss` global does not. Membership is compared in
physical space, because a recycled page has a linear-map identity and a
fabricated image identity, and only the physical address is common to both.

**Image round-trip.** A slot genuinely in the kernel image satisfies
`walk(phys + image_delta) == phys`. A recycled page resolves somewhere else.
The code notes that x86_64 leaves freed init pages mapped in the image alias,
so there only the ring test can tell them apart.

A ring that does not close is a refusal, never a pass: a truncated ring
accepts the impostors it never reached. The kset name is the only byte-level
check; no other field of the container is sniffed.

### When it declines

- `MODULE_KSET_NO_BTF_WARNING`: BTF does not describe `kset`, `kobject` or
  `list_head` completely.
- `MODULE_KSET_NO_WALKER_WARNING`: no verified page-table walk could be built
  (no `swapper_pg_dir`, or the walk did not reproduce `init_task`'s mapping).
- `MODULE_KSET_NOT_FOUND_WARNING`: no slot in the window points at a kset
  named `"module"`. The message gives the window size and whether it was
  measured or the default.
- `MODULE_KSET_MANY_KSETS_WARNING`: the candidate slots name more than one
  kset, so the window is not being read in the kernel's own frame.
- `MODULE_KSET_RING_OPEN_WARNING`: the kobject ring did not close.
- `MODULE_KSET_AMBIGUOUS_WARNING`: zero or several slots survived both tests.

See [Kernel regimes](../../how-it-works/regimes.md) and the
[symbol index](index.md).

## Source and tests

- [`symbol_synthesis/modules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py) (`ModuleKsetStep`)
- [`recovery/kobject.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kobject.py)
- Tests: [`recovery/test_kobject.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_kobject.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
