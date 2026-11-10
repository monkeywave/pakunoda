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

`iomem_resource` is the root of the kernel's I/O memory resource tree, the tree behind
`/proc/iomem`. Volatility's `linux.iomem.IOMem` requires it (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct resource iomem_resource` defined in [`iomem_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L43) |
| Used when | The symbol table does not name `iomem_resource`: `KALLSYMS_ALL=n` or `KALLSYMS=n`, with BTF. The symbol is exported, so the `__ksymtab` carve often names it too, and then it is one of the agreeing sources. |
| Architectures | x86_64 and aarch64. The scan has no architecture-specific step, but it needs BTF for `struct resource` and the children walk needs the verified page-table walker. |
| Kernel versions | All BTF kernels. The `"PCI mem"` initialiser and the `start`/`end` layout are the same from 2.6 to 6.x. |
| Pakunoda function | `symbol_synthesis.iomem._recover_iomem_resource`, run by `IomemStep` |

## What it is in the kernel

[`iomem_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L43) is a
static [`struct resource`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L21)
in `.data`. Its initialiser sets `.name = "PCI mem"`, `.start = 0` and `.end = -1`. On x86,
[`setup_arch`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L729) narrows
`end` to the highest physical address the CPU can form
([`iomem_resource.end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L835)).
Its neighbour [`ioport_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L35)
is the only other tree root. It is named `"PCI IO"` and its `end` is the I/O port limit.

Every registered region ("System RAM", "Reserved", the PCI bus windows) is a child node.
[`request_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L274) links
it under the root and sets its `parent`. Pakunoda reads these members of `struct resource`:

- [`start`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L22) and
  [`end`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L23), the bounds;
- [`name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L24), a pointer to
  the label;
- [`parent`, `sibling`, `child`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L27),
  the tree links.

Nothing in the kernel points at the root. Following any pointer from a known object reaches a
child, and a child published under the root's name would make Volatility print one device's
window as the whole address space. The root is therefore found by its own contents.

## How Pakunoda finds it

`iomem_resource` is a corroborated symbol: it is published only when at least two independent
derivations answer and agree (`_corroborate` in `symbol_synthesis/sources.py`). There are three:
the `.data` scan (steps 1 and 2), the children walk (step 3) and the symbol table (step 4).

1. **The `.data` scan** (`_scan_for_iomem_resource`). BTF gives the offsets of `start`, `end`,
   `name` and `parent`. The distance from `start` to `end` gives the width of
   `resource_size_t`, which must be 4 or 8 bytes.
2. Pakunoda reads 4 MiB on either side of `init_task` (`_IOMEM_SCAN_RADIUS`) and tests every
   pointer-aligned slot. A slot passes when `end` is an unbroken run of at least 32 set bits
   (`_IOMEM_MIN_END_BITS`), `start` is 0, `parent` is NULL, and `name` points at the bytes
   `PCI mem\0`. Exactly one slot must pass.
3. **The children walk** (`_iomem_children_derivation`). It follows the candidate's `child`
   pointer and then the `sibling` chain, up to 4096 nodes. Every child must name the candidate as
   its `parent` and carry a printable name of at most 256 bytes. At least two children must exist
   (`_IOMEM_MIN_CHILDREN`). This walk can only confirm the scan's address; it never offers another.
4. **The symbol table's own value** (`_published_derivation`), from kallsyms or the `__ksymtab`
   carve, shifted back into the runtime frame.
5. Each answer must lie inside the kernel image window (`_only_if_image_resident`). The address is
   published when two or more answers remain and all agree.

```mermaid
flowchart TD
    A[BTF offsets of struct resource] --> B{end - start is 4 or 8?}
    B -->|no| D[scan silent]
    B -->|yes| C[read 4 MiB either side of init_task]
    C --> E{exactly one slot: start 0, all-ones end, NULL parent, PCI mem?}
    E -->|no| D
    E -->|yes| F[walk child and sibling chain]
    F --> G{at least 2 children name it as parent?}
    K[symbol table value] --> H
    G --> H{two or more image-resident answers agree?}
    D --> H
    H -->|yes| P[iomem_resource published]
    H -->|no| R[refused]
```

## Why the answer is unique

Each scan test rejects a different impostor. A child has a non-NULL `parent`, so only the two
roots pass that test. `ioport_resource` also has `start == 0` and no parent, but its `end` is
`0xffff`, which fails the 32-bit floor, and its name is `"PCI IO"`. The name pattern includes the
terminating NUL, so a longer name that begins with "PCI mem" cannot match. The code keeps the
`end` and name tests separate on purpose, so that losing one of them would still leave the other.

There is one I/O memory tree root, so a second slot that passes means the test is not
discriminating, and the scan refuses rather than prefer the candidate nearer `init_task`. The
children walk then checks the candidate by evidence the scan never read: the back-pointers its
children hold. A byte copy or a stale initialiser has no children that name it. Finally,
`_corroborate` has no tie-break. Two sources that disagree are a defect signal, not a choice.

### When it declines

Silences of the scan:

- `IOMEM_NO_BTF_SILENCE`: BTF does not describe one of `start`, `end`, `name` or `parent`. A
  pre-BTF kernel gets this silence rather than a guess.
- `IOMEM_ODD_FIELD_WIDTH_SILENCE`: `end` does not sit 4 or 8 bytes after `start`.
- `IOMEM_SCAN_UNREADABLE_SILENCE`: the window around `init_task` is not in the dump.
- `IOMEM_SCAN_NO_CANDIDATE_SILENCE`: no slot passes all four tests.
- `IOMEM_SCAN_AMBIGUOUS_SILENCE`: more than one slot passes.

Silences of the children walk:

- `IOMEM_CHILDREN_NO_CANDIDATE_SILENCE`: the scan did not answer, so there is nothing to test.
- `IOMEM_CHILDREN_NO_BTF_SILENCE`: BTF lacks `name`, `parent`, `sibling` or `child`.
- `IOMEM_CHILDREN_BROKEN_SILENCE`: a child's `parent` is not the candidate, its name is not a
  printable string, the sibling chain loops, or a pointer is unreadable.
- `IOMEM_CHILDREN_TOO_FEW_SILENCE`: fewer than two children name the candidate.

An answer outside the kernel image is silenced with `OFF_IMAGE_SILENCE`. The refusal recorded for
the symbol is then one of `CORROBORATION_NO_SOURCE_WARNING` (nothing answered),
`CORROBORATION_SINGLE_SOURCE_WARNING` (only one source answered, "one reading is not a recovery")
or `CORROBORATION_DISAGREEMENT_WARNING` (the sources disagree).

See [regimes](../../how-it-works/regimes.md) for when this recovery runs and the
[symbol index](index.md) for the other recovered symbols.

## Source and tests

- [`symbol_synthesis/iomem.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- Tests: [`test_data_symbols_carved_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
