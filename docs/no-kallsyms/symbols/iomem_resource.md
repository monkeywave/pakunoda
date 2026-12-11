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
| Used when | kallsyms does not name `iomem_resource`: `KALLSYMS_ALL=n` or `KALLSYMS=n`, with BTF. The symbol is exported, so the `__ksymtab` carve often names it. When the symbol synthesis runs, the recovery uses that value as one of its sources, and the table keeps the carve's value. |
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
   pointer-aligned slot. In a passing slot, `end` is an unbroken run of at least 32 set bits from
   bit 0 (`_IOMEM_MIN_END_BITS`) and `start` is 0. Its `parent` is NULL, and `name` points at the
   bytes `PCI mem\0`. Exactly one slot must pass.
3. **The children walk** (`_iomem_children_derivation`). It follows the candidate's `child`
   pointer and then the `sibling` chain, up to 4096 nodes. Every child must name the candidate as
   its `parent` and carry a printable name whose NUL falls within 256 bytes. At least two children must exist
   (`_IOMEM_MIN_CHILDREN`). This walk can only confirm the scan's address; it never offers another.
4. **The symbol table's own value** (`_published_derivation`), from kallsyms or the `__ksymtab`
   carve, shifted back into the runtime frame.
5. Each answer must lie inside the kernel image window (`_only_if_image_resident`). The address is
   published when two or more answers remain and all agree.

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
    G --> H{2+ agree?}
    H -->|yes| P[iomem_resource published]
    H -->|no, or any differ| X[refused]
```

## Details

The four subsections follow the chart: the scan, the children walk, the symbol table's value,
and the corroboration that weighs them
([`_recover_iomem_resource`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L489)). Constants link to their rows
in [Thresholds](../../reference/thresholds.md).

![Two struct resource slots in .data: ioport_resource fails the root test on its end and its name, iomem_resource passes; its children Reserved, System RAM and a PCI bus each name it as parent; three derivations are gated on the image window and must agree](../../assets/diagrams/iomem-resource-tree.svg)

### The scan for the one tree root

**What is read.** BTF first: the offsets of [`resource.start`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L22),
[`resource.end`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L23), [`resource.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L24)
and `resource.parent` ([`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L27))
([`_iomem_field_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L187)). The width of
[`resource_size_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L167) is taken as `end − start`, which must be 4
or 8. Then one physical read of `2 ×` [`_IOMEM_SCAN_RADIUS`](../../reference/thresholds.md#iomem-scan-radius)
(4 MiB) plus the struct's footprint, starting 4 MiB below `init_task`'s physical address
([`_read_iomem_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L376)). Every pointer-aligned slot in it
is a candidate start. For a slot that passes the `end`, `start` and `parent` tests, the 8 bytes
that `name` points at.

**The check** ([`_iomem_root_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L414)), cheapest test
first:

1. `end` is all ones, `2^n − 1`, with `n` at least
   [`_IOMEM_MIN_END_BITS`](../../reference/thresholds.md#iomem-min-end-bits) (32)
   ([`_is_all_ones`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L178)). When `end` is pointer-wide, the
   whole window's `end` words are unpacked at once and matched against the accepted values
   ([`_end_field_survivors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L448)).
2. `start` is 0.
3. `parent` is NULL.
4. `name` is non-NULL, translates, and points at exactly the bytes `PCI mem\0`
   ([`_IOMEM_ROOT_NAME`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L138),
   [`_names_iomem_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L472)).

Exactly one slot must pass. None gives `IOMEM_SCAN_NO_CANDIDATE_SILENCE`, two or more
`IOMEM_SCAN_AMBIGUOUS_SILENCE` with their physical addresses. The one slot's runtime address is
its physical address plus the [image delta](../../reference/glossary.md#image-delta). `flags`
and `desc` are not read: each extra member is one more a release could rename, and the four
tests already separate the two roots.

**Why these values.** The tests restate the initialiser:
[`iomem_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L43) is
`.name = "PCI mem"` ([`name`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L44)), `.start = 0`
([`start`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L45)), `.end = -1` ([`end`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L46)). On
x86, `setup_arch` narrows it to the CPU's physical address width,
[`iomem_resource.end`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L835) `= (1ULL << x86_phys_bits) − 1`,
still a run of ones. A root has no parent; [`request_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L274)
sets one on every child. The only other root,
[`ioport_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L35), also has `start == 0` and no parent, but its
`end` is [`IO_SPACE_LIMIT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/io.h#L343),
`0xffff` on x86 (16 bits), and its name is
[`"PCI IO"`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L36). The 32-bit floor sits between 16 and the narrowest
`end` a memory root can have, which is 32 bits on a 32-bit kernel without PAE. The two tests
that separate the roots are kept independent, so losing one would still leave the other. The
4 MiB radius is a heuristic bound, not calibrated: the code's comment reports
`iomem_resource` under 0.5 MiB from `init_task` on the validation corpus, but no measurement of
that distance is recorded. A smaller radius can miss the root on a larger build. A larger one
reads and tests more slots, and a second passing slot makes the scan refuse, not guess.

**Worked example** (illustrative). Two slots 64 bytes apart in `.data`: the first reads
`start 0`, `end 0xffff`, `parent NULL`, `name → "PCI IO"`, and fails on its `end`. The second
reads `start 0`, `end 0x3fffffffffff` (46 ones), `parent NULL`, `name → "PCI mem\0"`, and
passes. It is the only one, so it is the scan's answer.

**Pinned by.** [`TestScanForIomemResource`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L415)
(`test_ioport_resource_does_not_win`, `test_a_child_node_is_rejected_on_its_parent`,
`test_a_non_maximal_bound_is_rejected`, `test_two_roots_are_refused_rather_than_ranked`,
`test_an_implausible_field_width_is_refused`, `test_a_32_bit_bound_is_accepted`).

### The children walk

**What is read.** The offsets of `name`, `parent`, `sibling` and `child`
([`parent`, `sibling`, `child`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/ioport.h#L27)). Then the scan's candidate's
`child` pointer and, along the `sibling` chain, each top-level child's `parent` and `name`
([`_count_named_children`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L259)). Children live in slab or
memblock memory in the linear map, so these reads go through the verified page-table walker.

**The check** ([`_iomem_children_derivation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L201)). Every child
must name the candidate as its `parent` and carry a printable, NUL-terminated name within
[`_IOMEM_CHILD_NAME_MAX`](../../reference/thresholds.md#iomem-child-name-max) (256 bytes)
([`_child_defect`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/iomem.py#L287)). The chain must not loop, and every
pointer on it must read as a kernel address. The walk ends after
[`_IOMEM_MAX_CHILDREN`](../../reference/thresholds.md#iomem-max-children) (4,096) nodes, and
the count up to that point stands. At
least [`_IOMEM_MIN_CHILDREN`](../../reference/thresholds.md#iomem-min-children) (2) children
must exist. The walk answers with the scan's own address or stays silent; it never offers a
different one. With no scan answer it is silent with `IOMEM_CHILDREN_NO_CANDIDATE_SILENCE`.
What the names say is not checked: "System RAM" is not required.

**Why these values.** The back-pointers are evidence the scan never read. A genuine root is the
parent of each child [`request_resource`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L274) linked under it, while a
byte copy or a stale initialiser has no children that name it. Two children, not one, because
a single back-pointer could be coincidence and a booted kernel registers several ("System RAM",
"Reserved", the PCI windows). The walk refuses a loop on its own, so 4,096 only bounds a long
corrupt chain; a real top-level list holds far fewer. 256 bytes is a heuristic cap: device-tree platforms name resources after the device,
which can exceed 64 bytes, and a name longer than the cap silences the whole walk.

**Pinned by.** [`TestIomemChildrenDerivation`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L1046)
(`test_two_children_naming_the_root_confirm_it`, `test_one_child_is_too_few`,
`test_a_child_naming_another_parent_breaks_it`, `test_an_unprintable_child_name_breaks_it`,
`test_a_looping_chain_is_refused`).

### The symbol table's value

**What is read.** `iomem_resource` from the symbol table the run already has, from kallsyms or
from the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve, since the kernel exports it
([`EXPORT_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/kernel/resource.c#L49)). The table holds
[link-frame](../../reference/glossary.md#link-frame) addresses, so the value is moved back to
the runtime frame ([`_published_derivation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L446)).

**The check.** None beyond presence. It is silent when there is no table or the table lacks
the name. It touches no `struct resource`, which makes it independent of both structural
derivations.

**Pinned by.** [`TestIomemCorroboratedWithoutTheSymbolTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L1119)
(`test_children_cannot_outvote_a_disagreeing_symbol_table`).

### Corroboration

**The check.** Each answer first passes the residency gate
([`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110)): it must lie inside the
[kernel-image window](../../reference/glossary.md#kernel-image-window), or it is silenced with
`OFF_IMAGE_SILENCE`. When the architecture places no window, every answer is silenced with
`NO_IMAGE_WINDOW_SILENCE`. Then [`_corroborate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L153) publishes the
address only when at least two derivations answered and every answer is the same address
([corroboration](../../reference/glossary.md#corroboration)). No answer gives
`CORROBORATION_NO_SOURCE_WARNING`, one answer `CORROBORATION_SINGLE_SOURCE_WARNING`, and
differing answers `CORROBORATION_DISAGREEMENT_WARNING`. There is no tie-break.

**Why.** `iomem_resource` is a static in `.data`, an image address by construction. One
reading alone is not a recovery: a wrong BTF offset or a stale pointer would publish the wrong
object with nothing to contradict it. The scan and the walk agree whenever the
candidate has two children that name it, so the symbol is recovered without a symbol table. Because the
walk only confirms the scan, a symbol table that disagrees with the scan refuses the name
instead of being outvoted.

**Worked example** (illustrative). The scan answers `0xffffffff82a4c3c0`, the walk finds 14
children naming it, and the table lacks the name: two agreeing answers, so the address is
[de-shifted](../../reference/glossary.md#de-shift) and published. If the table instead held a
value 64 bytes lower, the three answers would disagree and the name would be refused.

**Pinned by.** `test_scan_plus_children_publish_without_a_symbol_table` in
[`TestIomemCorroboratedWithoutTheSymbolTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L1119),
and `test_the_two_iomem_derivations_agreeing_publishes_the_symbol` and
`test_one_iomem_derivation_alone_is_refused` in
[`TestTheThreeReachTheCaller`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_carved_symbols.py#L622).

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

An answer outside the kernel image is silenced with `OFF_IMAGE_SILENCE`, and every answer with
`NO_IMAGE_WINDOW_SILENCE` when the architecture places no window. The refusal recorded for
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
