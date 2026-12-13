---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [data scan, list walk]
source:
  - src/pakunoda/symbol_synthesis/modules.py
  - src/pakunoda/symbol_synthesis/module_ring.py
  - src/pakunoda/recovery/code_anchored.py
  - src/pakunoda/recovery/proc_modules.py
  - src/pakunoda/recovery/module_list.py
tests:
  - tests/unit/test_data_symbols_module_ring.py
  - tests/unit/test_data_symbols_modules_routes.py
  - tests/unit/test_data_symbols_withheld_modules.py
  - tests/unit/test_r249_modules_soundness.py
  - tests/unit/recovery/test_code_anchored_modules.py
  - tests/unit/recovery/test_code_anchored_modules_chains.py
  - tests/unit/recovery/test_proc_modules.py
  - tests/unit/recovery/test_symbol_get_chain.py
  - tests/unit/recovery/test_module_list.py
---

# `modules`

The kernel links all loaded modules through a single list head, `modules`. Volatility requires
this symbol for `linux.lsmod`, `linux.check_modules`, `linux.hidden_modules`, `linux.kthreads`,
`linux.kallsyms` and `linux.malware.modxview` (see `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head modules` defined in [`modules`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L76) |
| Used when | The table omits `modules`, as with `KALLSYMS_ALL=n` (a text-only table) or `KALLSYMS=n`. Pakunoda has separate methods for kernels with and without BTF. |
| Architectures | The `.data` scan and the ring walk have no architecture-specific steps. Only x86_64 and aarch64 have the instruction decoder needed to examine the code. Without BTF, the carve uses fixed `struct module` layouts for 8-byte and 4-byte pointers. |
| Kernel versions | Any kernel for which BTF describes `struct module`. The current pipeline cannot confirm a ring without BTF. The `state` check accepts values from 0 to 3. Kernel v3.8 added [`MODULE_STATE_UNFORMED`](https://elixir.bootlin.com/linux/v3.8/source/include/linux/module.h#L206) (3) to `enum module_state`. Older kernels use only values 0 to 2 (see [`module_state`](https://elixir.bootlin.com/linux/v3.7/source/include/linux/module.h#L202)). |
| Pakunoda function | `symbol_synthesis.modules._recover_modules` (BTF path), `recovery.module_list.recover_modules_symbol` (no-BTF path) |

## What it is in the kernel

The kernel defines
[`modules`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L76) as a global
`LIST_HEAD` in `.data`. Before v5.19,
[`modules`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L92) was `static` in
`kernel/module.c`. To add a module to the list, the loader calls
[`list_add_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L2730) with
the address of the module's
[`module.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L412)
member.

Pakunoda examines three members of
[`struct module`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L408).

- The field
  [`module.state`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L409)
  contains a
  [`module_state`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L318)
  value (LIVE, COMING, GOING or UNFORMED).
- The member
  [`module.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L412)
  links the module into the ring.
- The field
  [`module.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L415) is
  a `char` array of
  [`MODULE_NAME_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L35)
  bytes. Pakunoda computes its length as `64 - sizeof(unsigned long)`. This gives 56 bytes on a
  64-bit kernel and 60 on a 32-bit kernel.

The head lies in the kernel image. For each module, the loader allocates memory in module or
vmalloc space. Consequently, Pakunoda must walk the page tables to read the `struct module`
objects on the ring.

Several functions refer to `&modules`. Pakunoda looks up
[`print_modules`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3386),
[`find_module_all`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L348),
[`find_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L304) and the
module kallsyms helpers by name. It can also locate functions by address. The `/proc/modules`
iterators [`m_start`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L49)
and [`m_next`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L55) are
accessible through
[`modules_op`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L112). A
second path follows the calls from the exported functions
[`__symbol_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L1314) and
[`__symbol_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L778).

## How Pakunoda finds it

The step `ModulesStep` needs the BTF offsets of `module.list` and `module.name`. If available,
it also uses the offsets of `module.state` and `list_head.prev`. With these offsets, Pakunoda
can locate the list in two ways.

The `.data` scan searches for a [`list_head`](../../reference/glossary.md#list-head) whose
entries all have the properties of loaded modules. Independently, Pakunoda decodes functions
that refer to `&modules` and checks the addresses they
[nominate](../../reference/glossary.md#nomination). One result suffices. If both methods return
an address, the addresses must agree.

Without BTF, a separate carve follows the [`__ksymtab`](../../reference/glossary.md#ksymtab)
step. We discuss this case at the end of the section.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    S(BTF module.list, module.name) --> A(scan .data near init_task)
    S --> C(decode code taking &modules, confirm)
    A --> B{rings validating?}
    B -->|one or none| E{routes agree?}
    B -->|several| G(xref head a rival?)
    C --> E
    C --> G
    E -->|agree, or one alone| F[modules, de-shifted]
    G -->|yes| F
    S -->|missing: not attempted| X[withheld or not attempted]
    E -->|disagree, or neither| X
    G -->|no| X
```

## Details

The chart shows how Pakunoda scans the data, walks the ring and checks references in the code.
We then describe how it reconciles the results. The last subsection covers the separate no-BTF
path. Each constant links to its entry in [Thresholds](../../reference/thresholds.md).

### The `.data` scan near `init_task`

**What is read.** Pakunoda reads pointer-sized words from physical memory in 1 MiB chunks. It
first searches within 4 MiB of the physical address of `init_task`
([`_MODULES_LEGACY_RADIUS`](../../reference/thresholds.md#modules-legacy-radius)). Only if no
ring passes the checks does it scan the remainder of the
[data window](../../reference/glossary.md#data-window) (see
[`_modules_scan_stages`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L355)
and
[`_data_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L37)).

If the table contains `_etext`, the window covers `[_etext, _etext + 32 MiB)`, subject to the
limit `_end` if known ([`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span)).
This range must form a [linear window](../../reference/glossary.md#linear-window). If `_etext`
is absent or the range fails this check, Pakunoda tries
`[init_task - 8 MiB, init_task + 20 MiB)` instead
([`_INIT_MM_SCAN_RADIUS`](../../reference/thresholds.md#init-mm-scan-radius) and
[`_SCAN_SPAN`](../../reference/thresholds.md#kobject-scan-span)). If neither range is linear,
the second stage reads nothing.

**The check.** After masking the tag bits,
[`_kernel_pointer_pairs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L425)
looks for two consecutive words that both contain non-zero kernel virtual addresses. The first
word, `next`, must also pass
[`_first_entry_filter`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L244).
Its target must lie outside image memory as defined in the first rule of the ring walk. In
addition, the translator must assign it a [map regime](../../reference/glossary.md#map-regime)
(direct map, image or vmalloc).

As the list head is a static object in `.data`, adding the
[image delta](../../reference/glossary.md#image-delta) to the physical address of the first word
gives the candidate's runtime address. If both `next` and `prev` point to this address, the list
is empty. The function
[`_validating_module_heads`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L281)
skips such lists because their contents cannot identify them.

**Why these values.** We use a radius of 4 MiB as a heuristic. A smaller radius can leave the
recovery of `modules` to the second stage, whereas a larger one increases the number of
unrelated lists to examine. The value has no empirical calibration.

In
[`TestDataWindowReach`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_modules_routes.py#L149),
the [sentinel](../../reference/glossary.md#sentinel) lies 4.2 MiB from `init_task`. Only the
second stage reaches it. Conversely, if the first stage finds a valid ring, the scan stops
before it can encounter any competing ring outside the radius.

**Pinned by.** `TestScanRanges`, `TestDataWindowReach` and
[`TestScanStages`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_modules_routes.py#L212).

### The ring walk

**What is read.** For each candidate, Pakunoda first reads `prev` in the first entry. It uses
the BTF offset of
[`list_head.prev`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L194) if
available. Otherwise, it reads the second pointer. For each
[`struct module`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L408) on
the ring, the walk examines
[`module.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L412),
[`module.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L415) and,
if its offset is known,
[`module.state`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L409). A
verified page-table walk makes the entries in module or vmalloc space accessible.

**The check.** The function
[`_linked_first_entry`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L502)
requires the first entry to lie outside image memory and its `prev` pointer to refer to the
candidate. The function
[`_walk_module_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L128)
then follows `next` and checks each entry.

1. **Check the mapping.** The entry must lie outside the
   [kernel-image window](../../reference/glossary.md#kernel-image-window) or a verified walk
   must map the address to a different physical page from the one the image delta gives. The
   latter can occur when the derived window extends into module space (see
   [`_page_memo_in_image_by_walk`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/readers.py#L325)).
2. **Check the address.** The entry must occur only once and translate to a physical address.
3. **Read the name.** Within `MODULE_NAME_LEN` bytes, the first NUL must occur at index 1 or
   later. Each preceding byte must be an ASCII letter, a digit, `_` or `-`
   ([`_MODULE_NAME_BYTES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L55)).
4. **Check the state.** If BTF supplies the offset of `state`,
   [`_has_module_state`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L106)
   reads an unsigned 32-bit value there. The maximum is 3
   ([`MAX_MODULE_STATE`](../../reference/thresholds.md#module-max-state)).

The walk must return to the candidate after at most 1024 entries
([`_MAX_MODULE_RING`](../../reference/thresholds.md#module-ring-walk)). The scan accepts a
single head. If more than one ring passes the checks,
[`_single_validating_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L309)
reports `MODULES_AMBIGUOUS_WARNING`.

**Why these values.** The kernel defines `MODULE_NAME_LEN` as
[`MAX_PARAM_PREFIX_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/moduleparam.h#L21),
i.e. `64 - sizeof(unsigned long)`. This gives 56 bytes on a 64-bit kernel and 60 on a 32-bit
kernel (see
[`_module_name_len`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L63)).
A shorter read could omit the NUL of a name that fills the field and invalidate the entire ring.
The state limit is the last value of
[`module_state`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L318),
[`MODULE_STATE_UNFORMED`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L322).

These checks exclude several unrelated lists. A `struct module` resides in memory that the
loader allocates outside the image. A task name such as `kworker/0:1` in `task_struct.comm`
contains characters that the module name check rejects. In the USB FunctionFS list
`ffs_devices`, the word at the offset of `state` contains a pointer. The limit of 1024 entries
bounds the walk if the ring is corrupt.

![Code nominations counted per function and confirmed or refused, then the ring walk from the modules sentinel through struct module entries in module space and back](../../assets/diagrams/modules-nomination.svg)

**Pinned by.** The cases in
[`TestWalkModuleRing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_module_ring.py#L296)
cover the limit, an open ring, the `ftrace_events` decoy and entries in the kernel image. The
class `TestScanForModulesListRejectsDecoy` checks the `ftrace_events` case and invalid names.
See
[`TestHasModuleState`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r249_modules_soundness.py#L169)
for the state check and `TestWalkModuleRingState` for the `ffs_devices` case.

### The code that takes `&modules`

**What is read.** Pakunoda uses the symbol table to locate the functions in
[`MODULES_FUNCTIONS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L93).
Each function walks or searches the module list.

| Function | Where it takes `&modules` (v6.12) | Older kernels |
|---|---|---|
| `print_modules` | [`print_modules`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3386-L3394) walks the list for the "Modules linked in:" line of an oops. | In `kernel/module.c` before v5.19 ([`print_modules`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L4574-L4582)). |
| `find_module_all` | [`find_module_all`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L348-L355) searches by name. | The function was static before v5.19 ([`find_module_all`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L622-L629)). Pakunoda skips it if the compiler inlined it and no separate body remains. |
| `find_symbol` | [`find_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L304-L322) searches the exported symbols. | In v5.10, the function was static and [`each_symbol_section`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L427-L457) walked the list. |
| `module_get_kallsym` | [`module_get_kallsym`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/kallsyms.c#L383-L389) | In `kernel/module.c` before v5.19. |
| `module_kallsyms_lookup_name` | The static function [`__module_kallsyms_lookup_name`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/kallsyms.c#L428-L441) performs the search. | [`module_kallsyms_lookup_name`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L4287-L4299) walks the list directly. |
| `module_kallsyms_on_each_symbol` | [`module_kallsyms_on_each_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/kallsyms.c#L475-L484) | In `kernel/module.c` before v5.19. |
| `lookup_module_symbol_name` | [`lookup_module_symbol_name`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/kallsyms.c#L358-L363) | In `kernel/module.c` before v5.19. |
| `lookup_module_symbol_attrs` | Absent in v6.12. Pakunoda records the missing name and continues. | [`lookup_module_symbol_attrs`](https://elixir.bootlin.com/linux/v6.1/source/kernel/module/kallsyms.c#L387-L393) |

The list omits the names `m_start` and `m_next` because several unrelated `seq_file` iterators
use them. It also excludes `__module_address`. With
[`MODULES_TREE_LOOKUP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/Kconfig#L400),
this function searches `mod_tree`. Only a kernel without the option walks the list here (see
[`mod_find`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L311-L322)).

**The check.** Pakunoda decodes each function according to the architecture. If decoding ends
prematurely,
[`_nominate_from`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L225)
returns no candidate. For each complete body,
[`_address_or_pointer_load`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L551)
collects the addresses that the code computes and the addresses from which it loads a
pointer-sized value. The former include the results of `lea`, an `adrp` and `add` pair and
immediate addresses.

Why are both types of reference relevant? To start a walk, the kernel loads `modules.next`. To
recognise the end of the list, it can compare the current entry with `&modules`. The function
[`nominate_modules`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L528)
records the number of distinct functions that refer to each address as
`{address: number of distinct functions naming it}`. A function can also refer to a lock or a
notifier head. Thus, Pakunoda must check each candidate, irrespective of the count.

**Architectures.** Only x86_64 and aarch64 have a decoder. On other architectures, each attempt
gives an incomplete result ("no decoder for …"). The `.data` scan is then the only method on the
BTF path that can return an address.

**Pinned by.** See `test_nominations_count_distinct_functions` and
`test_absent_functions_are_noted` in
[`test_code_anchored_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_modules.py#L54).

### Bodies reached by address under `KALLSYMS=n`

**What is read.** If the reader cannot obtain any function in `MODULES_FUNCTIONS` by name
([`named_modules_functions_absent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L573)),
Pakunoda can follow two chains to locate function bodies by address.

- **`/proc/modules`.** The pointer `init_net.proc_net->parent` must refer to `proc_root` in the
  kernel image. Exactly one child must have the name `modules`. Pakunoda reads its open callback
  through
  [`proc_ops`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L44)`->proc_open`
  from v5.6 onwards and through
  [`proc_fops`](https://elixir.bootlin.com/linux/v5.5/source/fs/proc/internal.h#L42)`->open` on
  earlier kernels (see
  [`OPEN_SLOTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_modules.py#L75)).
  The callback must lie in kernel text. This function,
  [`modules_open`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L126),
  passes `&modules_op` as the second argument to
  [`seq_open`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L128). Of
  the addresses that the code places in the second argument register, exactly one must identify
  a `seq_operations` object in the image whose four callbacks lie in kernel text
  ([`modules_seq_operations`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_modules.py#L212)).
  The `.start` and `.next` callbacks,
  [`m_start`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L49-L52) and
  [`m_next`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L55-L57), both
  refer to `&modules`.
- **`__symbol_get`.** Even without kallsyms, the exports can supply the names
  [`__symbol_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L1314) and
  [`__symbol_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L778).
  Pakunoda reads up to 16 direct callees per function
  ([`MAX_CALLEES_PER_ENTRYPOINT`](../../reference/thresholds.md#modules-callees-per-entrypoint))
  by address. It retains only complete bodies (see
  [`callee_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L647)).
  Both functions can call `find_symbol`, which then counts as one body.

**The check.** Pakunoda labels each function with the chain that led to it. The function
[`nominate_modules_from_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L583)
applies the same selector to these bodies, keeping the first body at each address. For each
candidate, it records the set of chains that refer to it.

**Why the gate.** As soon as one listed function is readable by name, Pakunoda uses only the
named functions. Thus, when a `KALLSYMS_ALL=n` table supplies a readable function, neither
additional chain affects the result.

**Pinned by.** See
[`test_proc_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_modules.py#L60)
for the `proc_fops` slot before v5.6 and the example that uses the wrong register. See also
[`test_symbol_get_chain.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_symbol_get_chain.py#L76)
and `test_named_functions_absent_gate` in `test_code_anchored_modules_chains.py`.

### Confirming a nomination

**What is read.** For each candidate address,
[`_read_head`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L787)
reads the two pointers `next` and `prev`.

**The check.** The candidate must be pointer-aligned and lie in the kernel image according to
the first rule of [the ring walk](#the-ring-walk). Both pointers must be readable. The remaining
checks in
[`_confirms_modules_head`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L772)
depend on whether the list is empty.

- **Non-empty list.** One nomination suffices if the ring passes the same checks as in the scan.
  Pakunoda can reuse the result of a previous walk.
- **Empty list.** Both `next` and `prev` point to the head itself. Either at least two distinct
  named functions
  ([`MODULES_EMPTY_MIN_NOMINATIONS`](../../reference/thresholds.md#modules-empty-nominations))
  must refer to the head, or each chain in `REQUIRED_EMPTY_HEAD_CHAINS` (`proc_modules` and
  `symbol_get`) must supply a body that refers to it. Pakunoda never combines evidence from the
  two alternatives.

The function
[`recover_modules_by_xref`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L711)
requires exactly one confirmed head. It reports "ambiguous: …" for two or more. If candidates
exist but none passes, the message reads "none of N nominated addresses is a confirmed modules
head". For an empty list that only one chain identified, the report also includes
`MODULES_CHAINS_MISSING_NOTE`.

**Why two.** When no modules are loaded, the initialiser
[`LIST_HEAD(modules)`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L76)
sets both pointers to the address of the head. Every other empty static list in `.data` has the
same layout. The scan therefore skips all empty lists.

Only the code can distinguish these heads. A single function may refer to several of them, so
its reference alone gives little evidence. Two is the smallest number of distinct functions or
independent chains that can agree on one address. We use this minimum without empirical
calibration.

**Worked example.** Suppose `print_modules`, `find_module_all` and `find_symbol` all compute
`0xffffffff82b1c2d0`. One function also computes `0xffffffff82b1c2a0` for another object. At the
first address, Pakunoda reads `next = 0xffffffffc0a41008` and `prev = 0xffffffffc06f2008`. The
list is non-empty. In this example, the walk confirms the ring of modules and rejects the second
address.

With no modules loaded, the first head would contain `next = prev = 0xffffffff82b1c2d0`. It
would still pass because three distinct functions refer to it.

**Pinned by.** See `test_empty_list_needs_two_nominating_functions`,
`test_single_nomination_of_an_empty_list_is_refused` and
`test_two_confirmed_heads_are_ambiguous` in
[`test_code_anchored_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_modules.py#L68).
The tests in
[`test_code_anchored_modules_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_modules_chains.py#L70)
also show that a single chain cannot confirm an empty list. They reject `module_mutex` and the
arm64 `module_notify_list` anchor.

### Reconciling the two routes

**The check.** If the scan finds at most one valid ring,
[`_reconcile_modules_routes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py#L395)
combines the results as shown below.

| Scan | Code route | Outcome |
|---|---|---|
| head S | head S | `modules` = S |
| head S | head C ≠ S | `MODULES_ROUTES_DISAGREE_WARNING` |
| head S | none | `modules` = S |
| none | head C | `modules` = C |
| none | none | The report gives the reason from the scan, followed by "Code xref: …". |

If several rings pass the scan,
[`_settle_ambiguous_modules_scan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py#L362)
accepts the head from the code only if it belongs to this set. A confirmed address outside the
set adds `MODULES_XREF_OUTSIDE_RIVALS_NOTE` and leaves the ambiguity unresolved.

If the scan finds no valid ring and the code supplies no head, the reason depends on the
availability of a page-table walker. Pakunoda reports `MODULES_WITHHELD_WARNING` with a walker
and `MODULES_UNREACHABLE_WARNING` without one.

**Why this rule.** The scan checks whether a slot in `.data` heads a ring of modules. References
in the kernel code show which address the kernel uses for the list. The scan cannot identify an
empty list, and the second method needs a decoder. Either result can therefore stand alone. If
the two addresses differ, there is no basis for choosing one of them. Before publication,
[`ModulesStep.run`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py#L450)
stores the [de-shifted](../../reference/glossary.md#de-shift) address in the
[link frame](../../reference/glossary.md#link-frame).

![Kernel-image windows on x86_64, arm64 and x86_32. On x86_64, module space starts above the window or, on a 512 MiB build, inside it. On arm64, module space lies below the window.](../../assets/diagrams/kernel-image-window.svg)

**Pinned by.** The cases in
[`TestAmbiguousScanAndXref`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_modules_routes.py#L296)
and
[`TestCodeXrefRoute`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_modules_routes.py#L345)
cover agreement, disagreement and a result from the code alone.

### Without BTF: the `struct module` carve

The chart omits this separate path. Without BTF,
[`_attempt_modules_after_ksymtab`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L155)
can run the module scan only after the `__ksymtab` carve supplies an image delta. If the table
already contains `modules`, Pakunoda skips the scan unless you specify
`--force-recovery ksymtab`.

**What is read.** Pakunoda scans physical memory for the first fields of a `struct module`. The
table gives the fixed byte offsets and name lengths from
[`_MODULE_LAYOUTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_list.py#L151).

| Pointer size | `state` | `list` | `name` | name length |
|---|---|---|---|---|
| 8 bytes | 0 | 8 | 24 | 56 |
| 4 bytes | 0 | 4 | 12 | 60 |

For any other pointer size, the function reports `MODULE_LIST_UNKNOWN_LAYOUT_WARNING` before it
reads the dump.

**The check.** The function
[`_collect_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_list.py#L385)
requires `state <= 3` and a kernel address in each of the two `list` pointers. A valid name
begins with a letter or `_`, contains only characters in `[A-Za-z0-9_-]` and ends with a NUL in
the field. The scan stops after 8192 candidates
([`_MAX_CANDIDATES`](../../reference/thresholds.md#module-list-candidates)).

Each `next` or `prev` pointer into the kernel-image window nominates a head. The function
[`_nominated_heads`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_list.py#L429)
orders the heads by decreasing nomination count and, for equal counts, by increasing address.
Pakunoda examines at most the first eight
([`_MAX_HEAD_CANDIDATES`](../../reference/thresholds.md#module-list-head-candidates)).

The function
[`_confirm_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_list.py#L484)
requires a non-empty ring. Each `prev` pointer must refer to the preceding node, and each entry
must have the properties of a module. The loop allows 1024 iterations
([`_MAX_RING_ENTRIES`](../../reference/thresholds.md#module-list-ring-entries)). As the test for
a return to the head occurs at the start of an iteration, at most 1023 module entries can
precede this final test.

**What it can reach.** The pipeline passes `va_to_phys=lambda _va: None` (see
[`table_carves.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L111)).
The image delta can translate the address of the head. However, each module must lie outside the
image window, where the delta does not apply. With this translator, the current pipeline cannot
reach a module and therefore cannot confirm a ring.

If the scan finds no candidates, Pakunoda reports `MODULE_LIST_NO_CANDIDATES_WARNING`. If a walk
encounters an address it cannot translate, the reason is `MODULE_LIST_NO_TRANSLATION_WARNING`.
Other failures, e.g. when every nominated list is empty, give
`MODULE_LIST_RING_UNCONFIRMED_WARNING`. Pakunoda records the outcome in the run metadata.

**Why these offsets.** The offsets come from kernel builds. For example, the 4-byte row comes
from profiles of kernels 2.6.26 and 4.19. The compiler can insert padding between `state` and
`list`. Thus, Pakunoda uses the recorded offsets and requires a row for the pointer size in
question.

**Pinned by.** In
[`test_module_list.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_module_list.py#L656),
`TestAbstention` covers failed translation, an empty ring and an invalid name. See also
`TestLayoutTable` and `TestRecoveryDeclinesOnAnUnknownWidth`.

## Why the answer is unique

Many static `list_head` objects in `.data` link consistent doubly linked lists. How can we
distinguish the module list? Consider `ftrace_events`. Each `trace_event_call` starts with its
own `list`, but an entry in the kernel image cannot be a `struct module`. This observation
motivated the check for image memory.

The name and state give two further checks. A task name such as `kworker/0:1` in
`task_struct.comm` contains invalid characters. A USB FunctionFS `ffs_devices` ring has a
pointer where we expect a small `state` value.

The kernel has one `modules` list. If the scan finds several plausible rings, it cannot choose
between them. The code references can resolve this ambiguity only by confirming one of the heads
that the scan found. An address outside this set cannot replace them.

### When it declines

Each refusal gives a reason. Most messages state why Pakunoda
[withheld](../../reference/glossary.md#withheld) the symbol. The warning
`MODULES_NO_BTF_WARNING` reports that the step could not run, whereas
`MODULE_LIST_NO_CANDIDATES_WARNING` reports that the carve did not recover `modules`.

- `MODULES_NO_BTF_WARNING` indicates that BTF lacks the offset of `struct module.list` or
  `struct module.name`. Neither BTF method runs.
- With `MODULES_AMBIGUOUS_WARNING`, several rings passed the scan and the code references did
  not resolve the ambiguity. If the code identifies a different head, Pakunoda adds
  `MODULES_XREF_OUTSIDE_RIVALS_NOTE`.
- `MODULES_ROUTES_DISAGREE_WARNING` indicates that the scan and the code each identified one
  head, but the addresses differ.
- Pakunoda reports `MODULES_WITHHELD_WARNING` if a page-table walker was available but the scan
  found no valid ring and the code supplied no head.
- `MODULES_UNREACHABLE_WARNING` indicates that the scan found no valid ring, the code supplied
  no head and no verified walker was available to read a `struct module` in vmalloc space. The
  page-table root may be missing or untranslatable, the architecture may lack a paging layout,
  or the walk may fail to reproduce the mapping of `init_task` (see
  [`_build_verified_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L209)).
  Pakunoda provides no layout for PAE on x86_32. On aarch64, it supports only 4 KiB pages with a
  virtual address width of 39 or 48 bits.
- The notes on code references distinguish "no candidate", `ambiguous` and a failure to confirm
  any of the nominated addresses. They can also identify the missing part of the `/proc/modules`
  or `__symbol_get` chain. If only one chain refers to an empty head, the report can include
  `MODULES_CHAINS_MISSING_NOTE`.

Without BTF, `recover_modules_symbol` reports `MODULE_LIST_UNKNOWN_LAYOUT_WARNING` for an
unsupported pointer size and `MODULE_LIST_NO_CANDIDATES_WARNING` for an unsuccessful scan. If
the ring passes through vmalloc and no translation reaches it, the function reports
`MODULE_LIST_NO_TRANSLATION_WARNING`. It can also report `MODULE_LIST_RING_UNCONFIRMED_WARNING`
or, if a caller supplies a translator and several rings qualify,
`MODULE_LIST_AMBIGUOUS_WARNING`.

See [Kernel regimes](../../how-it-works/regimes.md) for the conditions under which each method
runs. The [symbol index](index.md) lists the other symbols.

## Source and tests

- [`symbol_synthesis/modules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py)
- [`symbol_synthesis/module_ring.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py)
- [`recovery/code_anchored.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py)
- [`recovery/proc_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_modules.py)
- [`recovery/module_list.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_list.py)
- Tests: [`test_data_symbols_module_ring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_module_ring.py),
  [`test_data_symbols_modules_routes.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_modules_routes.py),
  [`test_data_symbols_withheld_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_withheld_modules.py),
  [`test_r249_modules_soundness.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r249_modules_soundness.py),
  [`recovery/test_code_anchored_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_modules.py),
  [`recovery/test_code_anchored_modules_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_modules_chains.py),
  [`recovery/test_proc_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_modules.py),
  [`recovery/test_symbol_get_chain.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_symbol_get_chain.py),
  [`recovery/test_module_list.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_module_list.py)
