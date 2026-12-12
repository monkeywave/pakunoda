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

`modules` is the list head that links every loaded kernel module. Volatility's
`linux.lsmod`, `linux.check_modules`, `linux.hidden_modules`, `linux.kthreads`,
`linux.kallsyms` and `linux.malware.modxview` all require it
(`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct list_head modules` defined in [`modules`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L76) |
| Used when | The symbol table does not name `modules`: `KALLSYMS_ALL=n` (text-only table) or `KALLSYMS=n`, with BTF or without it |
| Architectures | The `.data` scan and the ring walk have no architecture-specific step. The code routes need an instruction decoder, which exists for x86_64 and aarch64. The no-BTF carve has `struct module` layouts for 8-byte and 4-byte pointers. |
| Kernel versions | Any kernel whose BTF describes `struct module`. Without BTF, the carve in the last subsection never confirms a ring as the pipeline wires it. The `state` check accepts values 0 to 3 of `enum module_state`. 3.8 added [`MODULE_STATE_UNFORMED`](https://elixir.bootlin.com/linux/v3.8/source/include/linux/module.h#L206) (3); older kernels use only 0 to 2 ([`module_state`](https://elixir.bootlin.com/linux/v3.7/source/include/linux/module.h#L202)). |
| Pakunoda function | `symbol_synthesis.modules._recover_modules` (BTF path), `recovery.module_list.recover_modules_symbol` (no-BTF path) |

## What it is in the kernel

[`modules`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L76)
is a global `LIST_HEAD` in `.data`. Before 5.19 it was a `static` in `kernel/module.c`,
[`modules`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L92).
The loader links each new module into it with
[`list_add_rcu`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L2730)
through the module's own
[`module.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L412)
member.

Pakunoda relies on three members of
[`struct module`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L408):

- [`module.state`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L409),
  a [`module_state`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L318)
  value (LIVE, COMING, GOING or UNFORMED);
- [`module.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L412),
  the link into the ring;
- [`module.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L415),
  a `char` array of
  [`MODULE_NAME_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L35)
  bytes. Pakunoda computes that length as `64 - sizeof(unsigned long)`: 56 on a
  64-bit kernel, 60 on a 32-bit one.

The head itself lies in the kernel image. The `struct module` objects on its ring are
not: they live in module or vmalloc space, inside the memory the loader
allocates for each module. A page-table walk is the only way to read them.

Several functions take `&modules` in their code. Pakunoda reads
[`print_modules`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3386),
[`find_module_all`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L348),
[`find_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L304)
and the module kallsyms helpers by name. Two more paths reach such code by
address: the `/proc/modules` iterators
[`m_start`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L49) and
[`m_next`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L55)
(through
[`modules_op`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L112)),
and the callees of the exported
[`__symbol_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L1314) and
[`__symbol_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L778).

## How Pakunoda finds it

With BTF, `ModulesStep` reads the offsets of `module.list`, `module.name`, `module.state` and
`list_head.prev` from BTF and runs two independent routes. The `.data` scan looks for a
[`list_head`](../../reference/glossary.md#list-head) whose whole ring reads as loaded modules.
The code route decodes the functions that take `&modules` and confirms what they
[nominate](../../reference/glossary.md#nomination). Either route alone is enough; when both
answer they must agree. Without BTF a separate carve runs after the
[`__ksymtab`](../../reference/glossary.md#ksymtab) rung (last subsection below).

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

The steps below follow the chart: the scan and its ring walk, the code route and its
confirmation, then the reconciliation. The last subsection covers the no-BTF carve, which is a
different leg. Constants link to their rows in [Thresholds](../../reference/thresholds.md).

### The `.data` scan near `init_task`

**What is read.** Pointer-sized words of physical memory, read in 1 MiB chunks. The first stage
covers `init_task`'s physical address ±
[`_MODULES_LEGACY_RADIUS`](../../reference/thresholds.md#modules-legacy-radius) (4 MiB). Only
when that stage validates no ring does a second stage read the rest of the image's
[data window](../../reference/glossary.md#data-window)
([`_modules_scan_stages`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L355),
[`_data_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L37)).

The data window is `[_etext, _etext + 32 MiB)` when the table names `_etext`, cut at `_end` when it
names that too ([`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span)). Otherwise
it is `[init_task - 8 MiB, init_task + 20 MiB)`
([`_INIT_MM_SCAN_RADIUS`](../../reference/thresholds.md#init-mm-scan-radius),
[`_SCAN_SPAN`](../../reference/thresholds.md#kobject-scan-span)).
Each window must be a [linear window](../../reference/glossary.md#linear-window). When the `_etext`
window is not, the scan tries the `init_task` window. When neither is, the second stage reads
nothing.

**The check.** A slot is a candidate when it and the next word are both non-zero kernel
virtual addresses after tag masking
([`_kernel_pointer_pairs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L425)).
Its `next` must also pass
[`_first_entry_filter`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L244):
it is not image memory by rule 1 of the ring walk below. The translator must also give it a
[map regime](../../reference/glossary.md#map-regime): direct map, image or vmalloc.
The scan skips a slot whose `next` and `prev` both hold its own address, because an empty list
looks like every other empty list
([`_validating_module_heads`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L281)).
The slot's runtime address is its physical address plus the
[image delta](../../reference/glossary.md#image-delta), because the head is a static in `.data`.

**Why these values.** The 4 MiB radius is a heuristic bound, not calibrated. Too small, and
`modules` is found only through the data window. Too large, and more decoy heads are walked.
The two stages exist because the radius alone can miss the head: a
[sentinel](../../reference/glossary.md#sentinel) 4.2 MiB from `init_task` is found only by the window
([`TestDataWindowReach`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_modules_routes.py#L149)).
The second stage runs only when the first finds nothing, so a rival ring beyond a radius that
already validated one is never seen.

**Pinned by.** `TestScanRanges`, `TestDataWindowReach` and
[`TestScanStages`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_modules_routes.py#L212).

### The ring walk

**What is read.** For each candidate, the first entry's `prev` at
[`list_head.prev`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/types.h#L194)'s
BTF offset, then for every entry the members of
[`struct module`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L408):
[`module.state`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L409),
[`module.list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L412) and
[`module.name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L415).
The entries live in module space or vmalloc, so they are read through the verified page-table
walk.

**The check.** The first entry must lie outside the image and its `prev` must hold the
candidate's address
([`_linked_first_entry`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L502)).
Then [`_walk_module_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L128)
follows `next` and requires, of every entry:

1. it is not image memory: it lies outside the
   [kernel-image window](../../reference/glossary.md#kernel-image-window), or a verified walk maps
   it elsewhere than the image delta does. The second case can happen inside a wide derived window
   ([`_page_memo_in_image_by_walk`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/readers.py#L325));
2. it has not been seen before and translates to a physical address;
3. its name has a NUL at index 1 or later within `MODULE_NAME_LEN` bytes, and every byte before
   it is a letter, a digit, `_` or `-`
   ([`_MODULE_NAME_BYTES`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L55));
4. when BTF gives the offset of `state`, the 32-bit value there is at most
   [`MAX_MODULE_STATE`](../../reference/thresholds.md#module-max-state), 3
   ([`_has_module_state`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L106)).

The ring must return to the candidate within
[`_MAX_MODULE_RING`](../../reference/thresholds.md#module-ring-walk), 1024 entries. A stage
accepts at most one validating candidate; two or more refuse with `MODULES_AMBIGUOUS_WARNING`
([`_single_validating_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L309)).

**Why these values.** `MODULE_NAME_LEN` is
[`MAX_PARAM_PREFIX_LEN`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/moduleparam.h#L21),
`64 - sizeof(unsigned long)`: 56 bytes on a 64-bit kernel, 60 on a 32-bit one
([`_module_name_len`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/module_ring.py#L63)).
A wrong length would read a full-length name as unterminated and reject the ring. The state
bound is the last value of
[`module_state`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L318),
[`MODULE_STATE_UNFORMED`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L322).
The outside-the-image rule holds because the loader allocates every `struct module` in module
memory, never in the image. The name alphabet rejects a `task_struct.comm` such as
`kworker/0:1`; the state rejects rings such as USB FunctionFS `ffs_devices`, whose word there
holds a pointer. The 1024 bound only stops a walk over corrupt data.

![Code nominations counted per function and confirmed or refused, then the ring walk from the modules sentinel through struct module entries in module space and back](../../assets/diagrams/modules-nomination.svg)

**Pinned by.** [`TestWalkModuleRing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_module_ring.py#L296)
(the cap, an open ring, the `ftrace_events` decoy, members in the kernel image),
`TestScanForModulesListRejectsDecoy`, and
[`TestHasModuleState`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r249_modules_soundness.py#L169)
with `TestWalkModuleRingState` (the `ffs_devices` decoy).

### The code that takes `&modules`

**What is read.** The bodies of the functions in
[`MODULES_FUNCTIONS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L93),
read by name from the symbol table. Each one walks or searches the list:

| Function | Where it takes `&modules` (v6.12) | Older kernels |
|---|---|---|
| `print_modules` | [`print_modules`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3386-L3394), the oops "Modules linked in:" walk | `kernel/module.c` before 5.19 ([`print_modules`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L4574-L4582)) |
| `find_module_all` | [`find_module_all`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L348-L355), search by name | static before 5.19 ([`find_module_all`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L622-L629)), skipped where inlined |
| `find_symbol` | [`find_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L304-L322), export search | static on 5.10, where the walk sits in [`each_symbol_section`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L427-L457) |
| `module_get_kallsym` | [`module_get_kallsym`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/kallsyms.c#L383-L389) | `kernel/module.c` before 5.19 |
| `module_kallsyms_lookup_name` | through the static [`__module_kallsyms_lookup_name`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/kallsyms.c#L428-L441) | walks inline in [`module_kallsyms_lookup_name`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L4287-L4299) |
| `module_kallsyms_on_each_symbol` | [`module_kallsyms_on_each_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/kallsyms.c#L475-L484) | `kernel/module.c` before 5.19 |
| `lookup_module_symbol_name` | [`lookup_module_symbol_name`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/kallsyms.c#L358-L363) | `kernel/module.c` before 5.19 |
| `lookup_module_symbol_attrs` | not in v6.12; a missing name is skipped with a note | [`lookup_module_symbol_attrs`](https://elixir.bootlin.com/linux/v6.1/source/kernel/module/kallsyms.c#L387-L393) |

Two names are left out on purpose. `m_start`/`m_next` belong to several unrelated `seq_file`
iterators. `__module_address` searches `mod_tree`, not the list, on a kernel with
[`MODULES_TREE_LOOKUP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/Kconfig#L400);
without that option it walks the list
([`mod_find`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L311-L322)).

**The check.** The architecture's decoder decodes each body. An incomplete decode
nominates nothing, because the body was not seen to its end
([`_nominate_from`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L225)).
The selector takes every address the body builds (`lea`, `adrp`+`add`, an immediate
address) and every load of pointer width
([`_address_or_pointer_load`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L551)).
Both kinds count because a list walk does both: the loop-end compare builds `&modules`,
and the first step loads `modules.next`. Nominations are tallied as
`{address: number of distinct functions naming it}`
([`nominate_modules`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L528)).
A body also nominates every other address it builds (a lock, a notifier head), so a nomination
is only a candidate, not a vote.

**Architectures.** Only x86_64 and aarch64 have a decoder. On any other architecture each body
decodes as incomplete ("no decoder for …"), so the code route nominates nothing and only the
scan can answer.

**Pinned by.** [`test_code_anchored_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_modules.py#L54)
(`test_nominations_count_distinct_functions`, `test_absent_functions_are_noted`).

### Bodies reached by address under `KALLSYMS=n`

**What is read.** Only when no `MODULES_FUNCTIONS` name reads at all
([`named_modules_functions_absent`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L573)),
two chains supply bodies instead:

- **`/proc/modules`.** `init_net.proc_net->parent` must be an image object (`proc_root`). Among
  its children exactly one must be named `modules`. Pakunoda reads its open callback through
  [`proc_ops`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/internal.h#L44)`->proc_open`
  from 5.6, else through
  [`proc_fops`](https://elixir.bootlin.com/linux/v5.5/source/fs/proc/internal.h#L42)`->open`
  ([`OPEN_SLOTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_modules.py#L75)).
  The callback must be kernel text. That is
  [`modules_open`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L126),
  which calls [`seq_open`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L128)
  with `&modules_op` as its second argument. The address built into the second argument
  register must be the one `seq_operations` whose four callbacks are kernel text
  ([`modules_seq_operations`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/proc_modules.py#L212)).
  Its `.start` and `.next` are
  [`m_start`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L49-L52) and
  [`m_next`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/procfs.c#L55-L57), which
  take `&modules`.
- **`__symbol_get`.** Pakunoda reads the exported
  [`__symbol_get`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L1314) and
  [`__symbol_put`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L778)
  by name even without kallsyms. It reads their direct callees by address, at most
  [`MAX_CALLEES_PER_ENTRYPOINT`](../../reference/thresholds.md#modules-callees-per-entrypoint)
  (16) each, and keeps those that decode whole
  ([`callee_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L647)).
  Both reach `find_symbol`, which is then one body.

**The check.** Pakunoda labels each body with its chain, and the body nominates with the same
selector
([`nominate_modules_from_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L583)).
What it records per address is the set of chains, not a function count.

**Why the gate.** When even one listed function reads by name, only the named functions
nominate. The extra chains therefore never change an answer on a `KALLSYMS_ALL=n` kernel.

**Pinned by.** [`test_proc_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_proc_modules.py#L60)
(including the pre-5.6 `proc_fops` slot and the wrong-register decoy),
[`test_symbol_get_chain.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_symbol_get_chain.py#L76),
and `test_named_functions_absent_gate` in `test_code_anchored_modules_chains.py`.

### Confirming a nomination

**What is read.** For each nominated address, its `next` and `prev` words
([`_read_head`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L787)).

**The check** ([`_confirms_modules_head`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L772)).
The address must be pointer-aligned and in the kernel image by check 1 of
[the ring walk](#the-ring-walk), and both words must read. Then:

- a **non-empty** head is confirmed when the same ring walk as the scan accepts it; one
  nomination is enough, because the ring is the proof;
- an **empty** head (`next == prev ==` its own address) is confirmed only when at least
  [`MODULES_EMPTY_MIN_NOMINATIONS`](../../reference/thresholds.md#modules-empty-nominations)
  (2) distinct named functions nominate it. For bodies reached by address, a body from each
  chain in `REQUIRED_EMPTY_HEAD_CHAINS` (`proc_modules` and `symbol_get`) must nominate it
  instead. The two counts are not mixed.

Exactly one address must be confirmed. Two or more give "ambiguous: …". None gives "none of N
nominated addresses is a confirmed modules head", plus `MODULES_CHAINS_MISSING_NOTE` for an empty
head that only one chain named
([`recover_modules_by_xref`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/code_anchored.py#L711)).

**Why two.** A system with no module loaded leaves `modules` as the kernel initialised it,
[`LIST_HEAD(modules)`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L76):
both words point at the head itself. Every other empty static list head in `.data` has that
same shape. No byte of the head tells one apart from another, which is why the scan skips
them all. The code is the only evidence, and one body is weak evidence: any other empty list
head it touches gets the same nomination. Requiring two
distinct functions, or two independent chains, means a decoy must be built by two unrelated
bodies at the same address. The value 2 is the smallest count that asks for that agreement; no
measurement sets it.

**Worked example** (illustrative addresses). `print_modules`, `find_module_all` and
`find_symbol` each build `0xffffffff82b1c2d0`; one of them also builds `0xffffffff82b1c2a0`, the
address of some other object. The first reads `next = 0xffffffffc0a41008`,
`prev = 0xffffffffc06f2008`: not empty, so the ring walk decides, and accepts it. The second
does not head a ring of modules, so it is not confirmed. With no module loaded, the first would read
`next = prev = 0xffffffff82b1c2d0` and pass on its three nominations.

**Pinned by.** `test_empty_list_needs_two_nominating_functions`,
`test_single_nomination_of_an_empty_list_is_refused`, `test_two_confirmed_heads_are_ambiguous`
in [`test_code_anchored_modules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_modules.py#L68),
and [`test_code_anchored_modules_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_code_anchored_modules_chains.py#L70)
(one chain never publishes an empty head; `module_mutex` and the arm64 `module_notify_list`
anchor are rejected).

### Reconciling the two routes

**The check.** When the scan found exactly one ring or none,
[`_reconcile_modules_routes`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py#L395)
applies:

| Scan | Code route | Outcome |
|---|---|---|
| head S | head S | `modules` = S |
| head S | head C ≠ S | `MODULES_ROUTES_DISAGREE_WARNING` |
| head S | none | `modules` = S |
| none | head C | `modules` = C |
| none | none | the scan's refusal, then "Code xref: …" |

When the scan validated several rings,
[`_settle_ambiguous_modules_scan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py#L362)
publishes the code route's head only if it is one of those rivals. A confirmed head outside
the rivals adds `MODULES_XREF_OUTSIDE_RIVALS_NOTE` and the refusal stands. The scan's refusal
is `MODULES_WITHHELD_WARNING` when a page-table walker existed and `MODULES_UNREACHABLE_WARNING`
when none did.

**Why this rule.** The two routes prove different things. The scan proves that a `.data` slot
heads a ring of real modules. The code route proves that the kernel's own code uses that
address as the list. Either is enough on its own: the scan cannot see an empty list, and the
code route is absent where no function can be decoded. Two answers that differ mean one route
admitted an impostor, and nothing says which. The published address is
[de-shifted](../../reference/glossary.md#de-shift) into the
[link frame](../../reference/glossary.md#link-frame)
([`ModulesStep.run`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/modules.py#L450)).

![Schematic address lines for x86_64, arm64 and x86_32 with the kernel-image window on each; x86_64 module space starts above the window, or inside it on a 512 MiB build, and arm64 module space lies below it](../../assets/diagrams/kernel-image-window.svg)

**Pinned by.** [`TestAmbiguousScanAndXref`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_modules_routes.py#L296)
and [`TestCodeXrefRoute`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_modules_routes.py#L345)
(agreement, disagreement, the code route alone).

### Without BTF: the `struct module` carve

This leg is not in the chart. It runs only on the no-BTF leg, after the `__ksymtab` carve has
produced an image delta. It also needs a table that does not already name `modules`, unless
`--force-recovery ksymtab` is given
([`_attempt_modules_after_ksymtab`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L155)).

**What is read.** The whole dump, swept for the head region every `struct module` begins with,
at fixed offsets from
[`_MODULE_LAYOUTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_list.py#L151):

| Pointer size | `state` | `list` | `name` | name length |
|---|---|---|---|---|
| 8 bytes | 0 | 8 | 24 | 56 |
| 4 bytes | 0 | 4 | 12 | 60 |

Any other width refuses with `MODULE_LIST_UNKNOWN_LAYOUT_WARNING` before the sweep.

**The check.** A frame survives when `state <= 3` and both `list` words are kernel addresses.
Its name must start with a letter or `_`, use only `[A-Za-z0-9_-]` and end in a NUL within the
field
([`_collect_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_list.py#L385)).
The sweep stops at [`_MAX_CANDIDATES`](../../reference/thresholds.md#module-list-candidates)
(8192). Every candidate's `next` and `prev` that lands in the kernel-image window nominates a
head. Pakunoda orders the heads by how many candidates name them and walks the first
[`_MAX_HEAD_CANDIDATES`](../../reference/thresholds.md#module-list-head-candidates) (8)
([`_nominated_heads`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_list.py#L429)).

A head is confirmed only when its ring closes within
[`_MAX_RING_ENTRIES`](../../reference/thresholds.md#module-list-ring-entries) (1024) and is not
empty. Every hop's `prev` must point at the node before it, and every entry must read as a module
([`_confirm_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/module_list.py#L484)).

**What it can reach.** The pipeline passes a translator that answers nothing
(`va_to_phys=lambda _va: None`,
[`table_carves.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L111)).
The image delta reaches the head, but a ring node must lie outside the image window, so no node
can be translated. As wired, this branch therefore never confirms a ring. It ends in
`MODULE_LIST_NO_CANDIDATES_WARNING` when the sweep carves nothing, and in
`MODULE_LIST_NO_TRANSLATION_WARNING` when a walk reaches a node it cannot translate. Otherwise it
ends in `MODULE_LIST_RING_UNCONFIRMED_WARNING`, for example when every nominated head is empty.
Pakunoda records the outcome in the run metadata either way.

**Why these offsets.** The rows come from real builds (the 4-byte row from 2.6.26 and 4.19
profiles); they are not computed. `list` follows `state` across alignment padding, which depends
on the compiler, so a width without a row declines.

**Pinned by.** [`test_module_list.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_module_list.py#L656)
(`TestAbstention`: no translation, an empty ring, a garbage name; `TestLayoutTable` and
`TestRecoveryDeclinesOnAnUnknownWidth`).

## Why the answer is unique

Any static `list_head` in `.data` heads a consistent doubly-linked ring, so
the ring alone proves nothing. The walk adds the facts that only the module
list satisfies. `struct module` is never allocated in the kernel image, so a
member in the kernel image proves that the ring is not the module list. The
decoy that motivated this check is `ftrace_events`, whose `trace_event_call`
entries begin with their own `list`. A name must be a legal module name, which
rejects a `task_struct.comm` such as `kworker/0:1`. The `state` must be a small
enum value, which rejects rings such as USB FunctionFS `ffs_devices`,
whose slot at that offset holds a pointer.

Multiplicity is a finding, not a tie to break. The kernel has one `modules`
ring, so two validating rings mean the frame admits impostors and both are
refused. The code xref is independent evidence. When the scan validates several
rings, the xref only chooses among them and never adds a head outside that set.

### When it declines

Every refusal names its cause. Most say the symbol was
[withheld](../../reference/glossary.md#withheld), not merely absent.
`MODULES_NO_BTF_WARNING` says that the recovery was not attempted, and
`MODULE_LIST_NO_CANDIDATES_WARNING` says that `modules` was not recovered.

- `MODULES_NO_BTF_WARNING`: BTF does not describe `struct module.list` or
  `struct module.name`, so neither route runs.
- `MODULES_AMBIGUOUS_WARNING`: more than one candidate heads a ring whose every
  entry reads as a module, and the xref does not settle it.
  `MODULES_XREF_OUTSIDE_RIVALS_NOTE` is appended when the xref confirms a head
  that is not one of the rivals.
- `MODULES_ROUTES_DISAGREE_WARNING`: the scan and the xref each prove a
  different head.
- `MODULES_WITHHELD_WARNING`: a page-table walk was available, and still no
  ring read as loaded modules.
- `MODULES_UNREACHABLE_WARNING`: no ring validated and no verified page-table
  walk existed, so any `struct module` in vmalloc was unreadable. There was no
  page-table root, the architecture gave no paging layout, the root did not
  translate, or no walk reproduced `init_task`'s mapping
  ([`_build_verified_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L209)).
  PAE x86_32 gives no layout; AArch64 gives one only for 4 KiB pages at a
  39-bit or 48-bit VA.
- The xref adds notes: no candidate, `ambiguous`, or none of the nominated
  addresses confirmed. It also adds `MODULES_CHAINS_MISSING_NOTE` for an empty
  head seen by one chain only, and the `/proc/modules` or `__symbol_get` chain
  shortfall.

On the no-BTF path, `recover_modules_symbol` refuses with
`MODULE_LIST_UNKNOWN_LAYOUT_WARNING` (no layout for this pointer width) or
`MODULE_LIST_NO_CANDIDATES_WARNING`. It also refuses with
`MODULE_LIST_NO_TRANSLATION_WARNING` (the ring runs through vmalloc, which no
available translation reaches), `MODULE_LIST_RING_UNCONFIRMED_WARNING` or
`MODULE_LIST_AMBIGUOUS_WARNING`.

See [Kernel regimes](../../how-it-works/regimes.md) for when each path runs,
and the [symbol index](index.md) for the other recovered symbols.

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
