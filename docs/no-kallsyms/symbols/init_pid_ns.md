---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
source:
  - src/pakunoda/symbol_synthesis/namespaces.py
  - src/pakunoda/symbol_synthesis/sources.py
  - src/pakunoda/symbol_synthesis/pointer_chains.py
tests:
  - tests/unit/test_data_symbols_namespace_family.py
  - tests/unit/test_symbol_synthesis_binding.py
---

# `init_pid_ns`

`init_pid_ns` is the root PID namespace, the one host process IDs are numbered in; Volatility 3's
`linux.pidhashtable` requires it (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct pid_namespace init_pid_ns` defined in [`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79) |
| Used when | [kallsyms](../../reference/glossary.md#kallsyms) holds only text symbols and, from v6.10, `__start_`/`__stop_` section markers ([`KALLSYMS_ALL=n`](../../reference/glossary.md#kallsyms-all)) or there is no table (`KALLSYMS=n`). The symbol is `EXPORT_SYMBOL_GPL`ed, so the [`__ksymtab`](../../reference/glossary.md#ksymtab) carve often names it. When the symbol synthesis runs, the recovery uses that value as one of its sources, and the table keeps the carve's value. |
| Architectures | Any architecture with [BTF](../../reference/glossary.md#btf); nothing in the route is architecture-specific. |
| Kernel versions | Any kernel with BTF: 5.2 and later upstream, and the 4.18 releases that RHEL 8 backported BTF to. Upstream, the `thread_pid` source exists from 4.19; BTF without it leaves two sources. |
| Pakunoda function | `namespaces._recover_init_pid_ns`, run by `namespaces.PidUserNsStep` |

## What it is in the kernel

[`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79) is a static
[`struct pid_namespace`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L26)
exported by [`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L94). Its
initialiser sets [`level`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L83) to 0,
[`child_reaper`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L84) to `&init_task`
and [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L85) to
`&init_user_ns`. When PID 1 is created, `copy_process` makes it the
[`child_reaper`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2559).

Two kernel records, set by separate static initialisers, point at it from `init_task`:

- [`init_nsproxy.pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39),
  reached through [`init_task.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L132).
- [`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49), whose first
  [`upid.ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59) is `&init_pid_ns`.
  It is reached through
  [`init_task.thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L143).
  [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L68) is an array of
  [`struct upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50) embedded in
  [`struct pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L55), and entry
  0 is the outermost namespace.

Before 4.19 `task_struct` had no `thread_pid`; a task's pids lived in
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778).

## How Pakunoda finds it

1. Derive three readings, each a `DerivationSource` that carries either an address or the reason
   it has none:
    - `init_task.nsproxy -> nsproxy.pid_ns_for_children`;
    - `init_task.thread_pid -> pid.numbers[0].ns`, read at
      `offsetof(pid, numbers) + offsetof(upid, ns)` rather than by dereferencing `numbers`;
    - the symbol table's `init_pid_ns` (kallsyms or the `__ksymtab` carve), shifted back into the
      [live frame](../../reference/glossary.md#link-frame).
2. Silence every reading outside the [kernel-image window](../../reference/glossary.md#kernel-image-window)
   (the [residency gate](../../reference/glossary.md#residency-gate), `_only_if_image_resident`).
   A static global is an image address by construction.
3. At least two readings must answer and all that answer must agree
   ([corroboration](../../reference/glossary.md#corroboration), `_corroborate`).
4. Check the agreed address as a `pid_namespace`. `level` must read 0, and `child_reaper` must be a
   kernel pointer that translates or at least lies in a kernel mapping.
5. [De-shift](../../reference/glossary.md#de-shift) and publish it. The result also becomes a
   source for [`init_user_ns`](init_user_ns.md).

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A("nsproxy.pid_ns_for_children") --> R(residency gate)
    B("thread_pid: numbers[0].ns") --> R
    C(symbol table value) --> R
    R --> K{two agree?}
    K -->|yes| L{level 0, reaper?}
    L -->|yes| P[init_pid_ns, de-shifted]
    K -->|"0, 1 or a disagreement"| X[declined or withheld]
    L -->|no| X
```

## Details

The four subsections follow the chart. Every member offset on this page comes from BTF, through
[`btf_member_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L458). The recovery uses no layout-leg or donor offset.
Without a parsed BTF type table the symbol synthesis does not run at all. A no-BTF image then gets
`init_pid_ns` from another source, such as kallsyms, the `__ksymtab` carve or a
[donor](../../reference/glossary.md#donor). Constants link to
[Thresholds](../../reference/thresholds.md); this recovery has none of its own.

![Three words of init_task lead to init_struct_pid, init_cred and init_nsproxy. Routes 1 to 3 meet at init_pid_ns, and routes A, B and the symbol table meet at init_user_ns. At least two routes must answer, and all answers must agree](../../assets/diagrams/namespace-pid-user-routes.svg)

### Three readings, offsets from BTF

**What is read.** [`_init_pid_ns_sources`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L526)
builds the three readings in this order.

1. **Namespace assignment.** The word at
   [`task_struct.nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1151) in `init_task` is the
   pointer the [`init_net`](init_net.md) walk already read (`NsproxyChain.as_source`). From it,
   [`_dereference`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L184) reads
   [`nsproxy.pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L37). The kernel's
   initialiser sets it to [`&init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39).
2. **PID allocation.** [`_init_task_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L153)
   reads [`task_struct.thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1054), which `init_task`
   sets to [`&init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L143).
   [`_upid_zero_namespace`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L137) then reads one word
   at `pid + offsetof(pid, numbers) + offsetof(upid, ns)`
   ([`_upid_zero_ns_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L176)).
   [`numbers`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L68) is a flexible array of
   [`upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50) embedded in the struct, and
   [`upid.ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L52) is its namespace pointer.
3. **The symbol table.** [`_published_derivation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L446)
   takes the address that kallsyms or the `__ksymtab` carve gave the name, if any. It re-shifts
   that address from the [ISF](../../reference/glossary.md#isf)'s
   [link frame](../../reference/glossary.md#link-frame) into the live frame, so it compares
   directly with the two words read from memory.

The routes the code does **not** take: `task_active_pid_ns`, `cred` or `user_ns` back-links, and
`init_pid_ns.ns.inum`. Only these three readings exist.

**The check.** Each route either yields a kernel pointer or a named silence. A member BTF does not
describe gives *"BTF does not describe 'nsproxy.pid_ns_for_children'"* (or
*"… both 'pid.numbers' and 'upid.ns'"*). An owner that does not translate gives *"struct pid at …
did not translate to a physical address"*. A field that is not a kernel pointer gives
*"pid.numbers[0].ns (at +N) did not read as a kernel pointer"*. A silent owner passes its own
reason down, so the first failure is the one reported.

**Why entry 0, and why no stride.** For every `struct pid`, entry 0 names the outermost
namespace. `alloc_pid` fills the array from the task's own level
down to 0 ([`ns->level`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L194)). At each step it records the namespace and moves to its parent
([`numbers[i].ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L252-L253)), so index 0 is always the root.
`init_struct_pid` sets it statically to
[`&init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59). Reading index 0 needs no element size, so the
read stays correct whatever size `struct upid` has. No threshold is involved.

**Kernel versions.** The members moved three times, and BTF absorbs every move because it names the
members of the running build:

| Change | Before | From |
|---|---|---|
| `nsproxy.pid_ns` renamed `pid_ns_for_children` | [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30) (3.10) | [`pid_ns_for_children`](https://elixir.bootlin.com/linux/v3.11/source/include/linux/nsproxy.h#L34) (3.11) |
| `task_struct.pids[]` replaced by `thread_pid` and `pid_links[]` | [`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) (4.18) | [`thread_pid`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/sched.h#L782) (4.19) |
| `pid_namespace.proc_inum` folded into `struct ns_common` | [`proc_inum`](https://elixir.bootlin.com/linux/v3.18/source/include/linux/pid_namespace.h#L46) (3.18) | [`ns`](https://elixir.bootlin.com/linux/v3.19/source/include/linux/pid_namespace.h#L47) (3.19) |

The code tests no version. A kernel whose BTF lacks `thread_pid` loses route 2 through BTF's
silence and keeps the other two. In practice the vmlinux `.BTF` section needs
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377), which appeared in 5.2
([`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v5.2/source/lib/Kconfig.debug#L223)), so every upstream
kernel this route sees has `pid_ns_for_children` and `thread_pid`. The BTF leg also accepts 4.18
releases, because RHEL 8 backported BTF to them
([`_EARLIEST_BTF_CAPABLE_RELEASE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L63)).
On those kernels, BTF states which of the members exist. The `ns_common` move does not matter
here, because the code never reads `ns.inum`.

**Worked example** (illustrative values; x86_64 offsets of v6.12 with a 4-byte `spinlock_t`).
`init_task.nsproxy` reads `0xffffffff82a1f9a0`.
BTF puts `nsproxy.pid_ns_for_children` at `+0x20`; the word there reads `0xffffffff82a0f8c0`.
`init_task.thread_pid` reads `0xffffffff82a0f7a0`. BTF puts `pid.numbers` at `+0x70` and `upid.ns`
at `+0x8`, so the word at `0xffffffff82a0f7a0 + 0x78` reads `0xffffffff82a0f8c0`. The symbol table
holds no `init_pid_ns`, so route 3 is silent with *"'init_pid_ns' is not among the symbols this
dump yielded"*.

**Pinned by.** [`TestDerivationSteps`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L366)
(`test_upid_indexes_the_array_rather_than_dereferencing_it`,
`test_published_derivation_reshifts_into_the_runtime_frame`) and
[`test_a_pre_4_19_kernel_falls_back_to_nsproxy_plus_kallsyms`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L506).

### The residency gate

**What is read.** Only the three candidate addresses, compared with the runtime kernel-image
window. Intermediate hops (the `nsproxy` and `thread_pid` pointers) are not gated; only the final
answers are.

**The check.** [`_only_if_image_resident`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L110) keeps
a reading when `low <= va <= high`, both bounds inclusive. Otherwise it silences the reading with
`OFF_IMAGE_SILENCE`: *"it read as …, which is outside the kernel-image window [… , …]"*. With no
window it silences every answer with `NO_IMAGE_WINDOW_SILENCE`. The gate, its window per
architecture and the reason a static global must lie inside it are explained once, on
[`init_cred`](init_cred.md#the-residency-gate).

**Why.** [`init_pid_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L79) is a statically allocated global, so
its address is an image address by construction. A container's namespace is allocated from the
slab and lies in the [direct map](../../reference/glossary.md#direct-map). The gate only removes a
reading; it never promotes one or breaks a tie.

**Pinned by.** [`test_an_off_image_reading_is_dropped_rather_than_published`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L556)
and [`TestImageResidency`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L333).

### Two agreeing readings

**What is read.** The surviving readings, as a list of `(route, address)` pairs.

**The check** ([`_corroborate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py#L153)), in this order:

1. no reading answered: refuse with `CORROBORATION_NO_SOURCE_WARNING`, listing every silence;
2. the answering readings hold more than one distinct address: refuse with
   `CORROBORATION_DISAGREEMENT_WARNING`, listing the readings that answered;
3. exactly one reading answered: refuse with `CORROBORATION_SINGLE_SOURCE_WARNING`;
4. otherwise, two or three readings hold the same address: accept it.

`_corroborate` tests for a disagreement before it counts the readings. Two readings that differ
therefore give `CORROBORATION_DISAGREEMENT_WARNING`, not a single-source refusal.

**Why two.** Two is not a tuned number. It is the smallest count at which one reading can contradict
another. If one reading were enough, a wrong BTF offset or a stale pointer in a crash-time image
would publish the wrong object. Nothing would contradict it.

The routes are independent in the kernel's bookkeeping. Namespace assignment writes
`pid_ns_for_children` ([`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L96) in `create_new_namespaces`, for a new task),
and PID allocation writes `numbers[0].ns`. Neither writes the symbol table. For `init_task`,
separate static initialisers in two source files set both words. There is no tie-break: the code
does not pick the reading nearest some anchor, or the first in source order.

**Pinned by.** [`TestCorroborate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L258),
[`test_only_one_source_is_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L529) and
[`test_two_sources_that_disagree_are_refused`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L547).

### `level` and `child_reaper`

**What is read.** Two members of the agreed
[`pid_namespace`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L26), at their BTF offsets:
[`level`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L32) as an unsigned 32-bit word and
[`child_reaper`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid_namespace.h#L30) as a pointer. The walking
translator translates the agreed address and the reaper, PID 1's `task_struct`, which is a slab
object ([page tables](../../how-it-works/page-tables.md)). The walking translator is the verified
page-table walk when the run built one, and the arithmetic translator otherwise.

**The check** ([`_reject_implausible_pid_namespace`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L274)):

1. the agreed address must translate; otherwise `PID_NAMESPACE_UNREADABLE_WARNING`;
2. [`_reject_on_level`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L185): `level` must read,
   and must equal 0. An unreadable word gives `PID_NAMESPACE_UNREADABLE_WARNING`, any other value
   `PID_NAMESPACE_LEVEL_WARNING` with the value read;
3. [`_reject_on_child_reaper`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L213):
   `child_reaper` must read as a kernel pointer, and the check passes when it translates. When it does not,
   [`_reject_untranslatable_reaper`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py#L247) asks
   the translator's [map regime](../../reference/glossary.md#map-regime). An address in a kernel
   mapping is no evidence either way: an [LA57](../../reference/glossary.md#la57) image without a
   verified walk, for example, cannot place its direct map. Only an address in no kernel mapping
   makes the check refuse, with `PID_NAMESPACE_CHILD_REAPER_WARNING`. The translator can place an
   address in no kernel mapping only when [vmcoreinfo](../../reference/glossary.md#vmcoreinfo)
   publishes the vmalloc bounds; without them, every kernel address counts as mapped.

A member BTF does not describe skips its check rather than failing it.

**Why these values.** The initialiser sets [`level`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L83) to 0, and
`create_pid_namespace` gives every child namespace
[`parent_pid_ns->level + 1`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid_namespace.c#L77), so 0 is the root and
only the root. That is the check that rejects a container's PID namespace, which otherwise looks
the same.

The reaper check is deliberately weak. The initialiser points it at
[`&init_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L84), and the kernel later moves it to PID 1, a slab
task. A stronger test would refuse honest answers on partly captured images. No number is
involved. The code checks neither
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L85) against `init_user_ns` nor
[`ns.inum`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L86) against
[`PROC_PID_INIT_INO`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/proc_ns.h#L46) (`0xEFFFFFFC`).

**Worked example** (illustrative values; x86_64 offsets of v6.12 with a 4-byte `spinlock_t` and no
[RANDSTRUCT](../../reference/glossary.md#randstruct)). At `0xffffffff82a0f8c0`, BTF puts `level` at `+0x40` and
`child_reaper` at `+0x30`. `level` reads `0` and `child_reaper` reads `0xffff888100a8c000`, which
the walking translator translates. `init_pid_ns` is published, de-shifted by the
[slide](../../reference/glossary.md#slide).

**Pinned by.** [`test_a_non_zero_level_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L564),
[`test_an_implausible_child_reaper_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L572),
[`test_an_untranslatable_linear_map_child_reaper_is_no_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L588),
[`test_the_gates_are_skipped_when_btf_does_not_describe_them`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L600)
and [`TestLa57NamespaceFamily`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py#L890).

## Why the answer is unique

The three readings are independent in the kernel's own bookkeeping. `pid_ns_for_children` is
written when the namespace is assigned, `numbers[0].ns` when the PID is allocated, and the symbol
table touches neither. Two of them agreeing on one address is evidence, not repetition. The
residency gate and the structural checks can only remove an answer, never pick one from a
population, so no tie-break exists. The `level` check rejects a container's namespace, which
passes the `child_reaper` check too.

### When it declines

- `CORROBORATION_NO_SOURCE_WARNING`: none of the three readings produced an address; every
  silence is listed.
- `CORROBORATION_SINGLE_SOURCE_WARNING`: only one reading answered, "and one reading is not a
  recovery".
- `CORROBORATION_DISAGREEMENT_WARNING`: readings answered and disagree. Pakunoda reports this as a
  defect signal and never breaks it on proximity or source order.
- `OFF_IMAGE_SILENCE` / `NO_IMAGE_WINDOW_SILENCE` (inside the above): a reading lay outside the
  kernel-image window, or there was no window.
- `PID_NAMESPACE_UNREADABLE_WARNING`: the agreed address does not translate, or its `level` does
  not read.
- `PID_NAMESPACE_LEVEL_WARNING`: `level` is not 0.
- `PID_NAMESPACE_CHILD_REAPER_WARNING`: `child_reaper` is not a kernel pointer, or it does not
  translate and lies in no kernel mapping. A reaper that is in a kernel mapping but does not
  translate (an LA57 kernel without a verified walk) counts as no evidence. When BTF does not
  describe `level` or `child_reaper`, the code skips that check.

See [regimes](../../how-it-works/regimes.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/namespaces.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/namespaces.py)
- [`symbol_synthesis/sources.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/sources.py)
- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- Tests: [`test_data_symbols_namespace_family.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_data_symbols_namespace_family.py),
  [`test_symbol_synthesis_binding.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_symbol_synthesis_binding.py)
