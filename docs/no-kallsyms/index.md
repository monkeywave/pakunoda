# Symbols without kallsyms

How Pakunoda names the data symbols that a kernel without a full symbol table leaves unnamed.

Volatility 3 reads a Linux kernel through named globals. It needs the address of [`init_task`](../reference/glossary.md#init-task) to
list processes, of [`linux_banner`](../reference/glossary.md#banner-linux-banner) to match a profile, and of a page-table root to build
its address space. A kernel built without a full [kallsyms](../reference/glossary.md#kallsyms) table does not name these addresses
anywhere Pakunoda normally looks. This page explains where Pakunoda gets them instead and
which rules every recovery follows. The [symbol pages](symbols/index.md) then document each
symbol one at a time.

## Why symbols go missing

Two build options decide what kallsyms holds.

[`KALLSYMS`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1810) builds the
compressed symbol table into the kernel image at all. Without it there is no table to decode, and
the [vmcoreinfo](../reference/glossary.md#vmcoreinfo) note has no `kallsyms_*` lines. Kernels from v6.0 add those lines only when the
table exists
([`kallsyms_names`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L214-L215);
[`kallsyms_names`](https://elixir.bootlin.com/linux/v6.0/source/kernel/crash_core.c#L495-L496) at
v6.0), and older kernels never add them.

[`KALLSYMS_ALL`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1831) decides whether
the table names data as well as code. When it is off, the build tool's
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204) drops every
symbol outside the text and init-text ranges, unless
[`all_symbols`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L210) is set.
From v6.10, names beginning with
[`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) or `__stop_`
survive as section markers; v6.9 drops them too
([`symbol_valid`](https://elixir.bootlin.com/linux/v6.9/source/scripts/kallsyms.c#L207)). The table
then names text symbols and, from v6.10, those markers: `init_task`, `init_mm`, `init_files`,
`linux_banner` and the page-table root are all absent.

| Regime | What kallsyms holds | What is missing |
|---|---|---|
| `KALLSYMS_ALL=y` | every symbol | nothing, apart from a few aliases |
| [`KALLSYMS_ALL=n`](../reference/glossary.md#kallsyms-all) | text symbols, plus the `__start_`/`__stop_` section markers from v6.10 | every other data symbol |
| `KALLSYMS=n` | nothing | every symbol, and the [KASLR](../reference/glossary.md#kaslr) [slide](../reference/glossary.md#slide) that kallsyms gives |

See [Kernel regimes](../how-it-works/regimes.md) for how Pakunoda decides which [regime](../reference/glossary.md#regime) a dump is
in, and [kallsyms](../how-it-works/kallsyms.md) for how a full table is decoded.

## What Volatility 3 needs

The contract lives in
[`core/vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py).
`SYMBOL_REQUIREMENTS` lists every global Pakunoda knows how to type, with the [ISF](../reference/glossary.md#isf) type descriptor
dwarf2json emits for it. `PLUGIN_CONTRACTS` states, per plugin, which of those symbols must be
present.

The first contract to pass is the stacker's, because it runs before any plugin.
`volatility3.automagic.LinuxStacker` needs `linux_banner`, `init_task`, `init_mm` and `init_files`,
plus one page-table root out of `init_top_pgt`, `init_level4_pgt` or `swapper_pg_dir`.
`linux_banner` must also carry its bytes as base64 `constant_data`, because the stacker matches the
profile by scanning the image for them. A profile that fails this contract produces no rows for
any plugin. `linux.pslist.PsList` then needs `init_task` again, and the other plugins add their
own names (`modules`, `mod_tree`, `prog_idr`, `tty_drivers`, and so on).

So on a `KALLSYMS_ALL=n` or `KALLSYMS=n` kernel, recovering these names is not optional polish. It
decides whether Volatility loads the profile at all.

The converse holds too. Most recoveries are expensive, so each costly tier sits behind a
[demand gate](../reference/glossary.md#demand-gate): it runs only while a name on its list is
still missing. On a dump whose kallsyms already names everything, those tiers do not run. The
vmcoreinfo merge and the [BTF](../reference/glossary.md#btf) per-CPU and DATASEC adoption have no demand gate.
[The demand gate](#demand-gate) in Details states exactly which list each gate reads.

## Where names come from

Pakunoda fills the symbol table in tiers. kallsyms comes first. Each tier after it fills only the
names still missing.

### Generic name sources

Five sources can supply a name without knowing anything about the object behind it.

| Source | What it supplies | Module |
|---|---|---|
| vmcoreinfo `SYMBOL()` lines | the handful of names the note publishes, `swapper_pg_dir` and `init_uts_ns` among them | `core/vmcoreinfo.py` |
| `__ksymtab` carve | every exported symbol, `init_task` included | `recovery/ksymtab.py` |
| BTF per-CPU and DATASEC variables | per-CPU offsets such as `runqueues`, and globals BTF places | `pipeline_stages/percpu.py` |
| `System.map` in the page cache | lines of a map file someone once read | `recovery/system_map.py`, `recovery/system_map_residue.py` |
| [Donor](../reference/glossary.md#donor) profile | a related build's link address, proven against the dump | `donor_data_symbols.py` |

**vmcoreinfo.** The note's
[`VMCOREINFO_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L51)
lines carry runtime addresses. Pakunoda accepts a note only when it describes the running kernel,
then gap-fills its names and records them under `vmcoreinfo_adopted`. The note is merged before
the `__ksymtab` carve, because the carve needs the note's [image delta](../reference/glossary.md#image-delta) and the vet below needs the
note's names. See [vmcoreinfo](../how-it-works/vmcoreinfo.md).

**The [`__ksymtab`](../reference/glossary.md#ksymtab) carve.** Exports survive a kernel built without kallsyms, because
[`EXPORT_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/export.h#L68) depends
on module support, not on kallsyms. The final link adds the object that holds the exports only
with [`CONFIG_MODULES`](https://elixir.bootlin.com/linux/v6.12/source/scripts/link-vmlinux.sh#L71).
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L223) is one of the
exports.

Each export becomes a
[`struct kernel_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L35)
in the
[`__ksymtab`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L483)
section, and its name goes into
[`__ksymtab_strings`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L511).
The macro that emits both is
[`__KSYMTAB`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/export-internal.h#L40).
On architectures with 32-bit relative relocations, each field is
[`__KSYM_REF`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/export-internal.h#L20),
an offset from the field's own address. The kernel reads it back through
[`offset_to_ptr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/compiler.h#L235)
(see
[`kernel_symbol_name`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L253)).
The entry holds
[`value_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L37),
[`name_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L38) and
[`namespace_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L39).

![An array of struct kernel_symbol entries in __ksymtab, with illustrative names. Entry i holds three signed 32-bit offsets, each relative to its own field: value_offset leads to the function kfree in .text, name_offset to the string kfree in __ksymtab_strings, and namespace_offset to the one shared empty string that means no namespace. Notes below list the three layouts Pakunoda decodes and the one it does not.](../assets/diagrams/ksymtab-entry.svg)

`carve_ksymtab` decodes three layouts and keeps the one with the longest run of valid entries:
`abs64` (two absolute pointers), `prel32_v2` (two offsets) and `prel32_v3` (three offsets). On x86
and arm64 these are the layouts before 4.19, from 4.19 to 5.3, and from 5.4 (see
[The `__ksymtab` carve](#ksymtab-carve)). The carve works on physical addresses. The kernel image is
physically contiguous, so a self-relative offset gives the same answer on physical addresses as
on virtual addresses. That lets the carve *locate* a relative table without any address translation.
To *name* a virtual address it needs the image delta, the distance between kernel virtual and
physical addresses.

Finding the right strings blob is the hard part. A dump also holds every process's shared
libraries, whose `.dynstr` has the same shape, and BTF's string section is denser still. The carve
ranks candidates by density and then keeps the one that actually has an export table in front of
it. From v3.0 it also uses the linker's
[`SORT`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L485)
order ([`SORT`](https://elixir.bootlin.com/linux/v3.0/source/include/asm-generic/vmlinux.lds.h#L279)
at v3.0). `__ksymtab` and `__ksymtab_gpl` are each laid down in ascending name order, which lets
the carve extend a run across per-CPU exports that the value check had to break at. Before v3.0
the tables keep link order
([`__ksymtab`](https://elixir.bootlin.com/linux/v2.6.39/source/include/asm-generic/vmlinux.lds.h#L277)
at v2.6.39).

When the carve cannot name what it found, it returns a reason for the case: no
`__ksymtab_strings` blob, no `__ksymtab` array before it, a relative table located with no delta
to name it, a delta that named too few distinct symbols, or a candidate rejected because the delta
its location rests on named too few. The run warns only for the three cases that publish nothing,
as `__ksymtab rejected: …`. A table that is located but not named shows only as `named_count` 0
under `ksymtab_adopted`. The numbers behind each of these steps (how big the blob
must be, how far back the table is sought, how many entries must validate, how many names must
come out) are in [The `__ksymtab` carve](#ksymtab-carve) under Details.

**The delta vet.** Before the carve may name anything under an image delta,
`_vetted_carve_image_delta`
([`pipeline_stages/kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py))
reads that delta back. The delta comes from the vmcoreinfo note or, on 32-bit x86, from the fixed
[`PAGE_OFFSET`](../reference/glossary.md#page-offset). The vet translates `init_task`, and `init_uts_ns` and `linux_proc_banner` when the
release is known, and checks what it reads there
([The vetted carve delta](../how-it-works/kaslr.md#the-vetted-carve-delta) gives each check). Three
outcomes are recorded under `ksymtab_delta_vet`:

- `agreed`: at least one name reads back, so the delta is used.
- `withheld`: names were checkable and none read back. The carve then runs with no delta: a
  [PREL32](../reference/glossary.md#prel32) table is only located, and an `abs64` table derives its own. The
  warning `__ksymtab: image delta … withheld: nothing reads back at …` says so.
- `unchecked`: there was no name to check, so the delta is used unvetted.

**Per-CPU and DATASEC variables.** When BTF carries a `.data..percpu` DATASEC, it names every
[per-CPU variable](../reference/glossary.md#per-cpu-variable) declared with
[`DEFINE_PER_CPU`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L114)
and gives its offset. Not every BTF build has one: see
[Per-CPU symbols, what BTF says](../how-it-works/percpu.md#what-btf-says-about-them).
`_merge_percpu_datasec` adopts those names. What they become depends on the
run's [per-CPU convention](../reference/glossary.md#per-cpu-convention), which
[`_percpu_convention`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L123)
decides once per run:

| Convention | When | Per-CPU offsets |
|---|---|---|
| ZERO | x86_64 (zero-based on SMP kernels from v2.6.30 to v6.14), and the table holds no `__per_cpu_start` at a kernel address | published unchanged, as offsets; nothing is rebased |
| LINK | arm64 and [x86_32](../reference/glossary.md#x86-32) | rebased to an established [`__per_cpu_start`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1036) plus the offset, or all dropped under one warning |
| DECLINE | x86_64, but the table states `__per_cpu_start` at a kernel address | the BTF tier adopts nothing |

The frame step,
[`_resolve_percpu_frame`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L216),
acts only under LINK. It settles one base and rebases every pending offset, the carve's per-CPU
exports included; under ZERO and DECLINE it does nothing. See
[Per-CPU symbols](../how-it-works/percpu.md#details) for the base and its evidence. The same module
also places whole-image DATASEC globals.

**`System.map` in the page cache.** Distributions leave `/boot/System.map` on disk, and anything
that reads it leaves a copy in the page cache. That text is in the link frame, the frame the ISF
wants, so a line needs no KASLR arithmetic. `recovery/system_map.py` scores candidate windows and
leaves out a repeated name unless exactly one of its lines is globally linked. It [refuses](../reference/glossary.md#decline-refusal) a map
unless the table recovered so far holds at least 100 names and shares at least 100 with the map.
Of the shared names, 99 % must agree. `recovery/system_map_residue.py` judges the map page by page
instead, because a cached file is scattered across memory and `/boot` can hold another kernel's
map. A page is adopted only when its own lines agree with an independent oracle. A data-only page
must instead be sorted, contradict nothing, and sit between validated pages or oracle addresses in
one frame. The residue tier offers only data lines. Both tiers run on the BTF leg only, after every other tier
except the [post-merge tiers](../reference/glossary.md#post-merge-tier).

**Donor link address, proven against the dump.** On the no-BTF donor leg, a donor profile states
where a related build linked `linux_banner`, `init_task`, `init_mm`, `init_files` and
`swapper_pg_dir`. `derive_donor_data_symbols` places each link address in the dump through the
banner, `phys = banner_phys + (link − banner_link)`, so the slide cancels. It then proves each
address by reading the dump there. The banner bytes must match, and `init_task.comm` must name the
idle task (`swapper/0`, or bare `swapper` before v3.2 or without `CONFIG_SMP`). The `init_mm` check
assumes that `init_mm.mmlist` is an empty list, so its `next` points at itself. `init_files.fdt` must
point at its own `fdtab`, and `init_mm.pgd` must name the root. The two self-references also measure
the slide. The donor's link address is published unchanged, because Volatility adds the slide itself.
See [Donors](../usage/donors.md) and the [donor ladder](../no-btf/donor-ladder.md).

The `init_mm` self-reference can fail on a kernel that uses swap. When the kernel swaps out an
anonymous page, it links the `mm_struct` of each process that maps the page onto
[`init_mm.mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c#L1910). The
self-reference then measures a wrong slide. When that slide disagrees with the `init_files` slide,
or is negative or not page-aligned, the step adopts none of the five symbols.

### Symbol synthesis

The generic sources cannot reach a symbol nobody exports or publishes. For those, the synthesis in
[`symbol_synthesis/`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py)
recovers each object from what it is: where it sits, what points at it, what it contains, or which
code touches it.

Everything starts from **`init_task`**. When kallsyms does not name it, Pakunoda finds the idle
task in memory by its signature (see [init_task](../how-it-works/init-task.md)). Its physical
address and its words are then the fixed point every other recovery is positioned by. On the BTF
leg the member offsets come from BTF; on the no-BTF layout leg, `recovery/layout/derived.py`
derives `init_cred`, `init_files` and the `kthreadd` task from `init_task`'s own words, and
`init_mm` from the data word that holds the page-table root.

The recoveries fall into a few families:

| Family | Idea | Examples |
|---|---|---|
| Anchor | an object found by its own signature | `init_task`, `linux_banner` |
| Pointer chain | follow pointers out of `init_task` to a static global | `init_files`, `init_nsproxy`, `init_net`, `init_pid_ns` |
| Data scan | scan the image's data, either the [data window](../reference/glossary.md#data-window) or a window near `init_task`, for an object only one candidate fits | `iomem_resource`, `module_kset`, `sysctl_table_root` |
| List walk | walk a ring from a known member to its static [sentinel](../reference/glossary.md#sentinel) | `net_namespace_list`, `super_blocks`, `sched_classes` |
| [Fingerprint](../reference/glossary.md#fingerprint) | identify a table by the function addresses it holds | `socket_file_ops`, `sys_call_table` |
| [Code-anchored](../reference/glossary.md#code-anchored) | decode a function that touches the object and read its address operand | `log_buf`, `tty_drivers`, `ftrace_ops_list` |
| Post-merge | a cheap tier that runs on the merged table, after the synthesis | `_text`, `_etext`, the `*_seq_ops`, `tk_core` |

Code-anchored recovery needs an instruction decoder, and only x86_64 and aarch64 have one
(`arch/decode_x86_64.py`, `arch/decode_aarch64.py`). Every other architecture answers
`no_decoder`, so those routes decline there. The rule in `recovery/code_anchored.py` is that
instructions only *nominate* addresses; a value or structure check on what the address holds
*decides*. A listed function that is missing (inlined, removed by LTO, renamed) is skipped with a
note.

The steps run in one fixed order, `SYNTHESIS_ORDER` in
[`symbol_synthesis/synthesis.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py).
The translation, walker, readers and backstop phases (written `<translation>` and so on in the
tuple) publish nothing of their own.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    T(translation) --> I(image steps)
    I --> W(page-table walker)
    W --> N(namespace steps)
    N --> R(readers and reader steps)
    R --> M(module head)
    M --> L(late steps)
    L --> B[backstop]
```

| Phase | What runs |
|---|---|
| translation | the image translator (publishes nothing) |
| image steps | `init_files`, `init_mm` via `init_task.active_mm`, `swapper_pg_dir`, `init_net`, the one-hop globals |
| page-table walker | the verified page-table walk (publishes nothing) |
| namespace steps | `net_namespace_list`, then `init_pid_ns` and `init_user_ns` |
| readers and reader steps | the shared readers, then `idt_table` and `iomem_resource` |
| module head | `modules` |
| late steps | `mod_tree`, `module_kset`, the function tables, `super_blocks`, `sockfs_ops`, `proc_net`, `log_buf`, timekeeping, `sysctl_table_root`, `mount_hash`, the static objects, the `sys_call_table` end |
| backstop | records every demanded absence no step explained |

The order carries data. The image phase reads only the kernel image, through arithmetic
translation, because `init_task` and the globals one pointer away from it lie inside the
[kernel-image window](../reference/glossary.md#kernel-image-window). The
namespace steps and everything after them read slab objects, so they wait for a verified
page-table walk: on a `CONFIG_RANDOMIZE_MEMORY` or [LA57](../reference/glossary.md#la57) kernel the linear map's base is otherwise
unproven. `modules` hands `mod_tree` its head, and the `sys_call_table` end comes last so it sees
every address the synthesis published.

After the synthesis and the `System.map` tiers, the post-merge tiers run on the merged table: the
`/proc/net` objects, the timekeeper, the optional static objects, then `_text` and `_etext`.

## The rules every recovery follows

### Gap-fill only

Every tier below kallsyms adds names; none replaces one. `adopt_gap_symbols` in
[`core/symbol_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/symbol_merge.py)
keeps a name the table already has and takes only the absent ones. Where kallsyms and the
synthesis both answer and disagree, kallsyms wins the merge and a warning records the
disagreement.

### A unique answer, or a refusal

A recovery publishes an address only when exactly one candidate survives its checks. Two
survivors, or none, is a refusal. A wrong address under a well-known name is worse than no
address: Volatility dereferences it and prints something that looks like an answer. Each
symbol page has a section on why its answer is unique and when it declines. Two recoveries
publish with less checking than their siblings; [What is not checked](#validation-gaps) names them.

### Refusals are recorded

Every deliberate refusal of the synthesis goes to `metadata["symbol_refusals"]` as
`{symbol: reason}`. The post-merge tiers record their refusals in their own tier records (see the
table below). A warning reaches `result.warnings` only when the run actually needed the symbol,
so the metadata record is the one that also explains abstentions on dumps where kallsyms already
answered.

The last synthesis phase, `_backstop`, sweeps every demanded symbol (`SYNTHESIZABLE_SYMBOLS`)
that nobody produced or explained. It records the reason *"'…' was not recovered and no step recorded why"*.
That entry is a defect report about Pakunoda's own reporting, not a finding about the dump: some
precondition declined without naming itself. A `mod_tree` that was never sought is not swept
either. Where BTF lacks `struct mod_tree_root`, its step records its own refusal. Where the table
already names it, the step excuses it.

### Provenance stays in the run metadata

The ISF carries only what Volatility reads: a symbol's address and type, and the
`constant_data` of `linux_banner`. Pakunoda's provenance
block in `metadata.producer.pakunoda` is written by
[`pipeline_stages/provenance.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/provenance.py)
and records the profile mode, the slide, aliases and donor identity, not where each symbol came
from (see [ISF output](../how-it-works/isf-output.md)).

Where each name came from is in the run metadata, which `pakunoda extract --json` prints:

| Key | What it records |
|---|---|
| `vmcoreinfo_adopted` | names taken from the note |
| `ksymtab_adopted`, `ksymtab_delta_vet` | the carve's table and what its delta read back |
| `btf_percpu_adopted` | per-CPU names taken from BTF |
| `system_map_adopted`, `system_map_residue_provenance` | names taken from a page-cache `System.map` |
| `synthesized_symbols` | every address the synthesis produced, before kallsyms won the merge |
| `kallsyms_symbols_pre_merge` | what kallsyms held for those names before the merge |
| `symbol_refusals` | every refusal of the synthesis, with its reason |
| `proc_net_objects_provenance`, `timekeeping_objects_provenance`, `static_objects_tier`, `text_from_stext_tier`, `etext_tier` | what each post-merge tier adopted and why it refused |
| `static_object_provenance` | the route behind each optional static object |
| `donor_data_symbols` | donor-derived names and their witnesses |

`synthesized_symbols` exists because the merge hides the recovered value wherever kallsyms also
answered. Keeping both is what lets a recovery be compared against kallsyms on dumps that have the
answer.

### Testing a recovery against kallsyms

A recovery normally runs only when its symbol is missing, so on a dump with full kallsyms it never
runs and can never be checked. Two switches open that [gate](#demand-gate).

`pakunoda extract --force-recovery` runs named tiers even when nothing they supply is missing:
`synthesis`, `hardware`, `residue`, `page-cache-map`, `ksymtab`, `tracepoints` and `proc-net`, or
`all` (`forced_recovery.py`). Nothing is hidden and the merge stays gap-fill, so kallsyms still wins
every name. What the switch adds is a per-tier [cross-check](../reference/glossary.md#cross-check) against the emitted table, under
`forced_recovery_crosscheck_provenance`: per name, whether the tier agreed, disagreed, was the only
answer, or refused. A disagreement is also a warning.

`PakunodaConfig.verify_data_symbol_recovery` is the evaluation mode. It is a harness-only
configuration field: neither the CLI nor the Volatility 3 plugin offers it. It forces every memory-content
recovery to run (not the `__tracepoints_ptrs` carve or the page-cache `System.map` tier, whose
gates only `--force-recovery tracepoints` and `--force-recovery page-cache-map` lift) and hides the recovered names from the synthesis' own input, so kallsyms cannot
vote on the answer it later scores. The shared table, the demand gate and the merge still see
every name, so the control flow measured is the production one.

```console
$ pakunoda extract --force-recovery=synthesis,ksymtab --json dump.lime
```

## Details

The overview above leaves three mechanisms open: when a tier is allowed to run at all, what
numbers the `__ksymtab` carve has to meet before it names anything, and which recoveries publish
with less checking than the rest. The symbol pages link here for all three.

### The demand gate {#demand-gate}

**What is read.** The symbol table as the earlier tiers left it, and the list of names the tier
serves. Two lists serve most tiers.

The synthesis reads the families declared in
[`symbol_synthesis/families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L98).
A family with no `optional_set` is *demanded*
([`SymbolFamily.demanded`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L86)).
The union of their names is
[`SYNTHESIZABLE_SYMBOLS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py#L41),
28 names. The families in the three optional sets (`proc_net`, `timekeeping`, `static_objects`)
form
[`OPTIONAL_SYNTHESIZABLE_SYMBOLS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py#L92),
24 names, which never open this gate. The [symbol index](symbols/index.md#completion-targets)
lists both sets by family.

The table carves and the `System.map` tiers read
[`VOL3_REQUIRED_SYMBOLS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L121),
the names a complete Volatility 3 profile carries, through
[`unsatisfied_required_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L280).
The tuple is broader than the per-plugin contracts in `core/vol3_contract.py`: it also lists
names that no contract reads, such as `vmap_area_list`.

The two lists overlap but are not the same. 21 of the 28 demanded names are in
`VOL3_REQUIRED_SYMBOLS`. The other seven (`init_cred`, `init_fs`, `init_nsproxy`, `init_user_ns`,
`iomem_resource`, `mod_tree`, `sys_call_table`) are demanded by the synthesis without being on
that tuple.

**The check.** A name counts as missing only where the kernel can have it. Both lists excuse a
name the architecture cannot hold (`ArchDefinition.inapplicable_required_symbols`: arm64 has no
`idt_table`). They also excuse a name outside its release window (`SYMBOL_RELEASE_RANGES`). The
`*_seq_afinfo` window ends at 4.18, where those objects lose
[`seq_fops`](https://elixir.bootlin.com/linux/v4.17/source/include/net/tcp.h#L1755) (v4.17) and
Volatility reads the `*_seq_ops` instead. The objects themselves remain
([`tcp4_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3296)).

The synthesis also drops a name whose BTF
[config witness](../reference/glossary.md#config-witness) is absent, so `mod_tree` is demanded
only where BTF defines `struct mod_tree_root`
([`_synthesizable_here`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L71)).
The required-symbol check excuses a name whose alternative answer is complete instead: `prb`
answers for the `log_first_idx` trio, `init_top_pgt` for `init_level4_pgt`.

| Tier | Opens when | Lifted by |
|---|---|---|
| `init_task` anchor and synthesis | `init_task` is unnamed, or a demanded name is absent under every spelling ([`_symbols_absent_entirely`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L165), [gate](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L81)) | `synthesis` or `hardware` |
| `__ksymtab` carve | a required name is unsatisfied; on the BTF leg one of them must also be exported ([`KSYMTAB_SUPPLIABLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L175)) ([`_ksymtab_gate_open`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L205)) | `ksymtab` |
| `__tracepoints_ptrs` carve (no-BTF leg) | an unsatisfied required name is in [`TRACEPOINTS_SUPPLIABLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L194) ([`_tracepoints_gate_open`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L390)) | `tracepoints` only |
| `System.map` page-cache map | any required name is unsatisfied ([`_page_cache_map_wanted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L239)) | `page-cache-map` only |
| `System.map` residue | an unsatisfied required name is one the residue can supply | `residue` |
| post-merge object tiers (`/proc/net`, timekeeping, static objects) | a `BTFTypeTable` is present (the real `.BTF` one, or the research table under `--research`), the synthesis did not run, and a name of the tier's optional set is missing ([`_tier_demand`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py#L263)) | `proc-net` for the `/proc/net` tier; the timekeeping and static-object tiers have no flag |
| `_text` and `_etext` tiers | the name is missing and `_stext` is present, whether or not the synthesis ran ([`_merge_text_bound`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L94)) | no flag |

`TRACEPOINTS_SUPPLIABLE` holds the two table bounds, `__start___tracepoints_ptrs` and
`__stop___tracepoints_ptrs`, and neither is in `VOL3_REQUIRED_SYMBOLS`. So that gate never opens
on demand: the carve runs only under `--force-recovery tracepoints`.

A gate is lifted by
[`PakunodaConfig.lifts_demand_gate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/config.py#L132):
verification mode, or `--force-recovery` naming the tier (a tier from
[`FORCE_RECOVERY_TIERS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/forced_recovery.py#L26),
or `all`). Verification lifts the synthesis, hardware, `__ksymtab` and residue gates; the
tracepoints, page-cache map and `/proc/net` gates open only on their own `--force-recovery` flag.

**What a closed gate leaves behind.** Mostly nothing. A closed synthesis gate writes no
`synthesized_symbols`, no `symbol_refusals` and no `init_task_synthesis` timing; those keys
exist only once the synthesis ran. A closed `__ksymtab` gate writes no `ksymtab_adopted`. When
the BTF leg's export check closes it, a debug log line says why:
*"__ksymtab skipped: none of the N unsatisfied required symbols is EXPORT_SYMBOL'd (…)"*. When no
required name is missing at all, the gate closes without a log line. The tracepoints carve is the
exception. Its closed gate is recorded through
`_skip_tier`
([`table_carves.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L263-L264)):
a `tracepoints` timing of 0.0 and the warning *"__tracepoints_ptrs skipped: no unsatisfied
Vol3-required symbol is one the carve supplies (--force-recovery tracepoints runs it)"*.

**Why this rule.** Cost, not correctness. The merge is [gap-only](../reference/glossary.md#gap-only) in every case, so a tier that ran
needlessly cannot change a name kallsyms supplied. The gates exist because the tiers scan the
dump; the tracepoints carve sweeps the whole dump. A gate that opens on a name the tier cannot
supply pays that cost for nothing. That is why the tracepoints carve, and the `__ksymtab`
carve on the BTF leg, ask for a *suppliable* name rather than any missing one.

**Worked example** (illustrative). An x86_64 BTF kernel built with `KALLSYMS_ALL=n`: kallsyms
does not name `init_task`, `init_mm` or the other demanded names, which are all data objects. The
synthesis gate opens. `init_task` is in `KSYMTAB_SUPPLIABLE`, so the `__ksymtab` gate opens too.
The same kernel with `KALLSYMS_ALL=y`: every demanded name is present, `init_task` is known,
and no required name is unsatisfied. Neither gate opens, and the run metadata holds no
`symbol_refusals` key at all. `pakunoda extract --force-recovery synthesis` on that dump runs the
synthesis anyway and records the cross-check.

**Pinned by.**
[`TestKsymtabGate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r251_pipeline_stage_helpers.py#L76),
[`TestCostGate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_tracepoints.py#L148),
[`TestTheGateExcusesWhatAnArchitectureCannotHave`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L1557),
and the set snapshots in
[`test_catalog_snapshot.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_catalog_snapshot.py).

### The `__ksymtab` carve {#ksymtab-carve}

**What is read.** Physical bytes. The search first looks for anchor names near the settled banner
or across the whole dump. It then reads the `__ksymtab_strings` blob and up to 16 MiB before it, where `__ksymtab`, `__ksymtab_gpl` and the optional `__kcrctab` tables lie. The
entry layout depends on the kernel:

| Layout | Kernels | Entry | Source |
|---|---|---|---|
| `abs64` | before 4.19 on x86 and arm64; up to 5.3 without PREL32 | two pointers, value then name | [`kernel_symbol.value`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/export.h#L23), [`kernel_symbol.name`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/export.h#L24) (v4.18) |
| `prel32_v2` | 4.19 to 5.3 | two `s32` self-relative offsets, 8 bytes | [`value_offset`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/export.h#L62), [`name_offset`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/export.h#L63) (v4.19) |
| `prel32_v3` | 5.4 on | three `s32` offsets, 12 bytes, the third a namespace | [`namespace_offset`](https://elixir.bootlin.com/linux/v5.4/source/include/linux/export.h#L72) (v5.4), [`namespace_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L39) (v6.12) |

The relative layouts exist only under
[`CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/export.h#L44),
which arrived in 4.19. x86 (both widths) and arm64 select it unconditionally
([`HAVE_ARCH_PREL32_RELOCATIONS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L199),
[`HAVE_ARCH_PREL32_RELOCATIONS`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Kconfig#L184)).
So on x86 and arm64 the release alone picks the layout. An architecture without PREL32 keeps
absolute pointers, two up to 5.3 and three from 5.4
([`namespace`](https://elixir.bootlin.com/linux/v5.4/source/include/linux/export.h#L90)); no layout
decodes the three-pointer form. The carve does not trust a release, though. It decodes all three
layouts and keeps the longest run.

![The __ksymtab carve on a physical address line, labelled with the five steps: the strings blob on the right, a search window of at most 16 MiB before it that holds __ksymtab and __ksymtab_gpl, a located run of eight entries, the naming floor under an image delta, and the extension while names ascend with one reset at the gpl boundary. One prel32_v3 entry is enlarged: its name offset lands in the blob, and its value offset lands in the image segment outside the blob.](../assets/diagrams/ksymtab-carve-window.svg)

**The check.** Five steps, in order:

1. **Find the strings blob.** A candidate is a maximal run of `token\0` pairs with at least
   [`_MIN_TOKENS`](../reference/thresholds.md#ksymtab-min-tokens) = 64 tokens and at
   least [`_MIN_ANCHORS`](../reference/thresholds.md#ksymtab-min-anchors) = 2 of the anchor names
   `jiffies`, `printk`, `_printk`, `system_wq`, `__stack_chk_fail`, `kmalloc_caches` and
   `module_layout`
   ([`_STRINGS_ANCHORS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L95)).
   When the banner's physical position is settled, the search tries 8 MiB and then 64 MiB
   around it and adopts a banner-local blob only when it spells at least
   [`_KERNEL_BLOB_TOKENS`](../reference/thresholds.md#ksymtab-kernel-blob-tokens) = 1,024 tokens;
   otherwise it sweeps the whole dump.
2. **Find the table before it.** For each of the
   [`_MAX_TABLE_CANDIDATES`](../reference/thresholds.md#ksymtab-table-candidates) = 4 best-ranked
   blobs, the carve searches the
   [`_TABLE_SEARCH_BACK`](../reference/thresholds.md#ksymtab-table-search-back) = 16 MiB before the
   blob, clamped to the blob's dump segment
   ([`_search_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L981)),
   in 4-byte steps for PREL32 and pointer-size steps for `abs64`. The blob with the longest table
   wins, not the densest blob
   ([`_best_blob_with_a_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L547)).
3. **Validate entries.** An entry is valid when its name lands on a name in the blob and its value
   passes
   [`_value_gate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1385):
   inside the dump segment that holds the image, outside the strings blob, and, once a delta makes
   its virtual address known, inside the runtime
   [kernel-image window](../reference/glossary.md#kernel-image-window). A PREL32 field resolves
   as its own address plus the stored offset, so this works on physical addresses with no
   translation. Only `prel32_v3` admits a name that is the tail of a longer one, because the
   mergeable strings section came with it
   ([`_kernels_merge_name_tails`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1306)).
   A table is located by at least [`_MIN_RUN`](../reference/thresholds.md#ksymtab-min-run) = 8
   consecutive valid entries.
4. **Name it.** Names are published only when the run spells at least
   [`_MIN_NAMED_EXPORTS`](../reference/thresholds.md#ksymtab-min-named-exports) = 8 distinct names
   *and* those cover at least half its entries
   ([`_naming_is_sufficient`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1236):
   `named >= 8 and 2 * named >= entry_count`). When the naming fails, a PREL32 table keeps its
   located extent and loses its names; an `abs64` table, whose very location went through the
   delta, is dropped whole
   ([`_decline_naming`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L663)).
5. **Extend it.** The located run is extended outward while the names keep ascending, allowing
   [`_MAX_NAME_RESETS`](../reference/thresholds.md#ksymtab-max-name-resets) = 1 drop in order
   ([`_extend_by_name_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1799)).
   This reaches across per-CPU exports, which break the value check without ending the table.

**Where the image delta comes from.** PREL32 tables locate without a delta but can name nothing
without one, because naming means turning a physical value into a virtual address.
[`_carve_image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L230)
proposes one, in this order:

- **The vmcoreinfo note.** x86_64 states `NUMBER(phys_base)`, and the delta is
  `__START_KERNEL_map` minus it; arm64 states `NUMBER(kimage_voffset)` outright. The note's delta
  is withheld when the note states a non-zero `KERNELOFFSET` and no KASLR slide is established,
  because its runtime addresses could not be [de-shifted](../reference/glossary.md#de-shift)
  ([`_usable_note_image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L186)).
  Both legs merge the note before the carve runs, so the delta is there in one pass.
- **A build-time constant.** Only x86_32 has one: the image lives in the [direct map](../reference/glossary.md#direct-map), so the
  [image delta](../reference/glossary.md#image-delta) is `PAGE_OFFSET`, `0xc0000000`, at every
  load base
  ([`fixed_image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L348)).
  Any other `VMSPLIT` option sets another
  [`PAGE_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L1482-L1488), and
  the delta vet catches that when it has a name to check (see
  [KASLR](../how-it-works/kaslr.md#the-vetted-carve-delta)). x86_64 and
  arm64 have no such constant: their delta is a boot fact, so without a usable note the carve
  only locates.

Either delta then faces the delta vet described [above](#generic-name-sources) before the carve
names anything under it. `abs64` tables need neither source: given no delta, they derive their own
from a bounded sample. The sample holds at most [`_MAX_DELTA_PROBES`](../reference/thresholds.md#ksymtab-delta-probes) = 512
probes and [`_MAX_DELTA_HYPOTHESES`](../reference/thresholds.md#ksymtab-delta-hypotheses) = 4
distinct deltas.

**Why these values.** `_MAX_NAME_RESETS` is a kernel fact from v3.0. The linker emits each of
`__ksymtab` and `__ksymtab_gpl` from
[`___ksymtab`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L485)
input sections under `SORT`. The two are contiguous, so one read across both drops in order
exactly once. Before v3.0 the tables keep link order, so the extension stops at the second drop.
`_MIN_ANCHORS` is 2 because a real table can carry only two or three anchors, while userspace
blobs can carry four. `module_layout` needs `CONFIG_MODVERSIONS`, `__stack_chk_fail` needs
[`CONFIG_STACKPROTECTOR`](https://elixir.bootlin.com/linux/v6.12/source/kernel/panic.c#L827)
([`CONFIG_CC_STACKPROTECTOR`](https://elixir.bootlin.com/linux/v4.17/source/kernel/panic.c#L626)
up to v4.17), and `printk` and `_printk` exclude each other across the 5.15 rename.

The majority half of the naming floor follows from the decoding. A genuine table under the
correct delta names nearly every entry. An `abs64` name resolves through the delta, so a wrong
delta folds many entries onto one token. A PREL32 name does not depend on the delta at all. There
a constant delta error names every export at a wrong address, and the floor cannot see it.
The delta vet catches that case.

`_MIN_NAMED_EXPORTS`, `_MIN_TOKENS` and `_TABLE_SEARCH_BACK` are heuristic bounds, not
calibrated. Their rows in the
[thresholds registry](../reference/thresholds.md#export-crc-and-bug-tables) state what breaks if
each is too small or too large.

**Worked example** (illustrative addresses). An x86_64 6.x kernel, so `prel32_v3`, with the note
stating `phys_base = 0`, which gives a delta of `0xffffffff80000000`. An entry sits at physical
`0x0329a10c`. Its `value_offset` reads `-0x01a3a10c`, so the value is at physical `0x01860000`,
inside the image segment and below the blob. Its `name_offset`, read at `0x0329a110`, is
`+0x0003f1e0`, which lands on physical `0x032d92f0`, the start of `kfree\0` in the blob. The run
it belongs to holds 3,000 valid entries (illustrative) and spells 2,980 distinct names, so both
halves of the floor hold and `kfree` is published at `0x01860000 + 0xffffffff80000000 =
0xffffffff81860000`. Had the note's delta been wrong, `kfree` would still be named, at a wrong
address; reading `init_task` back through that delta is what withholds it.

The `__kcrctab` carve
([`recovery/kcrctab.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py))
runs on the no-BTF leg after the `__ksymtab` carve and pairs CRC *i* with export *i* of its run.
Its names come from the carve or from `__ksymtab_<name>` symbols. It is gated by its own
thresholds in the same registry group; see
[Modversions CRC](../reference/glossary.md#modversions-crc).

**Pinned by.**
[`TestValidationGates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ksymtab.py#L559)
(`test_seven_valid_entries_then_garbage_is_below_the_floor`),
[`TestNamingFloor`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ksymtab.py#L1034),
[`TestCrossLayoutVote`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ksymtab.py#L1173),
[`TestExportValuesAreNeverStrings`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ksymtab.py#L1776),
[`TestRunExtensionByNameOrder`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_ksymtab.py#L2449)
and, for the delta,
[`test_pipeline_ksymtab_delta_vet.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_delta_vet.py)
(`test_the_fixed_i386_delta_is_vetted_too`, `test_nothing_reading_back_withholds_and_warns`).

### What is not checked: `init_files` and `init_net` {#validation-gaps}

Most pointer-chain recoveries end in a
[residency gate](../reference/glossary.md#residency-gate): the answer for a statically linked
global must lie in the [kernel-image window](../reference/glossary.md#kernel-image-window), or it
is [withheld](../reference/glossary.md#withheld). Two do not. On the BTF route, `init_files` is
the word at `init_task.files`, published once it reads as a kernel pointer, without a residency
gate and without reading anything at the pointee; a unit test publishes a direct-map address that
way. `init_net` is reached through `init_task.nsproxy` and then `nsproxy.net_ns`, with no
residency gate on either hop, and the `nsproxy` word is followed before the `init_nsproxy` step
tests it. Both answers are right whenever `init_task` is the boot task, because the kernel
initialises those fields to `&init_files` and `&init_net`. No check of their own
catches a wrong `init_task`. The no-BTF layout leg's rule E′ and the donor route for
`init_files` do read the pointee. See [`init_files` Details](symbols/init_files.md#details) and
[`init_net` Details](symbols/init_net.md#details).

## Related pages

- [Recovered symbols](symbols/index.md), one page per symbol or family
- [Kernel regimes](../how-it-works/regimes.md)
- [init_task](../how-it-works/init-task.md)
- [vmcoreinfo](../how-it-works/vmcoreinfo.md)
- [KASLR](../how-it-works/kaslr.md) and [Address frames](../how-it-works/address-frames.md)
- [Layouts without BTF](../no-btf/index.md)
