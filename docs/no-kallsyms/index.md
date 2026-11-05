# Symbols without kallsyms

How Pakunoda names the data symbols that a kernel without a full symbol table leaves unnamed.

Volatility 3 reads a Linux kernel through named globals. It needs the address of `init_task` to
list processes, the address of `linux_banner` to match a profile, and a page-table root to build
its address space. A kernel built without a full kallsyms table does not name these addresses
anywhere Pakunoda would normally look. This page explains where Pakunoda gets them instead and
which rules every recovery follows. The [symbol pages](symbols/index.md) then document each
symbol one at a time.

## Why symbols go missing

Two build options decide what kallsyms holds.

[`KALLSYMS`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1810) builds the
compressed symbol table into the kernel image at all. Without it there is no table to decode, and
the vmcoreinfo note also loses its `kallsyms_*` lines.

[`KALLSYMS_ALL`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1831) decides whether
the table names data as well as code. When it is off, the build tool's
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204) drops every
symbol outside the text and init-text ranges, unless
[`all_symbols`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L210) is set.
Only names beginning with `__start_` or `__stop_` survive as section markers. The table then names
functions and nothing else: `init_task`, `init_mm`, `init_files`, `linux_banner` and the
page-table root are all absent.

| Regime | What kallsyms holds | What is missing |
|---|---|---|
| `KALLSYMS_ALL=y` | every symbol | nothing, apart from a few aliases |
| `KALLSYMS_ALL=n` | text symbols only | every data symbol |
| `KALLSYMS=n` | nothing | every symbol, and the KASLR slide kallsyms would give |

See [Kernel regimes](../how-it-works/regimes.md) for how Pakunoda decides which regime a dump is
in, and [kallsyms](../how-it-works/kallsyms.md) for how a full table is decoded.

## What Volatility 3 needs

The contract lives in
[`core/vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py).
`SYMBOL_REQUIREMENTS` lists every global Pakunoda knows how to type, with the ISF type descriptor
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
| `System.map` in the page cache | data lines of a map file someone once read | `recovery/system_map.py`, `recovery/system_map_residue.py` |
| Donor profile | a related build's link address plus a measured slide | `donor_data_symbols.py` |

**vmcoreinfo.** The note's
[`VMCOREINFO_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L51)
lines carry runtime addresses. Pakunoda accepts a note only when it describes the running kernel,
then gap-fills its names and records them under `vmcoreinfo_adopted`. The note is merged before
the `__ksymtab` carve, because the carve needs the note's image delta and the vet below needs the
note's names. See [vmcoreinfo](../how-it-works/vmcoreinfo.md).

**The `__ksymtab` carve.** Exports survive a kernel built without kallsyms, because
[`EXPORT_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/export.h#L68) depends
on module support, not on kallsyms.
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L223) is one of the
exports. Each export becomes a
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

![An array of struct kernel_symbol entries in __ksymtab. Entry i holds three signed 32-bit offsets, each relative to its own field: value_offset leads to the function kfree in .text, name_offset to the string kfree in __ksymtab_strings, and namespace_offset to an empty namespace string.](../assets/diagrams/ksymtab-entry.svg)

`carve_ksymtab` decodes three layouts and keeps the one with the longest run of valid entries:
`abs64` (before 4.19, two absolute pointers), `prel32_v2` (4.19 to 5.3, two offsets) and
`prel32_v3` (5.4 on, three offsets). It works on physical dump offsets. The kernel image is
physically contiguous, so a self-relative offset gives the same answer on physical offsets as on
virtual addresses. That lets the carve *locate* a relative table without any address translation.
To *name* a virtual address it needs the image delta, the distance between kernel virtual and
physical addresses.

Finding the right strings blob is the hard part. A dump also holds every process's shared
libraries, whose `.dynstr` has the same shape, and BTF's string section is denser still. The carve
ranks candidates by density and then keeps the one that actually has an export table in front of
it. It also uses the linker's
[`SORT`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L485)
order: `__ksymtab` and `__ksymtab_gpl` are each laid down in ascending name order, which lets the
carve extend a run across per-CPU exports that the value check had to break at.

When the carve cannot name what it found, it says so. The warnings name the case: no
`__ksymtab_strings` blob, no `__ksymtab` array before it, a relative table located with no delta
to name it, a delta that named too few distinct symbols, or a candidate rejected because the delta
its location rests on named too few.

**The delta vet.** Before the carve may name anything under an image delta,
`_vetted_carve_image_delta`
([`pipeline_stages/kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py))
reads that delta back. The delta comes from the vmcoreinfo note or, on 32-bit x86, from the fixed
`PAGE_OFFSET`. The vet translates `init_task`, and `init_uts_ns` and `linux_proc_banner` when the
release is known, and checks what it reads there. Three outcomes are recorded under
`ksymtab_delta_vet`:

- `agreed`: at least one name reads back, so the delta is used.
- `withheld`: names were checkable and none read back. The carve then runs located-only, and the
  warning `__ksymtab: image delta … withheld: nothing reads back at …` says so.
- `unchecked`: there was no name to check, so the delta is used unvetted.

**Per-CPU and DATASEC variables.** When BTF is present, its `.data..percpu` DATASEC names every
per-CPU variable declared with
[`DEFINE_PER_CPU`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L114)
and gives its offset. `_merge_percpu_datasec` adopts those names, then one frame step rebases every
per-CPU offset onto an established
[`__per_cpu_start`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1036),
or drops them all under one warning. The same module also places whole-image DATASEC globals.

**`System.map` in the page cache.** Distributions leave `/boot/System.map` on disk, and anything
that reads it leaves a copy in the page cache. That text is in the link frame, the frame the ISF
wants, so a line needs no KASLR arithmetic. `recovery/system_map.py` scores candidate windows,
leaves out any name that appears twice, and refuses a map whose names do not overlap the running
kernel's kallsyms well enough. `recovery/system_map_residue.py` judges the map page by page
instead, because a cached file is scattered across memory and `/boot` may hold another kernel's
map. A page is adopted only when its own lines agree with an independent oracle, or when it sits
between validated pages in one frame and contradicts nothing. Only data lines are ever adopted.
This is the lowest-priority tier and runs last.

**Donor link address plus a measured slide.** On the no-BTF donor leg, a donor profile states
where a related build linked `linux_banner`, `init_task`, `init_mm`, `init_files` and
`swapper_pg_dir`. `derive_donor_data_symbols` adds the measured slide and then proves each address
by reading the dump there: the banner bytes, `comm` reading `swapper/0`, an empty `init_mm.mmlist`,
`init_files.fdt` pointing at its own `fdtab`, and `init_mm.pgd` naming the root. See
[Donors](../usage/donors.md) and the [donor ladder](../no-btf/donor-ladder.md).

### Symbol synthesis

The generic sources cannot reach a symbol nobody exports or publishes. For those, the synthesis in
[`symbol_synthesis/`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py)
recovers each object from what it is: where it sits, what points at it, what it contains, or which
code touches it.

Everything starts from **`init_task`**. When kallsyms does not name it, Pakunoda finds the idle
task in memory by its signature (see [init_task](../how-it-works/init-task.md)). Its physical
address and its words are then the fixed point every other recovery is positioned by. On the BTF
leg the member offsets come from BTF; on the no-BTF layout leg, `recovery/layout/derived.py`
derives `init_cred`, `init_files`, `init_mm` and the `kthreadd` task from `init_task`'s own words.

The recoveries fall into a few families:

| Family | Idea | Examples |
|---|---|---|
| Anchor | an object found by its own signature | `init_task`, `linux_banner` |
| Pointer chain | follow pointers out of `init_task` to a static global | `init_files`, `init_nsproxy`, `init_net`, `init_pid_ns` |
| Data scan | scan the image's data window for an object only one candidate fits | `iomem_resource`, `module_kset`, `sysctl_table_root` |
| List walk | walk a ring from a known member to its static sentinel | `net_namespace_list`, `super_blocks`, `sched_classes` |
| Fingerprint | identify a table by the function addresses it holds | `socket_file_ops`, `sys_call_table` |
| Code-anchored | decode a function that touches the object and read its address operand | `log_buf`, `tty_drivers`, `ftrace_ops_list` |
| Post-merge | a cheap tier after the merge, for one optional plugin | `_text`, `_etext`, the `*_seq_ops`, `tk_core` |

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
flowchart TD
    T["translation phase<br/>image translator"] --> I["image phase<br/>init_files, init_mm.active_mm,<br/>swapper_pg_dir, init_net, one_hop_globals"]
    I --> W["walker phase<br/>verified page-table walk"]
    W --> N["namespace steps<br/>net_namespace_list, pid_user_ns"]
    N --> R["readers phase<br/>shared readers"]
    R --> H["reader steps<br/>idt_table, iomem_resource"]
    H --> M["module heads<br/>modules, then mod_tree"]
    M --> L["late steps<br/>module_kset, function_tables, super_blocks,<br/>sockfs_ops, proc_net, log_buf, timekeeping,<br/>sysctl_table_root, mount_hash, static_objects,<br/>sys_call_table_end"]
    L --> B["backstop phase<br/>record every unexplained absence"]
```

The order carries data. The image phase reads only the kernel image, through arithmetic
translation, because `init_task` and the globals one pointer away from it are image-resident. The
namespace steps and everything after them read slab objects, so they wait for a verified
page-table walk: on a `CONFIG_RANDOMIZE_MEMORY` or LA57 kernel the linear map's base is otherwise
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
address: Volatility would dereference it and print something that looks like an answer. Each
symbol page has a section on why its answer is unique and when it declines.

### Refusals are recorded

Every deliberate refusal goes to `metadata["symbol_refusals"]` as `{symbol: reason}`. A warning
reaches `result.warnings` only when the run actually needed the symbol, so the metadata record is
the one that also explains abstentions on dumps where kallsyms already answered.

The last synthesis phase, `_backstop`, sweeps every demanded symbol (`SYNTHESIZABLE_SYMBOLS`)
that nobody produced or explained. It records the reason *"'…' was not recovered and no step recorded why"*.
That entry is a defect report about Pakunoda's own reporting, not a finding about the dump: some
precondition declined without naming itself. A `mod_tree` that was never sought, because BTF
lacks `struct mod_tree_root` or the table already names it, is not swept.

### Provenance stays in the run metadata

The ISF carries only what Volatility reads: a symbol's address and type. Pakunoda's provenance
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
| `symbol_refusals` | every refusal, with its reason |
| `static_object_provenance` | the route behind each optional static object |
| `donor_data_symbols` | donor-derived names and their witnesses |

`synthesized_symbols` exists because the merge hides the recovered value wherever kallsyms also
answered. Keeping both is what lets a recovery be compared against kallsyms on dumps that have the
answer.

### Testing a recovery against kallsyms

A recovery normally runs only when its symbol is missing, so on a dump with full kallsyms it never
runs and can never be checked. Two switches open that gate.

`pakunoda extract --force-recovery` runs named tiers even when nothing they supply is missing:
`synthesis`, `hardware`, `residue`, `page-cache-map`, `ksymtab`, `tracepoints` and `proc-net`, or
`all` (`forced_recovery.py`). Nothing is hidden and the merge stays gap-fill, so kallsyms still wins
every name. What the switch adds is a per-tier cross-check against the emitted table, under
`forced_recovery_crosscheck_provenance`: per name, whether the tier agreed, disagreed, was the only
answer, or refused. A disagreement is also a warning.

`PakunodaConfig.verify_data_symbol_recovery` is the evaluation mode. It is a library setting, not a
CLI option; `experiments/verify_symbol_recovery.py` sets it. It forces every memory-content
recovery to run (not the `__tracepoints_ptrs` carve, whose gate only `--force-recovery tracepoints`
lifts) and hides the recovered names from the synthesis' own input, so kallsyms cannot
vote on the answer it later scores. The shared table, the demand gate and the merge still see
every name, so the control flow measured is the production one.

```console
$ pakunoda extract --force-recovery=synthesis,ksymtab --json dump.lime
```

## Related pages

- [Recovered symbols](symbols/index.md), one page per symbol or family
- [Kernel regimes](../how-it-works/regimes.md)
- [init_task](../how-it-works/init-task.md)
- [vmcoreinfo](../how-it-works/vmcoreinfo.md)
- [KASLR](../how-it-works/kaslr.md) and [Address frames](../how-it-works/address-frames.md)
- [Layouts without BTF](../no-btf/index.md)
