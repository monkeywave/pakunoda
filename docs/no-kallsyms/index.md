# Symbols without kallsyms

Pakunoda can recover the addresses of global variables even when the kernel provides no complete
symbol table.

To list processes, Volatility 3 needs the address of
[`init_task`](../reference/glossary.md#init-task). It also uses
[`linux_banner`](../reference/glossary.md#banner-linux-banner) to identify a matching profile
and a page-table root to construct the address space. A kernel without a full
[kallsyms](../reference/glossary.md#kallsyms) table can omit all these names.

This page describes the other sources of symbol addresses and the checks that Pakunoda applies
to them. The [symbol pages](symbols/index.md) explain how it recovers each symbol.

## Why symbols go missing

Two kernel build options determine which symbols Pakunoda can recover from kallsyms.

With [`KALLSYMS`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1810) enabled, the
kernel image includes a compressed symbol table. If the option is disabled, there is no table to
decode and the [vmcoreinfo](../reference/glossary.md#vmcoreinfo) note lacks the `kallsyms_*`
lines. Since v6.0, the kernel has added these lines only when the table exists (see
[`kallsyms_names`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L214-L215)
and
[`kallsyms_names`](https://elixir.bootlin.com/linux/v6.0/source/kernel/crash_core.c#L495-L496)
in v6.0). Earlier kernels omit them in all cases.

The second option,
[`KALLSYMS_ALL`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1831), determines
whether kallsyms also lists data symbols. Unless
[`all_symbols`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L210) is set,
the build tool uses
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204) to
exclude symbols outside the text and init-text ranges. Since v6.10, it retains section markers
that begin with
[`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) or
`__stop_`. In v6.9,
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.9/source/scripts/kallsyms.c#L207) still
excluded them.

A text-only table thus lacks `init_task`, `init_mm`, `init_files`, `linux_banner` and the
page-table root, even if it includes the section markers.

| Regime | What kallsyms holds | What is missing |
|---|---|---|
| `KALLSYMS_ALL=y` | Text and data symbols | A few aliases can be absent. |
| [`KALLSYMS_ALL=n`](../reference/glossary.md#kallsyms-all) | Text symbols and, since v6.10, the `__start_` and `__stop_` section markers | All other data symbols |
| `KALLSYMS=n` | No table | All symbols and the [KASLR](../reference/glossary.md#kaslr) [slide](../reference/glossary.md#slide) that kallsyms can supply |

See [Kernel regimes](../how-it-works/regimes.md) for the identification of the
[regime](../reference/glossary.md#regime) in a memory image. The page on
[kallsyms](../how-it-works/kallsyms.md) describes how Pakunoda decodes a complete table.

## What Volatility 3 needs

The module
[`core/vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py)
defines the requirements. For each global that Pakunoda can assign a type to,
`SYMBOL_REQUIREMENTS` gives the [ISF](../reference/glossary.md#isf) type descriptor that
`dwarf2json` emits. The entries in `PLUGIN_CONTRACTS` specify which symbols each plugin needs.

Before any plugin runs, `volatility3.automagic.LinuxStacker` must load the profile. It requires
`linux_banner`, `init_task`, `init_mm` and `init_files`. In addition, the profile must supply
one of three page-table roots, `init_top_pgt`, `init_level4_pgt` or `swapper_pg_dir`.

The profile must include the banner bytes as base64-encoded `constant_data` for `linux_banner`.
The stacker searches the image for these bytes to identify the profile. If the profile fails the
stacker requirements, no plugin can return rows. Once the profile loads, `linux.pslist.PsList`
needs `init_task` again. Other plugins require additional symbols, e.g. `modules`, `mod_tree`,
`prog_idr` or `tty_drivers`.

For a kernel built with `KALLSYMS_ALL=n` or `KALLSYMS=n`, the recovery of the missing names
therefore determines whether Volatility can load the profile.

Most recovery procedures require extensive reads. A
[demand gate](../reference/glossary.md#demand-gate) limits each costly search to cases in which
the current table lacks a relevant name. If kallsyms already supplies every required symbol,
Pakunoda can skip these searches.

The vmcoreinfo merge and the adoption of per-CPU and DATASEC variables from
[BTF](../reference/glossary.md#btf) run independently of this check. See
[The demand gate](#demand-gate) for the list of names that each procedure uses.

## Where names come from

Pakunoda starts with kallsyms. Each subsequent tier can add symbols that the preceding tiers
left unresolved.

### Generic name sources

Five sources can supply a name without requiring a separate search for the corresponding object.

| Source | What it supplies | Module |
|---|---|---|
| vmcoreinfo `SYMBOL()` lines | The names in the note, including `swapper_pg_dir` and `init_uts_ns` when available | `core/vmcoreinfo.py` |
| `__ksymtab` carve | Exported symbols, including `init_task` | `recovery/ksymtab.py` |
| BTF per-CPU and DATASEC variables | Per-CPU offsets such as `runqueues` and globals whose location BTF identifies | `pipeline_stages/percpu.py` |
| `System.map` in the page cache | Lines of a map file previously read into memory | `recovery/system_map.py`, `recovery/system_map_residue.py` |
| [Donor](../reference/glossary.md#donor) profile | Link addresses from a related build, checked against the image | `donor_data_symbols.py` |

**vmcoreinfo.** The
[`VMCOREINFO_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L51)
entries in the note give runtime addresses. Pakunoda first checks whether the note describes the
running kernel. It then adds the missing names and records them under `vmcoreinfo_adopted`.

This merge precedes the search for `__ksymtab`. The note can supply the
[image delta](../reference/glossary.md#image-delta) and the names with which Pakunoda checks
this value. See [vmcoreinfo](../how-it-works/vmcoreinfo.md) for details.

**The [`__ksymtab`](../reference/glossary.md#ksymtab) carve.** A kernel without kallsyms can
still export symbols. The final link includes the object for
[`EXPORT_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/export.h#L68) when
the kernel has
[`CONFIG_MODULES`](https://elixir.bootlin.com/linux/v6.12/source/scripts/link-vmlinux.sh#L71)
enabled. The exports include
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L223).

For each export,
[`__KSYMTAB`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/export-internal.h#L40)
emits a
[`struct kernel_symbol`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L35)
in
[`__ksymtab`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L483)
and stores its name in
[`__ksymtab_strings`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L511).
On architectures with 32-bit relative relocations,
[`__KSYM_REF`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/export-internal.h#L20)
expresses each offset relative to the address of the field itself. The kernel uses
[`offset_to_ptr`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/compiler.h#L235)
to obtain the corresponding pointer (see
[`kernel_symbol_name`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L253)).
The three fields are
[`value_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L37),
[`name_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L38) and
[`namespace_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L39).

![In this illustrative __ksymtab array, entry i contains three signed 32-bit offsets relative to their own fields. They identify kfree in .text, its name in __ksymtab_strings and the shared empty string for an absent namespace. The figure lists the three supported layouts and the unsupported fourth layout.](../assets/diagrams/ksymtab-entry.svg)

The function `carve_ksymtab` tries three layouts and selects the longest run of valid entries.
On x86 and arm64, kernels before v4.19 use two absolute pointers (`abs64`). Kernels from v4.19
to v5.3 use two relative offsets (`prel32_v2`). From v5.4 onwards, entries contain three offsets
(`prel32_v3`). See [The `__ksymtab` carve](#ksymtab-carve) for the individual checks.

The kernel image is physically contiguous. Thus, the distance between two locations in the image
is the same in physical and virtual memory. A self-relative offset suffices to locate a table in
the dump. To assign a virtual address to an export, Pakunoda also needs the image delta, i.e.
the difference between kernel virtual and physical addresses.

Shared libraries in user processes contain `.dynstr` sections that resemble the strings in
`__ksymtab_strings`. The string section of BTF can contain even more names. Pakunoda ranks the
candidates by their number of tokens and compares the export tables that precede them.

Since v3.0, the linker has used
[`SORT`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L485)
(see also
[`SORT`](https://elixir.bootlin.com/linux/v3.0/source/include/asm-generic/vmlinux.lds.h#L279) in
v3.0) to order the entries in `__ksymtab` and `__ksymtab_gpl` alphabetically within each
section. This order allows the search to continue across per-CPU exports that fail the value
check. Earlier kernels retain the link order (see
[`__ksymtab`](https://elixir.bootlin.com/linux/v2.6.39/source/include/asm-generic/vmlinux.lds.h#L277)
in v2.6.39).

If `carve_ksymtab` cannot associate names with addresses, it returns the reason. The search can
fail to find `__ksymtab_strings` or a preceding `__ksymtab` array. It can also locate a relative
table without a delta or obtain too few distinct names with the supplied delta. If the location
itself depends on a delta that gives too few names, Pakunoda discards the table.

The three cases that leave no table produce a warning of the form `__ksymtab rejected: …`. A
table with known bounds but no names has `named_count` 0 under `ksymtab_adopted`. The limits on
string count, search distance, consecutive entries and distinct names appear in
[The `__ksymtab` carve](#ksymtab-carve).

**The delta vet.** Before the reader uses an image delta to assign addresses,
`_vetted_carve_image_delta` in
[`pipeline_stages/kernel_tables.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py)
checks the proposed value. It comes from vmcoreinfo or, on 32-bit x86, the fixed
[`PAGE_OFFSET`](../reference/glossary.md#page-offset). The check translates `init_task` and, if
the release is known, `init_uts_ns` and `linux_proc_banner` where available. It then examines
the contents at the resulting addresses (see
[The vetted carve delta](../how-it-works/kaslr.md#the-vetted-carve-delta)). The field
`ksymtab_delta_vet` records one of three outcomes.

- `agreed` means that at least one read gave the expected value. Pakunoda uses the delta.
- `withheld` means that none of the available names gave the expected result. The warning reads
  `__ksymtab: image delta … withheld: nothing reads back at …`. The search continues without
  this delta. It can locate a [PREL32](../reference/glossary.md#prel32) table or derive a
  separate delta for an `abs64` table.
- `unchecked` means that no suitable name was available. Pakunoda uses the delta without
  verifying it.

**Per-CPU and DATASEC variables.** Some BTF builds contain a `.data..percpu` DATASEC (see
[Per-CPU symbols, what BTF says](../how-it-works/percpu.md#what-btf-says-about-them)). In this
section, BTF gives the name and offset of each
[per-CPU variable](../reference/glossary.md#per-cpu-variable) declared with
[`DEFINE_PER_CPU`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/percpu-defs.h#L114).
The function `_merge_percpu_datasec` reads the entries. Their representation depends on the
[per-CPU convention](../reference/glossary.md#per-cpu-convention) that
[`_percpu_convention`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L123)
selects once per run.

| Convention | When | Per-CPU offsets |
|---|---|---|
| ZERO | On x86_64, the table gives no kernel address for `__per_cpu_start`. SMP kernels from v2.6.30 to v6.14 use zero-based offsets. | Keep the offsets unchanged. |
| LINK | arm64 and [x86_32](../reference/glossary.md#x86-32) | Add each offset to the established [`__per_cpu_start`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L1036). If no base is available, discard all pending offsets and issue one warning. |
| DECLINE | On x86_64, the table gives a kernel address for `__per_cpu_start`. | The BTF per-CPU tier adds no symbols. |

Only LINK requires
[`_resolve_percpu_frame`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L216)
to determine the base. It applies the same base to all pending offsets, including per-CPU
exports from the table search. Under ZERO and DECLINE, this step has no effect. The module also
determines the addresses of DATASEC globals in the kernel image. See
[Per-CPU symbols](../how-it-works/percpu.md#details) for the evidence used to identify the base.

**`System.map` in the page cache.** Reading `/boot/System.map` can leave a copy in the page
cache. The addresses in this file are already in the link frame that the ISF requires. They need
no KASLR adjustment.

The module `recovery/system_map.py` scores candidate windows. If a name occurs more than once,
it keeps the name only when exactly one entry has global linkage. It
[refuses](../reference/glossary.md#decline-refusal) the map unless the current table contains at
least 100 names and shares at least 100 with the map. At least 99 % of the shared names must
agree.

A cached file can occupy scattered pages, and `/boot` can contain maps for other kernels. For
this reason, `recovery/system_map_residue.py` checks each page separately. It can accept a page
whose entries agree with an independent reference. For a page without matching reference
symbols, Pakunoda can instead accept data symbols alone if the entries are sorted, contradict no
known address and lie between validated pages or reference addresses in exactly one frame. The
residue tier supplies only data symbols.

Both procedures run only on the BTF leg, after the other sources and before the
[post-merge tiers](../reference/glossary.md#post-merge-tier).

**Donor link addresses.** Without BTF, a donor can supply link addresses for `linux_banner`,
`init_task`, `init_mm`, `init_files` and `swapper_pg_dir`. The function
`derive_donor_data_symbols` calculates `phys = banner_phys + (link − banner_link)`. Since both
link addresses have the same slide, the difference eliminates it.

At the resulting physical addresses, Pakunoda checks the banner bytes and the idle task's name
in `init_task.comm` (`swapper/0` or, before v3.2 or without `CONFIG_SMP`, `swapper`). The check
for `init_mm` assumes that `init_mm.mmlist` is empty and that `next` therefore points to the
list head itself. The pointer `init_files.fdt` must identify its own `fdtab` and `init_mm.pgd`
must identify the page-table root.

Both self-references also provide measurements of the slide. Pakunoda retains a verified link
address unchanged because Volatility adds the slide. See [Donors](../usage/donors.md) and the
[donor ladder](../no-btf/donor-ladder.md).

Swapping can invalidate the assumption about `init_mm`. When the kernel swaps out an anonymous
page, it adds the `mm_struct` of each process mapping that page to
[`init_mm.mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c#L1910). The first
link can then give an incorrect slide. If the result differs from the measurement for
`init_files`, is negative or lacks page alignment, Pakunoda adopts none of the five symbols.

### Symbol synthesis

The generic sources cannot supply a symbol that the kernel neither exports nor lists elsewhere.
In this case, the procedures in
[`symbol_synthesis/`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py)
use properties of the object itself. Its position, contents, incoming pointers or the
instructions that access it can identify the object.

The starting point is **`init_task`**. If kallsyms lacks this symbol, Pakunoda searches memory
for the signature of the idle task (see [init_task](../how-it-works/init-task.md)). Its physical
address and contents provide a reference for the subsequent steps.

With BTF, the type information gives the member offsets. Without BTF,
`recovery/layout/derived.py` uses the contents of `init_task` to identify `init_cred`,
`init_files` and the `kthreadd` task. It derives `init_mm` from the data word that holds the
page-table root.

The recovery methods differ in the evidence they use.

| Family | Idea | Examples |
|---|---|---|
| Anchor | Identify an object by its signature. | `init_task`, `linux_banner` |
| Pointer chain | Follow pointers from `init_task` to a static global. | `init_files`, `init_nsproxy`, `init_net`, `init_pid_ns` |
| Data scan | Search the [data window](../reference/glossary.md#data-window) or a region near `init_task` for the only object that satisfies the checks. | `iomem_resource`, `module_kset`, `sysctl_table_root` |
| List walk | Follow the ring from a known member to its static [sentinel](../reference/glossary.md#sentinel). | `net_namespace_list`, `super_blocks`, `sched_classes` |
| [Fingerprint](../reference/glossary.md#fingerprint) | Identify a table by the function addresses in its entries. | `socket_file_ops`, `sys_call_table` |
| [Code-anchored](../reference/glossary.md#code-anchored) | Decode a function that accesses the object and read its address operand. | `log_buf`, `tty_drivers`, `ftrace_ops_list` |
| Post-merge | Check the merged table after synthesis with a low-cost procedure. | `_text`, `_etext`, the `*_seq_ops`, `tk_core` |

Only x86_64 and aarch64 have the instruction decoders required for code-anchored recovery
(`arch/decode_x86_64.py` and `arch/decode_aarch64.py`). The other ports return `no_decoder` and
skip these procedures.

In `recovery/code_anchored.py`, an instruction gives a candidate address. The value or structure
at that address determines whether the candidate qualifies. If the function is missing, e.g.
because the compiler inlined it, link-time optimisation removed it or its name changed, Pakunoda
records the reason for skipping it.

The tuple `SYNTHESIS_ORDER` in
[`symbol_synthesis/synthesis.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py)
specifies the sequence of steps. Entries such as `<translation>` denote the translation, walker,
reader and backstop phases. These phases do not publish symbols of their own.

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
| translation | Prepare the image translator. |
| image steps | Recover `init_files`, `init_mm` through `init_task.active_mm`, `swapper_pg_dir`, `init_net` and the globals one pointer away from `init_task`. |
| page-table walker | Establish and verify the page-table walk. |
| namespace steps | Locate `net_namespace_list`, then `init_pid_ns` and `init_user_ns`. |
| readers and reader steps | Prepare the shared readers and locate `idt_table` and `iomem_resource`. |
| module head | Locate `modules`. |
| late steps | Recover `mod_tree`, `module_kset`, the function tables, `super_blocks`, `sockfs_ops`, `proc_net`, `log_buf`, the timekeeping objects, `sysctl_table_root`, `mount_hash`, the static objects and the end of `sys_call_table`. |
| backstop | Record any unexplained absence of a demanded symbol. |

The order follows the dependencies between steps. The first reads use arithmetic translation
because `init_task` and the static globals that its pointers identify lie within the
[kernel-image window](../reference/glossary.md#kernel-image-window). From the namespace phase
onwards, the procedures can also follow pointers into the slab. This requires a verified
page-table walk, as the direct-map base can be uncertain on a kernel with
`CONFIG_RANDOMIZE_MEMORY` or [LA57](../reference/glossary.md#la57).

The search for `mod_tree` uses the list head recovered for `modules`. Pakunoda determines the
end of `sys_call_table` last so that it can consider all addresses recovered during synthesis.

After synthesis and the two `System.map` searches, the remaining tiers operate on the merged
table. They check the `/proc/net` objects, the timekeeper and the optional static objects before
determining `_text` and `_etext`.

## The rules every recovery follows

### Gap-fill only

The function `adopt_gap_symbols` in
[`core/symbol_merge.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/symbol_merge.py)
adds a name only if the table lacks it. Thus, if kallsyms and synthesis give different addresses
for the same symbol, the table retains the address from kallsyms. Pakunoda records the
disagreement in a warning.

### A unique answer, or a refusal

A search for a unique address succeeds only if exactly one candidate satisfies the checks. If no
candidate qualifies or several remain, the procedure reports a refusal. An incorrect address can
give plausible output when Volatility dereferences it.

Each symbol page explains what distinguishes the accepted candidate and when the procedure
declines. Two procedures perform fewer checks than comparable ones. See
[What is not checked](#validation-gaps) for their limitations.

### Refusals are recorded

For each deliberate refusal during synthesis, Pakunoda records `{symbol: reason}` in
`metadata["symbol_refusals"]`. The post-merge tiers keep their own records (see the table
below). Only a refusal for a symbol that the run needed produces a warning in `result.warnings`.
The metadata also explains why a procedure declined when kallsyms already supplied that symbol.

The last phase, `_backstop`, checks the demanded symbols in `SYNTHESIZABLE_SYMBOLS`. For each
unresolved name without a reason or an explicit exemption, it records *"'…' was not recovered
and no step recorded why"*. This message indicates a missing explanation in Pakunoda, e.g. when
an unmet prerequisite stopped a step without a refusal. It gives no information about the state
of the image.

If a step deliberately omits `mod_tree`, the backstop leaves it out. When BTF lacks
`struct mod_tree_root`, the step records a specific refusal. If the table already includes
`mod_tree`, the step exempts it.

### Provenance stays in the run metadata

For each symbol, the ISF supplies the address and type that Volatility reads. The entry for
`linux_banner` also includes `constant_data`. The module
[`pipeline_stages/provenance.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/provenance.py)
writes the profile mode, slide, aliases and donor identity to `metadata.producer.pakunoda` (see
[ISF output](../how-it-works/isf-output.md)). This block does not identify the source of each
symbol.

To examine the origin of individual symbols, use the run metadata that `pakunoda extract --json`
prints.

| Key | What it records |
|---|---|
| `vmcoreinfo_adopted` | Names from the vmcoreinfo note |
| `ksymtab_adopted`, `ksymtab_delta_vet` | The recovered table and the results of the image delta checks |
| `btf_percpu_adopted` | Per-CPU names from BTF |
| `system_map_adopted`, `system_map_residue_provenance` | Names from a cached `System.map` |
| `synthesized_symbols` | Addresses obtained by synthesis before the merge |
| `kallsyms_symbols_pre_merge` | Addresses that kallsyms supplied for those names before the merge |
| `symbol_refusals` | Refusals during synthesis and their reasons |
| `proc_net_objects_provenance`, `timekeeping_objects_provenance`, `static_objects_tier`, `text_from_stext_tier`, `etext_tier` | Names that each post-merge tier adopted and reasons for any refusals |
| `static_object_provenance` | Recovery method for each optional static object |
| `donor_data_symbols` | Names derived from the donor and the evidence for each name |

Where kallsyms and synthesis both provide an address, only the kallsyms address reaches the
merged table. Retaining `synthesized_symbols` makes it possible to compare the two results on an
image with known addresses.

### Testing a recovery against kallsyms

If kallsyms supplies all the required symbols, Pakunoda normally skips the corresponding
searches. To test a recovery procedure on such an image, you can open the [gate](#demand-gate)
in two ways.

Use `pakunoda extract --force-recovery` with `synthesis`, `hardware`, `residue`,
`page-cache-map`, `ksymtab`, `tracepoints` or `proc-net`. The value `all` selects all these
tiers (see `forced_recovery.py`). The selected procedures can run even when the table supplies
all their names. They still see the complete table, and the merge retains existing kallsyms
entries.

The [cross-check](../reference/glossary.md#cross-check) against the emitted table appears under
`forced_recovery_crosscheck_provenance`. For each tier and name, it indicates agreement,
disagreement, a result supplied only by this tier or a refusal. A disagreement also produces a
warning.

The evaluation harness can set `PakunodaConfig.verify_data_symbol_recovery`. Neither the CLI nor
the Volatility 3 plugin exposes this setting. It enables the memory-content checks for
verification. The `__tracepoints_ptrs` and page-cache `System.map` searches still require
`--force-recovery tracepoints` and `--force-recovery page-cache-map`, respectively, to override
their demand checks.

During verification, synthesis receives a table from which Pakunoda has removed the names under
test. Thus, it cannot use the kallsyms answers with which the harness subsequently compares its
results. The shared table, the demand check and the merge retain all names, preserving the
normal control flow.

```console
$ pakunoda extract --force-recovery=synthesis,ksymtab --json dump.lime
```

## Details

The following sections describe when a tier runs, how Pakunoda identifies and names the entries
of `__ksymtab` and which two pointer chains have fewer checks. The individual symbol pages refer
to these sections.

### The demand gate {#demand-gate}

**What is read.** Each tier checks the symbol table left by the preceding tiers against the
names that it can supply. Most tiers use one of two lists.

For synthesis,
[`symbol_synthesis/families.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L98)
defines the symbol families. A family without an `optional_set` is *demanded* (see
[`SymbolFamily.demanded`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/families.py#L86)).
Together, these families supply the 28 names in
[`SYNTHESIZABLE_SYMBOLS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py#L41).
The three optional sets, `proc_net`, `timekeeping` and `static_objects`, account for the 24
names in
[`OPTIONAL_SYNTHESIZABLE_SYMBOLS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/symbol_sets.py#L92).
A missing optional name alone cannot trigger synthesis. The
[symbol index](symbols/index.md#completion-targets) lists both groups by family.

The table searches and `System.map` procedures use
[`unsatisfied_required_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L280)
to check the names in
[`VOL3_REQUIRED_SYMBOLS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L121).
This tuple describes a complete Volatility 3 profile. It also contains names that no plugin
contract in `core/vol3_contract.py` requires, e.g. `vmap_area_list`.

Of the 28 demanded names, 21 also occur in `VOL3_REQUIRED_SYMBOLS`. The other seven are
`init_cred`, `init_fs`, `init_nsproxy`, `init_user_ns`, `iomem_resource`, `mod_tree` and
`sys_call_table`.

**The check.** Both checks exclude names that the architecture cannot have
(`ArchDefinition.inapplicable_required_symbols`). For example, arm64 has no `idt_table`. They
also exclude symbols outside the applicable range of releases (`SYMBOL_RELEASE_RANGES`).

In v4.17, the `*_seq_afinfo` objects still contained
[`seq_fops`](https://elixir.bootlin.com/linux/v4.17/source/include/net/tcp.h#L1755). With the
removal of this member in v4.18, Volatility began using `*_seq_ops` for these kernels. The
original objects still exist (see
[`tcp4_seq_afinfo`](https://elixir.bootlin.com/linux/v6.12/source/net/ipv4/tcp_ipv4.c#L3296)).

Where BTF is available, synthesis also excludes a symbol if its
[config witness](../reference/glossary.md#config-witness) is missing. For example, it requires
`mod_tree` only if BTF defines `struct mod_tree_root` (see
[`_synthesizable_here`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L71)).
The check of required symbols also accepts a complete alternative. Thus, `prb` can satisfy the
requirements for the `log_first_idx` group of three, and either `init_top_pgt` or
`init_level4_pgt` satisfies the corresponding page-table root requirement.

| Tier | Opens when | Lifted by |
|---|---|---|
| `init_task` anchor and synthesis | The table lacks `init_task` or a demanded symbol under all its names (see [`_symbols_absent_entirely`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L165) and the [gate](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L81)). | `synthesis` or `hardware` |
| `__ksymtab` carve | A required symbol is missing. On the BTF leg, at least one such symbol must also be an export in [`KSYMTAB_SUPPLIABLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L175) (see [`_ksymtab_gate_open`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L205)). | `ksymtab` |
| `__tracepoints_ptrs` carve (no-BTF leg) | A missing required name occurs in [`TRACEPOINTS_SUPPLIABLE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L194) (see [`_tracepoints_gate_open`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L390)). | `tracepoints` only |
| `System.map` page-cache map | A required name is missing (see [`_page_cache_map_wanted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L239)). | `page-cache-map` only |
| `System.map` residue | A required name that this tier can supply is missing. | `residue` |
| Post-merge object tiers (`/proc/net`, timekeeping, static objects) | A `BTFTypeTable` is available, synthesis did not run and a name from the corresponding optional set is missing (see [`_tier_demand`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge_tiers.py#L263)). The table can come from `.BTF` or from research recovery under `--research`. | `proc-net` for `/proc/net` only. The other two tiers have no flag. |
| `_text` and `_etext` tiers | The name is missing and `_stext` is available, irrespective of whether synthesis ran (see [`_merge_text_bound`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L94)). | No flag |

The two names in `TRACEPOINTS_SUPPLIABLE` are `__start___tracepoints_ptrs` and
`__stop___tracepoints_ptrs`. Neither occurs in `VOL3_REQUIRED_SYMBOLS`. Consequently, demand
alone cannot start this search. Use `--force-recovery tracepoints` to run it.

The method
[`PakunodaConfig.lifts_demand_gate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/config.py#L132)
accounts for verification mode and explicit requests. With `--force-recovery`, specify a tier in
[`FORCE_RECOVERY_TIERS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/forced_recovery.py#L26)
or use `all`. Verification opens the gates for synthesis, hardware, `__ksymtab` and residue.
Only an explicit request can override the demand checks for tracepoints, the page-cache map and
`/proc/net`.

**What a closed gate leaves behind.** If synthesis does not run, the metadata lacks
`synthesized_symbols` and `symbol_refusals`. The timings also omit `init_task_synthesis`.
Similarly, a skipped `__ksymtab` search leaves no `ksymtab_adopted` entry.

If no symbol is missing, the `__ksymtab` gate closes silently. When the BTF leg lacks required
names but none is an export, the debug log states *"__ksymtab skipped: none of the N unsatisfied
required symbols is EXPORT_SYMBOL'd (…)"*.

The tracepoints search is an exception. When its gate closes, `_skip_tier` in
[`table_carves.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L263-L264)
records a `tracepoints` timing of 0.0 and the warning *"__tracepoints_ptrs skipped: no
unsatisfied Vol3-required symbol is one the carve supplies (--force-recovery tracepoints runs
it)"*.

**Why this rule.** A search can require many reads. For example, the tracepoints procedure scans
the entire dump. Since the merge is always [gap-only](../reference/glossary.md#gap-only), an
unnecessary search cannot replace an address supplied by kallsyms. It can still consume time
without recovering a single missing name. This is why the tracepoints procedure and the BTF
search for `__ksymtab` first check whether they can supply a missing symbol.

**Worked example** (illustrative). Consider an x86_64 kernel with BTF and `KALLSYMS_ALL=n`. Its
kallsyms table lacks `init_task`, `init_mm` and the other demanded data symbols. This opens the
synthesis gate. As `init_task` also occurs in `KSYMTAB_SUPPLIABLE`, the `__ksymtab` search can
run as well.

Now assume that the same kernel with `KALLSYMS_ALL=y` supplies `init_task` and all demanded and
required names. Both gates remain closed. The run metadata has no `symbol_refusals` entry. On
this image, `pakunoda extract --force-recovery synthesis` still runs synthesis and records the
comparison.

**Pinned by.**
[`TestKsymtabGate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r251_pipeline_stage_helpers.py#L76),
[`TestCostGate`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_tracepoints.py#L148),
[`TestTheGateExcusesWhatAnArchitectureCannotHave`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L1557),
and the set snapshots in
[`test_catalog_snapshot.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_catalog_snapshot.py).

### The `__ksymtab` carve {#ksymtab-carve}

**What is read.** Pakunoda searches physical memory for anchor names near the selected banner or
throughout the dump. It reads the `__ksymtab_strings` section and up to 16 MiB before it. This
region can contain `__ksymtab`, `__ksymtab_gpl` and the optional `__kcrctab` tables. The kernel
version and architecture determine the entry layout.

| Layout | Kernels | Entry | Source |
|---|---|---|---|
| `abs64` | Before v4.19 on x86 and arm64, through v5.3 on ports without PREL32 | Two pointers, first the value and then the name | [`kernel_symbol.value`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/export.h#L23) and [`kernel_symbol.name`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/export.h#L24) (v4.18) |
| `prel32_v2` | v4.19 to v5.3 with PREL32 | Two self-relative `s32` offsets (8 bytes) | [`value_offset`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/export.h#L62) and [`name_offset`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/export.h#L63) (v4.19) |
| `prel32_v3` | From v5.4 with PREL32 | Three `s32` offsets (12 bytes), including the namespace as the third field | [`namespace_offset`](https://elixir.bootlin.com/linux/v5.4/source/include/linux/export.h#L72) in v5.4 and [`namespace_offset`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L39) in v6.12 |

The relative layouts require
[`CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`](https://elixir.bootlin.com/linux/v4.19/source/include/linux/export.h#L44),
introduced in v4.19. Both 32-bit and 64-bit x86 select
[`HAVE_ARCH_PREL32_RELOCATIONS`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L199),
as does arm64
([`HAVE_ARCH_PREL32_RELOCATIONS`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/Kconfig#L184)).
For these architectures, the release determines which of the three layouts applies.

Without PREL32, the entries contain two absolute pointers through v5.3 and three from v5.4
onwards (see
[`namespace`](https://elixir.bootlin.com/linux/v5.4/source/include/linux/export.h#L90)).
Pakunoda has no decoder for the three-pointer layout. It tries all three supported layouts and
selects the longest valid run, independently of the reported release.

![Pakunoda searches up to 16 MiB before the strings for __ksymtab and __ksymtab_gpl. It locates eight entries, applies the minimum name count under an image delta and extends the run in name order across the GPL boundary. The enlarged prel32_v3 entry points to a name within the strings and a value elsewhere in the image segment.](../assets/diagrams/ksymtab-carve-window.svg)

**The check.** The search proceeds in five steps.

1. **Find the strings.** A candidate is a maximal sequence of `token\0` entries. It must contain
   at least [`_MIN_TOKENS`](../reference/thresholds.md#ksymtab-min-tokens) = 64 tokens and at
   least [`_MIN_ANCHORS`](../reference/thresholds.md#ksymtab-min-anchors) = 2 of the names in
   [`_STRINGS_ANCHORS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L95)
   (`jiffies`, `printk`, `_printk`, `system_wq`, `__stack_chk_fail`, `kmalloc_caches` and
   `module_layout`). If the physical address of the banner is known, the search starts within a
   radius of 8 MiB and then extends to 64 MiB if necessary. Pakunoda uses the candidates from
   the first window whose highest-ranked candidate contains at least
   [`_KERNEL_BLOB_TOKENS`](../reference/thresholds.md#ksymtab-kernel-blob-tokens) = 1,024
   tokens. Otherwise, it searches the entire dump.
2. **Locate the preceding table.** For up to
   [`_MAX_TABLE_CANDIDATES`](../reference/thresholds.md#ksymtab-table-candidates) = 4 of the
   highest-ranked candidates, the reader searches the preceding
   [`_TABLE_SEARCH_BACK`](../reference/thresholds.md#ksymtab-table-search-back) = 16 MiB within
   the same dump segment
   ([`_search_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L981)).
   The step size is 4 bytes for PREL32 and the pointer width for `abs64`. The longest valid
   table determines the choice
   ([`_best_blob_with_a_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L547)).
   If none of these candidates yields a table and the delta identifies the running image, the
   reader can repeat the search within that image.
3. **Validate the entries.** Each name must refer to a string in the candidate section.
   According to
   [`_value_gate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1385),
   the value must lie in the segment containing the image and outside the strings. If the delta
   also gives a virtual address, this address must lie within the runtime
   [kernel-image window](../reference/glossary.md#kernel-image-window). Adding a PREL32 offset
   to its own field address gives the target directly in physical memory. Only `prel32_v3`
   permits a name to start within a longer token, as this layout coincides with the introduction
   of mergeable strings
   ([`_kernels_merge_name_tails`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1306)).
   At least half the entries in such a run must still refer to token starts. A table requires at
   least [`_MIN_RUN`](../reference/thresholds.md#ksymtab-min-run) = 8 consecutive valid entries.
4. **Assign the names.** Pakunoda requires at least
   [`_MIN_NAMED_EXPORTS`](../reference/thresholds.md#ksymtab-min-named-exports) = 8 distinct
   names. Their number must also be at least half the number of entries
   ([`_naming_is_sufficient`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1236),
   `named >= 8 and 2 * named >= entry_count`). If the check fails for PREL32, the reader retains
   the table bounds and withholds the names. For `abs64`, the location itself depends on the
   delta, so the reader discards the entire table
   ([`_decline_naming`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L663)).
5. **Extend the run.** To extend a named run,
   [`_extend_by_name_order`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/ksymtab.py#L1799)
   follows the names in both directions. In ascending address order, each name must follow its
   predecessor alphabetically. The reader permits
   [`_MAX_NAME_RESETS`](../reference/thresholds.md#ksymtab-max-name-resets) = 1 exception, where
   the next name is equal to or precedes the previous name. This permits the search to continue
   across per-CPU exports that interrupt the initial run because they fail the value check.

**Where the image delta comes from.** A PREL32 table can be located without a delta. To report
virtual addresses for its exports, the reader must translate the physical values. The function
[`_carve_image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L230)
considers two sources in order.

- **The vmcoreinfo note.** On x86_64, subtract `NUMBER(phys_base)` from `__START_KERNEL_map`. On
  arm64, `NUMBER(kimage_voffset)` gives the delta directly. If the note states a non-zero
  `KERNELOFFSET` but the run has no established KASLR slide, the runtime addresses cannot be
  [de-shifted](../reference/glossary.md#de-shift). In this case,
  [`_usable_note_image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L186)
  withholds the delta. Both legs merge the note before the search so that a single pass can use
  it.
- **A build-time constant.** Only x86_32 supplies a fixed value. The image lies in the
  [direct map](../reference/glossary.md#direct-map). Thus,
  [image delta](../reference/glossary.md#image-delta) equals `PAGE_OFFSET`, assumed to be
  `0xc0000000` at every load base
  ([`fixed_image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/x86_32.py#L348)).
  Other `VMSPLIT` options can set a different
  [`PAGE_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/Kconfig#L1482-L1488).
  If suitable names are available, checking the delta can expose this difference (see
  [KASLR](../how-it-works/kaslr.md#the-vetted-carve-delta)). On x86_64 and arm64, the delta
  depends on the boot. Without a usable note, a PREL32 search on these architectures can
  determine only the table location.

Before using either value, Pakunoda checks the proposed delta as described
[above](#generic-name-sources). For an `abs64` table without a supplied delta, the reader can
derive one from a sample. It uses at most
[`_MAX_DELTA_PROBES`](../reference/thresholds.md#ksymtab-delta-probes) = 512 probes and
considers up to [`_MAX_DELTA_HYPOTHESES`](../reference/thresholds.md#ksymtab-delta-hypotheses) =
4 distinct deltas.

**Why these values.** Since v3.0, the linker has used `SORT` on the
[`___ksymtab`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L485)
input sections for `__ksymtab` and `__ksymtab_gpl`. The two tables are contiguous and each is
sorted by name. A single interruption of this order at the boundary is therefore sufficient
(`_MAX_NAME_RESETS`). Older kernels preserve link order. If the sequence stops increasing a
second time, the reader cannot extend the run across that point.

The minimum of two anchor names (`_MIN_ANCHORS`) accounts for kernels whose tables contain only
two or three of them. A userspace string section can contain four. The name `module_layout`
depends on `CONFIG_MODVERSIONS` and `__stack_chk_fail` requires
[`CONFIG_STACKPROTECTOR`](https://elixir.bootlin.com/linux/v6.12/source/kernel/panic.c#L827)
([`CONFIG_CC_STACKPROTECTOR`](https://elixir.bootlin.com/linux/v4.17/source/kernel/panic.c#L626)
through v4.17). Around v5.15, `_printk` replaced `printk`, so the two names are alternatives.

With the correct delta, the reader can usually name almost every entry. This observation
motivates the requirement for distinct names in at least half of the entries. For `abs64`, the
name depends on the delta. An incorrect delta can cause many entries to refer to the same token.

PREL32 resolves the name independently. A constant error in the delta can therefore shift every
export address while leaving the number of names unchanged. The separate check of the delta can
detect this error when suitable symbols are available.

The limits `_MIN_NAMED_EXPORTS`, `_MIN_TOKENS` and `_TABLE_SEARCH_BACK` are heuristics without
empirical calibration. The
[thresholds registry](../reference/thresholds.md#export-crc-and-bug-tables) describes the effect
of increasing or decreasing each limit.

**Worked example** (illustrative addresses). An x86_64 kernel from the 6.x series uses
`prel32_v3`. The note gives `phys_base = 0`, so the image delta is `0xffffffff80000000`. At
physical address `0x0329a10c`, `value_offset` contains `-0x01a3a10c`. This places the value at
`0x01860000` in the image segment, below the strings.

At `0x0329a110`, `name_offset` contains `+0x0003f1e0`. The resulting physical address,
`0x032d92f0`, points to `kfree\0`. The run contains 3,000 valid entries with 2,980 distinct
names. Both conditions hold, so the reader reports `kfree` at
`0x01860000 + 0xffffffff80000000 = 0xffffffff81860000`.

An incorrect delta could give the same name at a different address. If `init_task` is the only
available check and the read at its translated address fails, Pakunoda withholds the delta.

On the no-BTF leg, the `__kcrctab` search in
[`recovery/kcrctab.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/kcrctab.py)
follows the `__ksymtab` search. It associates CRC *i* with export *i* in the corresponding run.
The recovered export table or the `__ksymtab_<name>` symbols supply the names. The same registry
group lists the separate thresholds for this search (see
[Modversions CRC](../reference/glossary.md#modversions-crc)).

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

Most procedures that follow pointers to a static global apply a
[residency gate](../reference/glossary.md#residency-gate). If the final address lies outside the
[kernel-image window](../reference/glossary.md#kernel-image-window), Pakunoda marks the result
as [withheld](../reference/glossary.md#withheld). Two procedures on the BTF leg omit this check.

For `init_files`, Pakunoda accepts the word at `init_task.files` if it is a kernel pointer. It
never reads the object at this address. A unit test demonstrates that even a direct-map address
passes.

To recover `init_net`, the solver follows `init_task.nsproxy` and then `nsproxy.net_ns`. Neither
step checks residency. The first pointer is used before the separate `init_nsproxy` procedure
examines it.

For the boot task, the kernel initialises the corresponding fields to `&init_files` and
`&init_net`. Neither procedure independently detects an incorrect `init_task`. For `init_files`,
rule E′ on the no-BTF layout leg and the donor procedure both read the target object. See
[`init_files` Details](symbols/init_files.md#details) and
[`init_net` Details](symbols/init_net.md#details).

## Related pages

- [Recovered symbols](symbols/index.md), one page per symbol or family
- [Kernel regimes](../how-it-works/regimes.md)
- [init_task](../how-it-works/init-task.md)
- [vmcoreinfo](../how-it-works/vmcoreinfo.md)
- [KASLR](../how-it-works/kaslr.md) and [Address frames](../how-it-works/address-frames.md)
- [Layouts without BTF](../no-btf/index.md)
