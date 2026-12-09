# How it works

A running Linux kernel carries a description of itself in its own memory.
Pakunoda reads that description out of a raw memory image and turns it into a
Volatility 3 [ISF](../reference/glossary.md#isf) profile. It does not need the kernel's `vmlinux`. It uses a
pre-built profile only as a [donor](../usage/donors.md), on an image without
[BTF](../reference/glossary.md#btf), after the [vmcoreinfo](../reference/glossary.md#vmcoreinfo) and layout legs
[decline](../reference/glossary.md#decline-refusal).

## The central idea

Three self-describing artefacts sit in the kernel image's read-only data:

- **BTF**, the BPF Type Format blob, describes every type the kernel was built
  with. A kernel built with `CONFIG_DEBUG_INFO_BTF=y` keeps it in its
  [`.BTF`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L639)
  section. See [BTF](btf.md).
- **[kallsyms](../reference/glossary.md#kallsyms)** is the compressed symbol table the kernel uses to print stack
  traces. It maps names to addresses. See [kallsyms](kallsyms.md).
- **`linux_banner`** is the "Linux version ..." string. It names the kernel
  release and is the key Volatility matches a profile against. See
  [Linux banner](banner.md).

When all three are present, the profile is a matter of reading and translating
them. When one is missing, a fallback takes over. Each fallback either produces
an answer it has checked against the image or declines, so the run can move on
to the next one:

- **No full kallsyms**: Pakunoda synthesises the data symbols that the kernel did not
  name from the image. See [Symbols without kallsyms](../no-kallsyms/index.md).
- **No BTF**: Pakunoda recovers the struct layouts from the image itself or from the
  kernel's [vmcoreinfo](vmcoreinfo.md) note. Otherwise it uses a donor profile that a
  read of this image confirms. See [Layouts without BTF](../no-btf/index.md) and
  [Donors](../usage/donors.md).

Which fallbacks run depends on how the kernel was built. [Kernel regimes](regimes.md)
sorts the possibilities into four regimes.

Pakunoda never classifies a dump as "self-describing" or not. No code computes such a
verdict, and no stage picks a [regime](../reference/glossary.md#regime) up front. The run
routes on two findings. The first is whether it found and parsed a vmlinux BTF blob
([`_btf_types`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L616)).
The second is whether kallsyms decodes with data symbols, with text only, or not at all.

| Found in the image | What the run does | Regime |
|---|---|---|
| BTF parsed; kallsyms names data symbols | Types from BTF, symbols from kallsyms; the later tiers fill the few gaps. | [Regime 1](regimes.md#regime-1-btf-and-full-kallsyms) |
| BTF parsed; kallsyms names text only | Types from BTF. The data symbols kallsyms lacks come from the vmcoreinfo note, [`__ksymtab`](../reference/glossary.md#ksymtab), [`init_task`](../reference/glossary.md#init-task) synthesis and pointer-following. | [Regime 2](regimes.md#regime-2-kallsyms_alln) |
| BTF parsed; no kallsyms table decodes | As in regime 2; the [slide](../reference/glossary.md#slide) can come only from the note's `KERNELOFFSET`. | [Regime 3](regimes.md#regime-3-kallsymsn) |
| No BTF blob found | The [no-BTF legs](#without-btf): vmcoreinfo types, layout, donor, then structural recovery (only with `--research`). | [Regime 4](regimes.md#regime-4-no-btf) |
| BTF blobs found, none parsed | Mode C, then structural recovery (both only with `--research`), then the no-BTF legs, which skip structural recovery. | [Regime 4](regimes.md#regime-4-no-btf) |

The kallsyms side is never an explicit switch either. Each later stage tests for the names it
needs. `init_task` synthesis runs when the symbol table lacks `init_task` or another symbol
the synthesis supplies
([`_init_task_stage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L60)).
The layout leg runs only when the table names `init_task`.

Only one place classifies the
table, to word a decline. When the layout leg finds no `init_task`,
[`_kallsyms_regime`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L79)
reads two counts that the decode recorded: the symbols and their data-type letters. It calls
the table text-only when those letters make up less than
[1 %](../reference/thresholds.md#text-only-data-share) of its symbols. The
`kallsyms_regime` configuration field only simulates a regime for the evaluation harness
([`config.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/config.py#L111));
neither the CLI nor the Volatility 3 plugin offers it.

## The pipeline

`Pipeline._execute` in
[`pipeline.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py)
runs the stages below in order. Each stage hands the next a frozen record
([`pipeline_stages/state.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/state.py)).
Labels in `code` are the stage-boundary names the run reports as it goes.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    open(Open the dump) --> disc(Discovery)
    disc --> btf{BTF parsed?}
    btf -- no --> nobtf[No-BTF legs]
    btf -- yes --> frame("kallsyms, note, slide,<br/>kernel tables, per-CPU")
    frame --> tiers("Symbol tiers")
    tiers --> check(Layout check)
    check --> isf[ISF]
```

The chart folds the stages into groups. The table lists every step in run order, with the
stage-boundary names it reports; each step has its own section below. A step with no name runs
inside the stage before it.

| Chart node | Step | Stage names |
|---|---|---|
| Open the dump | [Open the dump](#open-the-dump) | none |
| Discovery | [Discovery](#discovery) | `viability`, `discovery_wave`, `vmcoreinfo` (only when RAM holds several releases), `research_accelerate` (only with `--research`) |
| BTF parsed? | [BTF](#btf) | `btf_scan`, `btf_parse`, `btf_rescan`; when no blob parses, `research_mode_c` (only with `--research`) and `ws8_structural_recovery` |
| kallsyms, note, slide, kernel tables, per-CPU | [kallsyms](#kallsyms) | `vmcoreinfo` (the note that can direct the decode), `kallsyms` |
| | [vmcoreinfo note, KASLR slide and hardware anchor](#vmcoreinfo-note-kaslr-slide-and-hardware-anchor) | `vmcoreinfo`, `hardware_anchor` |
| | [Kernel tables](#kernel-tables) | `ksymtab` |
| | [Per-CPU symbols](#per-cpu-symbols) | none |
| Symbol tiers | [DATASEC globals, banner revalidation and research](#datasec-globals-banner-revalidation-and-research) | `banner_revalidate`, `research` (only with `--research`) |
| | [Synthesis](#synthesis) | `init_task_synthesis`, `data_symbol_synthesis` |
| | [Banner VA](#banner-va) | none |
| | [kallsyms anchors and System.map tiers](#kallsyms-anchors-and-systemmap-tiers) | `system_map`, `system_map_residue` |
| | [Post-merge objects](#post-merge-objects) | none |
| Layout check | [Layout check](#layout-check) | `layout_anomalies` |
| ISF | [ISF](#isf) | `isf_generate`, `isf_validate` |

### Open the dump

`MemoryDump` maps the file read-only and picks a format adapter: raw, [LiME](../reference/glossary.md#lime),
[ELF core](../reference/glossary.md#elf-core) or VMware `.vmem`. From here on every stage reads by *physical*
address, and the adapter finds the file offset. See [Address frames](address-frames.md).

### Discovery

A pre-flight (`viability`) rejects a dump whose pages are all copies of one page,
for example a capture whose read path failed. The discovery wave then scans for
every `Linux version` string and, unless `--arch` or the banner already named an
x86 architecture, for a device tree. The banner gives the kernel release and the first reading of the
architecture. When RAM holds more than one kernel release, the running kernel's
own vmcoreinfo note decides which banner is live. See
[Linux banner](banner.md). How the banner, the container header and the byte-order probes are
weighed against each other is in [Architecture and byte order](architecture.md).

### BTF

The BTF scanner looks for the BTF magic near the banner hints, and the parser
reads every candidate in confidence order. A failed parse can trigger a
re-scan (`btf_rescan`) past a decoy. The ranking prefers the candidate that
names the most structs and unions
([`rank_btf_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L48)).
On a tie it prefers the copy nearest the live banner, if the note decided which banner is
live (see [Discovery](#discovery)). Otherwise the scanner's
confidence order decides.

With no BTF blob at all, the run leaves this path for the no-BTF legs.
When blobs exist but none parses, structural recovery comes first (Mode C, then
`ws8_structural_recovery`, both only with `--research`), and the no-BTF legs follow. See the
two orders under [Regime 4](regimes.md#regime-4-no-btf), and [BTF](btf.md).

### kallsyms

The kallsyms scanner uses the BTF blob and the banner as anchors, because all
three sit together in the image's read-only data. It decodes the table and removes the
KASLR slide, so the symbols stay in the [link-time frame](../reference/glossary.md#link-frame). It also records
which banner copy the table agrees with. See [kallsyms](kallsyms.md).

### vmcoreinfo note, KASLR slide and hardware anchor

The kernel writes a note about itself for crash tools. Pakunoda reads it on
every run, because it carries layout facts (the KASLR offset, `phys_base`,
`kimage_voffset`, `VA_BITS`) as well as symbols. Where kallsyms gave no slide,
the note's `KERNELOFFSET` becomes the run's slide. A [hardware anchor](../reference/glossary.md#hardware-anchor)
(the x86-64 IDT, the AArch64 exception vectors) locates kernel text with no symbols at all,
but it is never a slide source. See [vmcoreinfo](vmcoreinfo.md) and [KASLR](kaslr.md).

### Kernel tables

`__ksymtab` holds the exported symbols. It depends on `CONFIG_MODULES`, not on
`CONFIG_KALLSYMS`, so it survives a kernel with no kallsyms. The carve fills
gaps in the shared symbol table. It runs only while a required symbol is missing.
On the BTF path, that symbol must also be one that some kernel exports
([`_ksymtab_gate_open`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L205)).

### Per-CPU symbols

BTF describes the `.data..percpu` section, and Pakunoda adopts its variables (for example
`runqueues`) as symbols. On x86_64 they stay section offsets, unless the symbol table states
a kernel-address `__per_cpu_start`; then Pakunoda adopts none of them. Offsets are right for
an x86_64 SMP kernel up to v6.14, which links the section at zero
([`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v6.14/source/arch/x86/kernel/vmlinux.lds.S#L225)).
From v6.15 x86_64 links it at an ordinary address
([`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.15/source/arch/x86/kernel/vmlinux.lds.S#L333)).
On other architectures one frame step rebases the variables onto a single `__per_cpu_start`,
or drops them all. See [Per-CPU symbols](percpu.md).

### DATASEC globals, banner revalidation and research

Next, Pakunoda places the whole-image globals that BTF's DATASEC records name. It then
checks the banner choice again. A copy at the physical offset of the symbol table's
`linux_banner` wins outright. Otherwise Pakunoda replaces a banner that lies far from every
BTF and kallsyms hit with a closer copy. The `--research` tiers run here only when asked for.

### Synthesis

When the symbol table lacks `init_task` or another symbol the synthesis supplies,
the run finds `init_task` in memory. From `init_task` it follows pointers to other
data symbols, such as `init_files`, `init_mm`, `swapper_pg_dir` and `init_net`, and
it scans near `init_task` for the module list. See [init_task](init-task.md)
and [Symbols without kallsyms](../no-kallsyms/index.md).

### Banner VA

When the symbol table still lacks `linux_banner`, Pakunoda computes its virtual address
from the banner's physical address and the [image delta](../reference/glossary.md#image-delta). Only a copy that
lands inside the [kernel-image window](../reference/glossary.md#kernel-image-window) qualifies. See
[Linux banner](banner.md).

### kallsyms anchors and System.map tiers

Pakunoda publishes the kallsyms tables themselves as symbols. A stale
`/boot/System.map` found in the page cache then fills remaining gaps, after checks
against the live symbols. The residue tier follows. It carves `System.map` pages scattered
through the page cache and adopts only the pages that pass its per-page checks. Both tiers are
[demand-gated](../reference/glossary.md#demand-gate): each runs only while a required symbol
is still missing, unless the run lifts the gate, for example with `--force-recovery`.

Neither tier runs last
([`_post_synthesis_tiers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L341)).
An alias pass follows them and names x86-64's `swapper_pg_dir` at the address of
`init_top_pgt`. The [post-merge objects](#post-merge-objects) come after that.

### Post-merge objects

Some Volatility plugins need objects that the merged table can still lack. A
[post-merge tier](../reference/glossary.md#post-merge-tier) recovers each missing one: the `/proc/net` objects,
the timekeeper, a set of static objects, `_text` and `_etext`.

### Layout check

The check compares every symbol's address with the address class recorded for that symbol
([`AddressClass`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/symbol_invariants.py#L34)).
The classes are a kernel-image address, a per-CPU offset, a module address and a declared
physical address.
The check judges a symbol with no recorded class as a kernel-image address
([`_collect_class_anomalies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/symbol_invariants.py#L276)).
Every anomaly that this check finds carries a class, so the check drops each convicted symbol,
with a warning, before it reaches the profile
([`_check_and_omit_layout_anomalies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L350)).
The check judges each symbol's address on its own. It compares no types and no two sources;
those comparisons are the [cross-checks](#cross-checks) below.

### ISF

The ISF generator writes the types and symbols. It types each symbol, adds the
banner's `constant_data`, and emits size-zero tombstones for forward
declarations. The profile is then sealed with its provenance and validated for
Volatility loadability. See [ISF output](isf-output.md).

## Cross-checks between sources {#cross-checks}

Separate stages read the banner, BTF, kallsyms and the vmcoreinfo note, and several stages
compare one source with another (a [cross-check](../reference/glossary.md#cross-check)).

A disagreement has one of four outcomes. *Refuse*
drops the disagreeing reading and the run goes on without it. *Warn* keeps everything and
records a warning. *Switch* replaces the held choice with another copy. *Rank* only orders
candidates and drops nothing. The numbers match the figure.

![Four boxes, linux_banner, the vmcoreinfo note, BTF and kallsyms with the symbol table built on it, joined by solid edges carrying numbered cross-checks and two dashed edges for checks the code does not make, with a legend giving each check's outcome](../assets/diagrams/how-it-works-cross-checks.svg)

| # | What is compared | Code | On disagreement | Explained in |
|---|---|---|---|---|
| 1 | The note's `OSRELEASE` against the banner release | [`_judge_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L305) | Refuse the note, with a warning ([`_warn_vmcoreinfo_rejections`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L171)); the banner stands. | [vmcoreinfo](vmcoreinfo.md#the-release-check) |
| 2 | On a dump holding several releases, the running kernel's note against the banner releases | [`_settle_running_kernel`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L353) | Switch to the banner of the release the note names, with a warning. Notes of one release that disagree on `KERNELOFFSET` or a `SYMBOL()` name no running kernel, and every choice stands ([`running_kernel_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L442)). | [Linux banner](banner.md#the-running-kernel-names-the-release) |
| 3 | The note's `SYMBOL()` values against kallsyms: one displacement must explain every shared name, and must equal a stated `KERNELOFFSET` | [`_resolve_kernel_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L190) | Refuse the note, with a warning. | [vmcoreinfo](vmcoreinfo.md#one-displacement-against-kallsyms) |
| 4 | A decoded kallsyms table against the running kernel's note | [`_record_running_kernel_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1326) | Switch: the table is passed over and the search goes on. If it is still the only table, it is kept with a warning ([`_warn_if_not_running_kernel_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L96)). | [vmcoreinfo](vmcoreinfo.md#the-release-check) |
| 5 | A note-directed kallsyms decode against the note: table locations and `_stext` | [`_note_disagreement`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1091) | Refuse the directed table; the memory-wide search runs instead. | [kallsyms](kallsyms.md#the-note-directed-path) |
| 6 | The note's `KERNELOFFSET` against kallsyms (shared symbols, KASLR alignment, the table's own image delta). This runs only when kallsyms decodes in the link frame, so that its slide reads as an [assumed zero](../reference/glossary.md#assumed-zero). With no kallsyms slide at all, Pakunoda takes the note's offset ungated. | [`_note_slide_is_corroborated`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L109) | Refuse the note's slide, with a warning. | [KASLR](kaslr.md#the-notes-gates) |
| 7 | Same-release banner copies against kallsyms' `linux_banner` and `init_task` | [`settle_banner_copy`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1764) | Switch only when exactly one copy places a running `init_task`, with a warning; otherwise the held copy stands. | [Linux banner](banner.md#symbol-agreement-picks-the-copy) |
| 8 | Banner copies against the symbol table's `linux_banner`, translated to a physical offset | [`_revalidate_banner_proximity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery_wave.py#L201) | Switch to the one copy at that offset. | [Linux banner](banner.md#anchor-proximity) |
| 9 | BTF copies against the running kernel's banner copies | [`rank_btf_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L48) | Rank only: after the named-struct count, the copy nearest a running banner wins a tie. That key needs the running kernel's note, which is read here only on a dump with two or more releases. Otherwise the scanner's confidence order decides. Nothing is refused. | [BTF](btf.md#ranking-the-copies) |
| 10 | The banner against every BTF and kallsyms hit | [`_revalidate_banner_proximity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery_wave.py#L201) | Switch to a closer copy when the banner lies more than [128 MiB](../reference/thresholds.md#banner-isolation-radius) from every hit, with a warning. | [Linux banner](banner.md#anchor-proximity) |
| 11 | The emitted types against the note's `OFFSET()` and `SIZE()` lines | [`check_vmcoreinfo_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo_layout.py#L148) | Warn only; never refuse. | [vmcoreinfo](vmcoreinfo.md#what-pakunoda-adopts) |
| 12 | A BTF DATASEC section's variables against the names they share with the symbol table (kallsyms and the tiers before): each proposes a section base | [`_judge`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/datasec_globals.py#L120) | Refuse the whole section when the bases disagree or fewer than [two](../reference/thresholds.md#datasec-min-agreeing-anchors) anchors exist. | [DATASEC globals](#datasec-globals-banner-revalidation-and-research) |
| 13 | The per-CPU offsets (the BTF DATASEC and the `__ksymtab` carve) against the symbol table's `__per_cpu_start` and the per-CPU names it places at kernel addresses | [`_settle_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L118) | Refuse the base and drop every pending per-CPU symbol. On x86_64, a kernel-address `__per_cpu_start` refuses the DATASEC offsets outright ([`_decline_percpu_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L184)). | [Per-CPU symbols](percpu.md#settling-one-base-and-publishing) |

Three comparisons do not exist, although a reader can expect them. The banner's release text is never
compared with BTF, because BTF carries no release string
([`vmcoreinfo_layout.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo_layout.py#L4)).
The banner's text is never compared with anything kallsyms holds; kallsyms only places
copies, through the addresses of `linux_banner` and `init_task` (checks 7 and 8). And a BTF
blob is never refused for disagreeing with the note: check 11 warns, because one false
contradiction would otherwise cost the whole profile.

## Without BTF

When no BTF parses, `_run_no_btf_legs` runs instead. It still scans kallsyms,
reads the hardware anchor and the vmcoreinfo note, and carves the kernel's own
tables. Then it tries the legs that build types, most exact first, and stops at
the first that completes the run.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    ks("kallsyms, hardware anchor,<br/>vmcoreinfo note")
    ks --> carve("<code>ksymtab</code>, <code>kcrctab</code>,<br/><code>tracepoints</code>")
    carve --> exact{exact layout?}
    exact -- yes --> done[Profile]
    exact -- no --> near{donor or WS8?}
    near -- yes --> done
    near -- no --> fail[declined]
```

Each diamond stands for two legs, tried in this order; the first that completes the run ends it.

| Diamond | Leg, in order | Stage name | Completes when |
|---|---|---|---|
| exact layout? | vmcoreinfo types | `vmcoreinfo_types` | the note carries the member offsets |
| | layout types | `layout_types` | the image yields the layout |
| donor or WS8? | donor | `donor_fallback` | the image confirms a donor |
| | structural recovery | `ws8_structural_recovery` | structural type recovery builds the types (only with `--research`) |

The `declined` node is the run's error, which names what was observed.

The vmcoreinfo-types leg uses the member offsets the note publishes. The layout
leg reads the image's own static instances and [task ring](../reference/glossary.md#task-ring). The donor leg borrows
a profile from a related build and keeps it only when the image confirms it.
The structural leg (`ws8_structural_recovery`) is structural type
recovery, the last resort, and runs only with `--research`. When the run found BTF blobs but
parsed none, it tries structural recovery before these legs, and the legs skip it. See
[Layouts without BTF](../no-btf/index.md) and the
[donor ladder](../no-btf/donor-ladder.md).
