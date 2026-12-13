# How it works

A running Linux kernel stores information about its own types and symbols in memory. Pakunoda
extracts this information from a raw memory image and generates an
[ISF](../reference/glossary.md#isf) profile for Volatility 3. It requires no `vmlinux` file.
Only if the image lacks usable [BTF](../reference/glossary.md#btf) and both the
[vmcoreinfo](../reference/glossary.md#vmcoreinfo) and layout recovery steps
[decline](../reference/glossary.md#decline-refusal) can Pakunoda use a pre-built profile as a
[donor](../usage/donors.md).

## The central idea

The read-only data of a Linux kernel can contain three artefacts that describe the kernel.

- **BTF** (BPF Type Format) describes the types used to build the kernel. With
  `CONFIG_DEBUG_INFO_BTF=y`, the kernel stores this information in the
  [`.BTF`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L639)
  section. See [BTF](btf.md).

    ![Four BTF type records, an INT, a STRUCT list_head with two members, a PTR and an ENUM, linked by type id, and the base_types, user_types and enums entries they become in the ISF, with bit offsets divided by eight into byte offsets](../assets/diagrams/btf-types-to-isf.svg)

- **[kallsyms](../reference/glossary.md#kallsyms)** maps symbol names to addresses. The kernel
  uses this compressed table to print stack traces. For the encoding, see
  [kallsyms](kallsyms.md).

    ![Four decoded kallsyms entries with runtime address, type letter and name: two text symbols that every table holds and two data symbols that only a CONFIG_KALLSYMS_ALL=y table holds, and the ISF symbols entries with link-time addresses after the KASLR slide is removed](../assets/diagrams/kallsyms-symbols-to-isf.svg)

- **`linux_banner`** contains the "Linux version ..." string that identifies the kernel release.
  Volatility uses the banner to match a profile to an image. See [Linux banner](banner.md).

Pakunoda translates the three artefacts into the five sections of an ISF profile. The figure
shows which section each artefact fills and which sources replace an artefact that is missing.

![Three artefacts in the kernel's read-only data, BTF, kallsyms and linux_banner, each with the sources that replace it when it is missing, and arrows to the ISF sections they fill: BTF to base_types, user_types and enums, kallsyms to symbols, and the banner to the constant_data of linux_banner; Pakunoda writes metadata itself](../assets/diagrams/how-it-works-central-idea.svg)

The abbreviated profile below shows the result. The numbers mark the five sections, which
[ISF output](isf-output.md) describes in detail.

![An abbreviated ISF profile in JSON with numbered markers on its five sections, metadata, base_types, user_types, enums and symbols, and arrows showing that the type of init_task names a user type and that pointer fields and enum bases refer to base_types](../assets/diagrams/isf-output-annotated.svg)

If the image contains all three artefacts, Pakunoda can read their contents and translate them
into the ISF format. Otherwise, it tries to recover the missing information. By default, each
method verifies its result against the image or declines so that the next method can run.

- **Incomplete or missing kallsyms.** Pakunoda reconstructs missing data symbols from the image.
  See [Symbols without kallsyms](../no-kallsyms/index.md).
- **Missing BTF.** The [vmcoreinfo](vmcoreinfo.md) note or the image itself can supply the
  structure layouts. If neither source suffices, Pakunoda can use a donor profile after checking
  it against the dump. See [Layouts without BTF](../no-btf/index.md) and
  [Donors](../usage/donors.md).

The available information depends on the kernel configuration. In [Kernel regimes](regimes.md),
we distinguish four cases.

These cases describe the possible inputs. Pakunoda never assigns an overall
[regime](../reference/glossary.md#regime) or classifies the image as self-describing. The first
decision depends on whether it can locate and parse a vmlinux BTF blob
([`_btf_types`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L616)).
Subsequent steps depend on the names available from kallsyms, which can include data and text
symbols, only text symbols or no usable symbols.

| Findings in the image | Recovery steps | Regime |
|---|---|---|
| Parsed BTF and kallsyms with data symbols | Use the types from BTF and the symbols from kallsyms. Later tiers supply the remaining names. | [Regime 1](regimes.md#regime-1-btf-and-full-kallsyms) |
| Parsed BTF and text-only kallsyms | Read the types from BTF. Recover data symbols from the vmcoreinfo note and [`__ksymtab`](../reference/glossary.md#ksymtab), locate [`init_task`](../reference/glossary.md#init-task) and follow its pointers. | [Regime 2](regimes.md#regime-2-kallsyms_alln) |
| Parsed BTF and no decodable kallsyms table | Follow the same steps as in regime 2. Only `KERNELOFFSET` in the note can supply the [slide](../reference/glossary.md#slide). | [Regime 3](regimes.md#regime-3-kallsymsn) |
| No BTF blob | Run the [no-BTF legs](#without-btf) in order. Try vmcoreinfo types, layout recovery, a donor and finally structural recovery (only with `--research`). | [Regime 4](regimes.md#regime-4-no-btf) |
| BTF blobs present but none parses | With `--research`, try Mode C and then structural recovery. If neither method succeeds or research is disabled, continue with the no-BTF steps and omit structural recovery. | [Regime 4](regimes.md#regime-4-no-btf) |

Each stage checks for the names it needs. For example, `init_task` synthesis runs if the table
lacks `init_task` or another symbol that synthesis can supply
([`_init_task_stage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L60)).
Layout recovery requires a table that already names `init_task`.

Pakunoda classifies the table only to explain a refusal. If the layout step finds no
`init_task`,
[`_kallsyms_regime`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L79)
uses the total symbol count and the number of symbols with data-type letters recorded during
decoding. It describes the table as text-only if the latter account for less than
[1 %](../reference/thresholds.md#text-only-data-share) of the total.

The evaluation harness uses `kallsyms_regime` to simulate different kallsyms configurations
([`config.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/config.py#L111)).
Neither the CLI nor the Volatility 3 plugin exposes this setting.

## The pipeline

The method `Pipeline._execute` in
[`pipeline.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py) runs
the following stages in order. Each stage passes a frozen record to the next
([`pipeline_stages/state.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/state.py)).
The names in `code` correspond to the stage boundaries that Pakunoda reports during a run.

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

The diagram groups related stages. The table gives the execution order and the names reported
for each step. A step without a separate name runs within the preceding stage. Follow the links
for details.

| Chart node | Step | Stage names |
|---|---|---|
| Open the dump | [Open the dump](#open-the-dump) | none |
| Discovery | [Discovery](#discovery) | `viability`, `discovery_wave`, `vmcoreinfo` (only if RAM contains several releases), `research_accelerate` (only with `--research`) |
| BTF parsed? | [BTF](#btf) | `btf_scan`, `btf_parse`, `btf_rescan`. If all candidates fail to parse, the run can report `research_mode_c` (only with `--research`) and `ws8_structural_recovery`. The latter boundary can appear even when research is disabled. |
| kallsyms, note, slide, kernel tables, per-CPU | [kallsyms](#kallsyms) | `vmcoreinfo` (the note can guide the decoder), `kallsyms` |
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

The `MemoryDump` class maps the file for read-only access and selects the adapter for raw
memory, [LiME](../reference/glossary.md#lime), [ELF core](../reference/glossary.md#elf-core) or
VMware `.vmem`. Subsequent stages request data at *physical* addresses. The adapter translates
each address to a file offset. See [Address frames](address-frames.md).

### Discovery

The initial check (`viability`) rejects a dump if all pages are copies of one page. This can
occur when a capture fails to read memory. Pakunoda then searches for `Linux version` strings.
It also searches for a device tree unless `--arch` or the banner has already identified an x86
architecture.

The banner identifies the release and provides an initial indication of the architecture. If
memory contains several releases, the running kernel's vmcoreinfo note can identify the correct
banner. See [Linux banner](banner.md). The section on
[Architecture and byte order](architecture.md) explains how Pakunoda weighs the banner,
container header and byte-order checks.

### BTF

The scanner searches for the BTF magic near the banner locations. Pakunoda tries to parse every
candidate in order of confidence. If a candidate fails to parse, `btf_rescan` can extend the
search beyond a decoy.

The ranking favours the blob with the largest number of named structures and unions
([`rank_btf_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L48)).
If several candidates have the same count and the note identified the running kernel (see
[Discovery](#discovery)), the closest copy to a live banner takes precedence. Otherwise, the
scanner's confidence ranking resolves the tie.

If the scanner finds no BTF, Pakunoda proceeds directly to the no-BTF steps. If it finds blobs
but none parses, a run with `--research` first tries Mode C and then `ws8_structural_recovery`.
The no-BTF steps follow if necessary. See [Regime 4](regimes.md#regime-4-no-btf) for both
sequences and [BTF](btf.md) for the selection criteria.

### kallsyms

The kallsyms table, BTF and the banner occur near one another in read-only kernel data. The
scanner therefore uses the BTF blob and the banner to locate the table. After decoding it,
Pakunoda removes the KASLR slide to express addresses in the
[link-time frame](../reference/glossary.md#link-frame). It also records which copy of the banner
agrees with the table. See [kallsyms](kallsyms.md).

### vmcoreinfo note, KASLR slide and hardware anchor

The kernel writes a vmcoreinfo note for crash analysis tools. Pakunoda checks for this note on
every run because it can contain symbols and information about the memory layout, including the
KASLR offset, `phys_base`, `kimage_voffset` and `VA_BITS`. If kallsyms supplies no slide,
Pakunoda can use the note's `KERNELOFFSET`.

A [hardware anchor](../reference/glossary.md#hardware-anchor) can locate kernel text even if all
symbols are missing. Neither the x86-64 IDT nor the AArch64 exception vectors supply a slide.
See [vmcoreinfo](vmcoreinfo.md) and [KASLR](kaslr.md).

### Kernel tables

The export table `__ksymtab` depends on `CONFIG_MODULES` and can remain available when
`CONFIG_KALLSYMS` is disabled. Pakunoda uses it to supply missing names. By default, the search
requires a missing symbol that Volatility needs. On the BTF path, at least one missing name must
also be a possible kernel export
([`_ksymtab_gate_open`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L205)).

### Per-CPU symbols

The BTF description of `.data..percpu` can supply symbols such as `runqueues`. On x86_64,
Pakunoda retains section offsets unless the symbol table places `__per_cpu_start` at a kernel
address. In that case, it skips the new DATASEC entries. On x86_64 SMP kernels up to v6.14, the
linker places this section at address zero
([`PERCPU_VADDR`](https://elixir.bootlin.com/linux/v6.14/source/arch/x86/kernel/vmlinux.lds.S#L225)).
From v6.15 onwards, x86_64 uses an ordinary address
([`PERCPU_SECTION`](https://elixir.bootlin.com/linux/v6.15/source/arch/x86/kernel/vmlinux.lds.S#L333)).

On other architectures, Pakunoda rebases all pending variables to a single `__per_cpu_start`. If
it cannot establish that base, it withholds them all. See [Per-CPU symbols](percpu.md).

### DATASEC globals, banner revalidation and research

Pakunoda determines the addresses of global variables from the BTF DATASEC records for the
kernel image. It then rechecks the banner. A copy at the physical offset of `linux_banner` in
the symbol table takes precedence. Otherwise, if the selected copy lies far from all BTF and
kallsyms hits, Pakunoda selects a closer one. The research tiers run at this point only with
`--research`.

### Synthesis

If `init_task` or another symbol that synthesis can supply is missing, Pakunoda locates
`init_task` in memory. Its pointers lead to other data symbols, including `init_files`,
`init_mm`, `swapper_pg_dir` and `init_net`. Pakunoda also searches the surrounding memory for
the module list. See [init_task](init-task.md) and
[Symbols without kallsyms](../no-kallsyms/index.md).

### Banner VA

If `linux_banner` is still missing, Pakunoda derives its virtual address from the physical
address of the string and the [image delta](../reference/glossary.md#image-delta). It accepts a
copy only if the resulting address lies within the
[kernel-image window](../reference/glossary.md#kernel-image-window). See
[Linux banner](banner.md).

### kallsyms anchors and System.map tiers

Pakunoda adds the kallsyms tables themselves to the symbol table. It can then use a cached,
possibly stale `/boot/System.map` to fill gaps after comparing it with the live symbols. The
residue tier also examines individual `System.map` pages scattered throughout the page cache.
Each page must pass its own checks.

Both tiers are [demand-gated](../reference/glossary.md#demand-gate). They normally run only if a
required symbol is still missing. An option such as `--force-recovery` can bypass this
condition.

After both tiers
([`_post_synthesis_tiers`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L341)),
the alias step assigns the address of `init_top_pgt` to `swapper_pg_dir` on x86-64. The pipeline
then checks for missing [post-merge objects](#post-merge-objects).

### Post-merge objects

Some Volatility plugins require objects that can still be absent from the merged table. A
[post-merge tier](../reference/glossary.md#post-merge-tier) attempts to recover these names.
They include the `/proc/net` objects, the timekeeper, several static objects, `_text` and
`_etext`.

### Layout check

Pakunoda checks each symbol address against its recorded class
([`AddressClass`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/symbol_invariants.py#L34)).
An address can refer to the kernel image, a per-CPU offset, a module or an explicitly declared
physical location. If no class is recorded, the check assumes a kernel-image address
([`_collect_class_anomalies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/symbol_invariants.py#L276)).

Each anomaly identifies the affected class. Pakunoda issues a warning and omits the symbol from
the profile
([`_check_and_omit_layout_anomalies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L350)).
This check considers each address independently. The [cross-checks](#cross-checks) below compare
types or information from different sources.

### ISF

The ISF generator writes the types and symbols, assigns a type to each symbol and adds the
banner's `constant_data`. For forward declarations, it emits a placeholder of size zero.
Pakunoda then records the provenance of the profile and checks whether Volatility can load it.
See [ISF output](isf-output.md).

## Cross-checks between sources {#cross-checks}

Separate stages read the banner, BTF, kallsyms and the vmcoreinfo note. When two sources
describe the same property, a [cross-check](../reference/glossary.md#cross-check) can reveal
inconsistencies.

A disagreement can have four effects. *Refuse* discards the conflicting result and lets the run
continue. *Warn* retains all results and records a warning. *Switch* selects a different copy.
*Rank* changes only the candidate order. The numbers in the table correspond to those in the
figure.

![Four boxes, linux_banner, the vmcoreinfo note, BTF and kallsyms with the symbol table built on it, joined by solid edges carrying numbered cross-checks and two dashed edges for checks the code does not make, with a legend giving each check's outcome](../assets/diagrams/how-it-works-cross-checks.svg)

| # | What is compared | Code | On disagreement | Explained in |
|---|---|---|---|---|
| 1 | `OSRELEASE` in the note and the release in the banner | [`_judge_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L305) | Refuse the note, issue a warning ([`_warn_vmcoreinfo_rejections`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L171)) and retain the banner. | [vmcoreinfo](vmcoreinfo.md#the-release-check) |
| 2 | The note and the banners when the dump contains several releases | [`_settle_running_kernel`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L353) | Switch to the release named in the running kernel's note and issue a warning. If notes for one release disagree on `KERNELOFFSET` or a `SYMBOL()` value, they cannot identify the running kernel. All previous choices remain in effect ([`running_kernel_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L442)). | [Linux banner](banner.md#the-running-kernel-names-the-release) |
| 3 | `SYMBOL()` values in the note and addresses in kallsyms. One displacement must account for all shared names and agree with `KERNELOFFSET` if present. | [`_resolve_kernel_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L190) | Refuse the note and issue a warning. | [vmcoreinfo](vmcoreinfo.md#one-displacement-against-kallsyms) |
| 4 | A decoded kallsyms table and the running kernel's note | [`_record_running_kernel_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1326) | Continue the search and switch to a matching table if possible. If the original table is the only one, retain it and issue a warning ([`_warn_if_not_running_kernel_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L96)). | [vmcoreinfo](vmcoreinfo.md#the-release-check) |
| 5 | The table locations and `_stext` from a note-directed kallsyms decode and the corresponding values in the note | [`_note_disagreement`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1091) | Refuse the table and search the entire image. | [kallsyms](kallsyms.md#the-note-directed-path) |
| 6 | `KERNELOFFSET` in the note and the shared symbols, KASLR alignment and image delta from kallsyms. This check applies only if kallsyms decodes in the link frame and the slide is an [assumed zero](../reference/glossary.md#assumed-zero). If kallsyms supplies no slide, Pakunoda accepts the offset from the note without this check. | [`_note_slide_is_corroborated`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L109) | Refuse the slide from the note and issue a warning. | [KASLR](kaslr.md#the-notes-gates) |
| 7 | Banner copies for one release and the addresses of `linux_banner` and `init_task` in kallsyms | [`settle_banner_copy`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1764) | Switch and issue a warning only if exactly one copy places `init_task` at the location of the running kernel's idle task. Otherwise, retain the previous copy. | [Linux banner](banner.md#symbol-agreement-picks-the-copy) |
| 8 | Banner locations and the physical offset derived from `linux_banner` in the symbol table | [`_revalidate_banner_proximity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery_wave.py#L201) | Switch to the unique copy at that offset. | [Linux banner](banner.md#anchor-proximity) |
| 9 | BTF copies and the banners of the running kernel | [`rank_btf_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L48) | Rank the copies by the number of named structures and unions. If counts agree, prefer the copy closest to a live banner. This requires the running kernel's note, which this stage reads only if it finds at least two releases. Otherwise, use scanner confidence to resolve the tie. Keep all candidates. | [BTF](btf.md#ranking-the-copies) |
| 10 | The selected banner and all BTF and kallsyms hits | [`_revalidate_banner_proximity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery_wave.py#L201) | If every hit is more than [128 MiB](../reference/thresholds.md#banner-isolation-radius) away, switch to a closer copy and issue a warning. | [Linux banner](banner.md#anchor-proximity) |
| 11 | The emitted types and the `OFFSET()` and `SIZE()` entries in the note | [`check_vmcoreinfo_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo_layout.py#L148) | Issue a warning and retain the types. | [vmcoreinfo](vmcoreinfo.md#what-pakunoda-adopts) |
| 12 | BTF DATASEC variables and names already present in the symbol table from kallsyms and earlier tiers. Each shared name implies a section base. | [`_judge`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/datasec_globals.py#L120) | Refuse the entire section if the bases differ or fewer than [two](../reference/thresholds.md#datasec-min-agreeing-anchors) anchors are available. | [DATASEC globals](#datasec-globals-banner-revalidation-and-research) |
| 13 | Per-CPU offsets from BTF DATASEC and `__ksymtab`, the declared `__per_cpu_start` and per-CPU symbols with kernel addresses | [`_settle_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/percpu_frame.py#L118) | Refuse the base and withhold all pending per-CPU symbols. On x86_64, a kernel address for `__per_cpu_start` rules out the DATASEC offsets directly ([`_decline_percpu_datasec`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/percpu.py#L184)). | [Per-CPU symbols](percpu.md#settling-one-base-and-publishing) |

Three limitations are relevant when interpreting these checks. BTF contains no release string to
compare with the banner
([`vmcoreinfo_layout.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo_layout.py#L4)).
Likewise, kallsyms provides the addresses of `linux_banner` and `init_task` for locating a
banner copy (checks 7 and 8), but it provides no banner text for comparison. Finally, a
discrepancy between BTF and the note produces only a warning (check 11). Rejecting the blob on
this basis could discard the entire profile after a single incorrect comparison.

## Without BTF

On the no-BTF path, `_run_no_btf_legs` still scans for kallsyms, checks the hardware anchor and
vmcoreinfo note and examines the kernel tables. It then tries to recover the types, starting
with the most precise sources. The first step that produces a complete result ends the run.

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

Each diamond represents two alternatives. Pakunoda tries them in the order shown and stops as
soon as one completes the run.

| Decision | Recovery step | Stage name | Condition for completion |
|---|---|---|---|
| exact layout? | vmcoreinfo types | `vmcoreinfo_types` | The note supplies the required member offsets. |
| | layout types | `layout_types` | Pakunoda recovers the layout from the image. |
| donor or WS8? | donor | `donor_fallback` | By default, a check against the image confirms the donor. |
| | structural recovery | `ws8_structural_recovery` | Structural analysis supplies the types (only with `--research`). |

If none of these methods succeeds, the run ends at `declined` with an error that describes the
observations.

The first step reads the member offsets from the vmcoreinfo note. Layout recovery then examines
static instances and the [task ring](../reference/glossary.md#task-ring) in the dump. If these
sources are insufficient, Pakunoda can use a profile from a related build. By default, it
verifies the donor against the image.

With `--research`, structural recovery (`ws8_structural_recovery`) normally runs last. If the
scanner found BTF blobs but none parsed, Pakunoda has already tried this method before entering
the no-BTF path. It skips the second attempt. See [Layouts without BTF](../no-btf/index.md) and
the [donor ladder](../no-btf/donor-ladder.md).
