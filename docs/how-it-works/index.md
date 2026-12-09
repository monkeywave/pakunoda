# How it works

A running Linux kernel carries a description of itself in its own memory.
Pakunoda reads that description out of a raw memory image and turns it into a
Volatility 3 ISF profile. It never needs the kernel's `vmlinux` or a pre-built
profile on disk.

## The central idea

Three self-describing artefacts sit in the kernel image's read-only data:

- **BTF**, the BPF Type Format blob, describes every type the kernel was built
  with. A kernel built with `CONFIG_DEBUG_INFO_BTF=y` keeps it in its
  [`.BTF`](https://elixir.bootlin.com/linux/v6.12/source/include/asm-generic/vmlinux.lds.h#L639)
  section. See [BTF](btf.md).
- **kallsyms** is the compressed symbol table the kernel uses to print stack
  traces. It maps names to addresses. See [kallsyms](kallsyms.md).
- **`linux_banner`** is the "Linux version ..." string. It names the kernel
  release and is the key Volatility matches a profile against. See
  [Linux banner](banner.md).

When all three are present, the profile is a matter of reading and translating
them. When one is missing, a fallback takes over. Each fallback either produces
an answer it has checked against the image or declines, so the run can move on
to the next one:

- **No full kallsyms**: the data symbols the kernel did not name are
  synthesised from the image. See [Symbols without kallsyms](../no-kallsyms/index.md).
- **No BTF**: the struct layouts are recovered from the image itself, from the
  kernel's [vmcoreinfo](vmcoreinfo.md) note, or from a donor profile that a
  read of this image confirms. See [Layouts without BTF](../no-btf/index.md) and
  [Donors](../usage/donors.md).

Which fallbacks run depends on how the kernel was built. [Kernel regimes](regimes.md)
sorts the possibilities into four regimes.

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
| Discovery | [Discovery](#discovery) | `viability`, `discovery_wave` |
| BTF parsed? | [BTF](#btf) | `btf_scan`, `btf_parse`, `btf_rescan` |
| kallsyms, note, slide, kernel tables, per-CPU | [kallsyms](#kallsyms) | `kallsyms` |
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

`MemoryDump` maps the file read-only and picks a format adapter: raw, LiME,
ELF core or VMware `.vmem`. From here on every stage reads by *physical*
address, and the adapter finds the file offset. See [Address frames](address-frames.md).

### Discovery

A pre-flight (`viability`) rejects files that cannot hold a kernel. The
discovery wave then scans for every `Linux version` string and, on ARM64, for a
device tree. The banner gives the kernel release and the first reading of the
architecture. When RAM holds more than one kernel release, the running kernel's
own vmcoreinfo note decides which banner is live. See
[Linux banner](banner.md). How the banner, the container header and the byte-order probes are
weighed against each other is in [Architecture and byte order](architecture.md).

### BTF

The BTF scanner looks for the BTF magic near the banner hints, and the parser
reads every candidate in confidence order. A failed parse can trigger a
re-scan (`btf_rescan`) past a decoy. The ranking prefers the candidate that
names the most structs and unions, then the one nearest the running kernel's
banner. With no BTF blob at all, the run leaves this path for the no-BTF legs.
When blobs exist but none parses, structural recovery is tried first and the
no-BTF legs follow. See [BTF](btf.md).

### kallsyms

The kallsyms scanner uses the BTF blob and the banner as anchors, because all
three sit together in `.rodata`. It decodes the table, removes the KASLR slide
so the symbols are kept in the link-time frame, and records which banner copy
the table agrees with. See [kallsyms](kallsyms.md).

### vmcoreinfo note, KASLR slide and hardware anchor

The kernel writes a note about itself for crash tools. Pakunoda reads it on
every run, because it carries layout facts (the KASLR offset, `phys_base`,
`kimage_voffset`, `VA_BITS`) as well as symbols. Where kallsyms gave no slide,
the note's `KERNELOFFSET` becomes the run's slide. A hardware anchor (the
x86-64 IDT, the AArch64 exception vectors) can pin the kernel text base with no
symbols at all. See [vmcoreinfo](vmcoreinfo.md) and [KASLR](kaslr.md).

### Kernel tables

`__ksymtab` holds the exported symbols. It depends on `CONFIG_MODULES`, not on
`CONFIG_KALLSYMS`, so it survives a kernel with no kallsyms. The carve fills
gaps in the shared symbol table. On the BTF path it is skipped when no symbol
still missing is one a kernel exports.

### Per-CPU symbols

BTF describes the `.data..percpu` section. Its variables (for example
`runqueues`) are adopted as symbols. On x86_64, where the section is linked at
zero, they stay offsets; elsewhere one frame step rebases them all onto a single
`__per_cpu_start`, or drops them. See [Per-CPU symbols](percpu.md).

### DATASEC globals, banner revalidation and research

Whole-image globals that BTF's DATASEC records name are placed next. The banner
choice is then checked again against the BTF and kallsyms anchors: a
banner far from both is replaced by a closer copy. The `--research` tiers run
here only when asked for.

### Synthesis

When kallsyms has no `init_task`, the run finds it in memory. From `init_task`
it follows pointers to other data symbols: `init_files`, `init_mm`,
`swapper_pg_dir`, `init_net` and the module list. See [init_task](init-task.md)
and [Symbols without kallsyms](../no-kallsyms/index.md).

### Banner VA

When kallsyms does not name `linux_banner`, its virtual address is computed
from the banner's physical address and the kernel-image delta. Only a copy that
lands inside the kernel-image window qualifies. See [Linux banner](banner.md).

### kallsyms anchors and System.map tiers

The kallsyms tables themselves are published as symbols. A stale
`/boot/System.map` found in the page cache fills remaining gaps, after checks
against the live symbols. A second, per-page verified residue tier runs last.

### Post-merge objects

Objects some Volatility plugins need are recovered from the merged table when
it still lacks them: the `/proc/net` objects, the timekeeper, a set of static
objects, `_text` and `_etext`.

### Layout check

Every symbol is checked against the address class it should have (text, data,
per-CPU). A symbol the check convicts is dropped before it reaches the profile.

### ISF

The ISF generator writes the types and symbols. It types each symbol, adds the
banner's `constant_data`, and emits size-zero tombstones for forward
declarations. The profile is then sealed with its provenance and validated for
Volatility loadability. See [ISF output](isf-output.md).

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
| | layout types | `layout_types` | the layout is read from the image |
| donor or WS8? | donor | `donor_fallback` | a donor is confirmed by the image |
| | structural recovery | `ws8_structural_recovery` | structural type recovery builds the types |

The `declined` node is the run's error, which names what was observed.

The vmcoreinfo-types leg uses the member offsets the note publishes. The layout
leg reads the image's own static instances and task ring. The donor leg borrows
a profile from a related build and keeps it only when the image confirms it.
The structural leg (`ws8_structural_recovery`) is structural type
recovery, the last resort. See
[Layouts without BTF](../no-btf/index.md) and the
[donor ladder](../no-btf/donor-ladder.md).
