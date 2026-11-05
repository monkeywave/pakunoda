# vmcoreinfo

How Pakunoda reads the kernel's vmcoreinfo note.

VMCOREINFO is a short text the kernel writes about itself so that crash-dump tools
such as `makedumpfile` and `crash` can read a dump without debug symbols. It names
the release, a few symbol addresses, some struct sizes and member offsets, and, on
x86_64, the KASLR offset the kernel chose at boot. Pakunoda treats it as one more
self-description in memory, next to [BTF](btf.md), [kallsyms](kallsyms.md) and the
[banner](banner.md).

## What the kernel writes

The note is built at boot, not at crash time.
[`crash_save_vmcoreinfo_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L121)
runs as a
[`subsys_initcall`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L229)
whenever
[`VMCORE_INFO`](https://elixir.bootlin.com/linux/v6.12/source/kernel/Kconfig.kexec#L8)
is enabled, so a live capture of a running system carries the note too. Each line is
appended by
[`vmcoreinfo_append_str`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L88)
into a page-sized buffer, `vmcoreinfo_data`. The buffer is then wrapped in an ELF note
named
[`VMCOREINFO_NOTE_NAME`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L24)
(`"VMCOREINFO"`) by
[`update_vmcoreinfo_note`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L56).
At crash time
[`crash_save_vmcoreinfo`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L75)
adds a `CRASHTIME=` line.

The file name changed in 6.9. Up to v6.8 the same code lives in `kernel/crash_core.c`
([v6.1 `crash_save_vmcoreinfo_init`](https://elixir.bootlin.com/linux/v6.1/source/kernel/crash_core.c#L401)).

The lines come from a small family of macros in
`include/linux/vmcore_info.h`:

| Line | Macro | Example |
|---|---|---|
| `OSRELEASE=` | [`VMCOREINFO_OSRELEASE`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L41) | `OSRELEASE=6.12.0` |
| `BUILD-ID=` | [`VMCOREINFO_BUILD_ID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L43) | 20-byte GNU build id, hex |
| `PAGESIZE=` | [`VMCOREINFO_PAGESIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L49) | `PAGESIZE=4096` |
| `SYMBOL(name)=` | [`VMCOREINFO_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L51) | `SYMBOL(_stext)=ffffffff81000000` (hex, no `0x`) |
| `SIZE(name)=` | [`VMCOREINFO_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L55) | `SIZE(list_head)=16` (decimal) |
| `OFFSET(s.f)=` | [`VMCOREINFO_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L61) | `OFFSET(list_head.prev)=8` (decimal) |
| `LENGTH(name)=` | [`VMCOREINFO_LENGTH`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L67) | array lengths |
| `NUMBER(name)=` | [`VMCOREINFO_NUMBER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L69) | `NUMBER(phys_base)=...` (signed decimal, or hex with `0x`) |

The generic part names, among others,
[`init_uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L142),
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L146),
[`_stext`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L148)
and, when kallsyms is built in, the kallsyms tables themselves, from
[`kallsyms_names`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L215)
to
[`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L220).
Each architecture then adds its own lines in `arch_crash_save_vmcoreinfo`. On x86_64
that adds
[`phys_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L12),
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L13),
[`pgtable_l5_enabled`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L14)
and the KASLR offset as
[`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L21).

The `SYMBOL()` values are runtime addresses, after KASLR. That makes the note both
useful and dangerous: it tells the truth about *this* boot, and nothing about a
different boot whose note survives in page cache.

```text
OSRELEASE=6.12.0-example
BUILD-ID=…
PAGESIZE=4096
SYMBOL(init_uts_ns)=ffffffff9a8165e0
SYMBOL(swapper_pg_dir)=ffffffff9a62c000
SYMBOL(_stext)=ffffffff99200000
SIZE(list_head)=16
OFFSET(list_head.next)=0
OFFSET(list_head.prev)=8
NUMBER(phys_base)=0
SYMBOL(init_top_pgt)=ffffffff9a62c000
NUMBER(pgtable_l5_enabled)=0
KERNELOFFSET=18200000
```

The values above are illustrative, not from a real dump.

## How Pakunoda finds it

`VMCoreinfoScanner`
([`scanners/vmcoreinfo_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py))
does not parse ELF note headers. It searches every physical region for the text
`OSRELEASE=`, reads a window around each hit, and keeps the NUL-bounded run of text
that contains it. A candidate with no `OSRELEASE=` line is dropped. The note can
appear several times: the text sits both in `vmcoreinfo_data` and inside the ELF note,
and page cache can hold more. Byte-identical copies are expected.

The parser keeps these lines:

- `OSRELEASE` and `PAGESIZE`;
- `SYMBOL(name)` as hex addresses;
- `OFFSET(struct.member)` and `SIZE(name)` as decimal integers;
- `NUMBER(name)` with base detection, so negative values and `0x` values both parse;
- `KERNELOFFSET` as bare hex.

It does not read `BUILD-ID`, `LENGTH()` or `CRASHTIME`.

Two traps the scanner's docstring records. `phys_base` arrives as
`NUMBER(phys_base)`, never as `SYMBOL(phys_base)`. And `SYMBOL(mem_section)` reports
the *value* of a pointer variable, not the address of the symbol (note the
`VMCOREINFO_SYMBOL_ARRAY` form above), so every `SYMBOL()` is range-checked before
use rather than trusted by name.

## Locating is not trusting

Selection and cross-validation live in `select_vmcoreinfo` and
`running_kernel_note`
([`core/vmcoreinfo.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py)).
A note is accepted only if it describes the kernel that is running:

```mermaid
flowchart TD
    C[Note candidate] --> R{OSRELEASE equals<br/>the banner's release?}
    R -- no --> X1[Rejected: describes X, not the running Y]
    R -- yes --> S[Range-check SYMBOL values,<br/>drop pointer-valued ones]
    S --> K{Shares symbols with kallsyms?}
    K -- yes --> D{One displacement for all,<br/>equal to KERNELOFFSET?}
    D -- no --> X2[Rejected: distinct displacements /<br/>KERNELOFFSET contradicts]
    D -- yes --> A[Accepted, cross-validated]
    K -- no --> O{KERNELOFFSET present?}
    O -- no --> X3[Rejected: no KERNELOFFSET<br/>and no symbol overlap]
    O -- yes --> A2[Accepted on OSRELEASE alone,<br/>with a warning]
```

Each rejection is reported as a `Vmcoreinfo rejected: …` warning that names the
reason. A note accepted without any symbol to compare carries the warning
`Vmcoreinfo accepted on its OSRELEASE alone…`, so the reader knows how much weight
it bears. Before kallsyms runs, `running_kernel_note` applies a stricter rule: if the
notes name different releases, or same-release notes disagree on `KERNELOFFSET` or
on a symbol value, it returns no note at all.

The accepted symbols are de-shifted to the link frame and range-checked again. See
[Address frames](address-frames.md) for what "link frame" and "runtime frame" mean.

## What Pakunoda adopts

The note fills gaps. It never overrides a decoded kallsyms table.

- **Symbols.** Names the note publishes and kallsyms does not are adopted with
  provenance `vmcoreinfo` and listed under `vmcoreinfo_adopted` in the run metadata.
  The tier order is kallsyms, then vmcoreinfo, then a page-cache `System.map`.
  `SYMBOL(swapper_pg_dir)` is the most valuable of them: it gives Volatility its
  page-table root with no kallsyms at all (see [Page tables](page-tables.md)).
- **KASLR slide.** The slide measured from kallsyms comes first. A non-zero
  `KERNELOFFSET` from the accepted note is the second choice. For a self-relative
  kallsyms table, which is decoded in the link frame, the note's slide is used only
  when it is corroborated. See [KASLR](kaslr.md).
- **Image delta.** `phys_base` and, on arm64, `kimage_voffset` give the distance
  between kernel virtual and physical addresses. The note's delta is withheld when
  it states a non-zero `KERNELOFFSET` but no slide has been established.
- **Paging facts.** `NUMBER(pgtable_l5_enabled)` settles x86_64 five-level paging
  outright, and the note's `VA_BITS`, module and vmalloc bounds feed the translation
  layer.
- **Kallsyms tables.** The `SYMBOL(kallsyms_*)` lines let the kallsyms scanner read
  the tables where the note says they are (the directed path on [kallsyms](kallsyms.md)).
- **Layout checks.** `check_vmcoreinfo_layout`
  ([`core/vmcoreinfo_layout.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo_layout.py))
  compares every `SIZE()` and `OFFSET()` the note states against the emitted ISF and
  records the result under `vmcoreinfo_layout`. It warns and never refuses.
  Adjacent point releases share these facts, so the check cannot tell a profile from
  the next patch level.
- **Minimal types.** `build_vmcoreinfo_type_store`
  ([`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py))
  can build a minimal loadable ISF from a note that declares `SIZE(task_struct)` and
  the `comm`, `pid` and `tasks` offsets. `METHODOLOGY.md` records that no note
  measured in the project's corpus publishes a `task_struct` key, so this path exists
  but has not fired on a real note.

## Where it runs

The note is merged before the `__ksymtab` carve, on both the BTF and the no-BTF path.
The order matters because the carve needs an image delta to name what it finds.
The diagram shows the no-BTF order; on the BTF path the note is merged first and the
hardware anchor runs after it.

```mermaid
flowchart LR
    K[kallsyms] --> H[hardware anchor] --> V[vmcoreinfo merge] --> S["__ksymtab carve"]
```

The carve prefers the note's image delta and falls back to the architecture's fixed
delta. Before using it, the pipeline vets that delta by reading back `init_task`,
`init_uts_ns` and `linux_proc_banner`, names it can check partly because the note
merge filled them in first. If at least one check agrees, the delta is used. If
checks are possible and none agree, the delta is withheld and the carve only locates
the table. See [Without kallsyms](../no-kallsyms/index.md).
