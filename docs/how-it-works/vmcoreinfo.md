# vmcoreinfo

How Pakunoda reads the kernel's vmcoreinfo note.

VMCOREINFO is a short text the kernel writes about itself so that crash-dump tools
such as `makedumpfile` and `crash` can read a dump without debug symbols. It names
the release, a few symbol addresses, some struct sizes and member offsets, and, on
x86_64 and arm64, the KASLR offset the kernel chose at boot. Pakunoda treats it as one more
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
[`pgtable_l5_enabled`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L14),
the KASLR offset as
[`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L21)
and [`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L22).
On arm64 it adds
[`VA_BITS`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L22),
the module and vmalloc bounds,
[`kimage_voffset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L29)
and its own
[`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L35).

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
finds and parses candidate notes. It does not parse ELF note headers: it searches every
physical region for the text `OSRELEASE=` and keeps the text around each hit. Whether a
candidate describes the kernel that is running is decided later, in `select_vmcoreinfo`
and `running_kernel_note`
([`core/vmcoreinfo.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py)),
because that judgement needs the banner and the kallsyms table, which a scanner does not
have. Locating is not trusting: a dump can hold a note from another kernel, in page cache
or left over from a warm reboot, and accepting it would fill the symbol table with another
build's addresses.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(find OSRELEASE= text) --> B{release = banner?}
    B -->|yes, or no banner| C(range-check SYMBOL)
    C --> D{one displacement?}
    D -->|yes, and KERNELOFFSET<br/>agrees or is absent;<br/>or no overlap and<br/>KERNELOFFSET stated| E[accepted, gap-filling]
    E --> F(gates per consumer)
    B -->|no| X[rejected, with reason]
    D -->|otherwise| X
```

Each rejection is reported as a `Vmcoreinfo rejected: …` warning that names the reason. A
note accepted without any symbol to compare carries the warning
`Vmcoreinfo accepted on its OSRELEASE alone…`, so the reader knows how little it was
checked. Every consumer then applies gates of its own before it acts on the note.

## Details

The five steps below follow the chart. Each says what is read, the exact check, where every
number comes from, and which test pins it. The constants link to their rows in
[Thresholds](../reference/thresholds.md). The last step ends with one list of every check a
note passes through before any part of it is used.

### Finding the note text

**What is read.** The kernel keeps the text twice. It writes every line into
`vmcoreinfo_data`, a page it allocates zeroed
([`get_zeroed_page`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L123)),
and [`update_vmcoreinfo_note`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L56)
copies it into an ELF note through
[`append_elf_note`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L34).
The note opens with the three 32-bit words of
[`elf64_note`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L472):
`n_namesz` (11, the length of `"VMCOREINFO"` with its NUL), `n_descsz` (the text length)
and `n_type` (0). Then come the name
[`VMCOREINFO_NOTE_NAME`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L24),
padded to 4 bytes, the text itself, and a zeroed final header. Up to v6.8 the same code
lives in `kernel/crash_core.c`.

**The check.** The scanner looks for the bytes `OSRELEASE=`
([`_VMCOREINFO_PATTERN`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L50))
across every physical region, keeping at most
[64](../reference/thresholds.md#vmcoreinfo-pattern-hits) hits
([`_scan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L121)).
At each hit it reads [`_NOTE_READ_BYTES`](../reference/thresholds.md#vmcoreinfo-note-read),
16 KiB, starting 64 bytes before the hit
([`_read_note_text`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L184)).
[`_isolate_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L77)
then keeps only the bytes between the nearest NUL before the hit and the nearest NUL after
it. Inside the ELF note that run starts right after the padded name, so it is exactly the
text. A run with no line starting `OSRELEASE=` is dropped
([`_parse_vmcoreinfo`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L154)).

The `vmcoreinfo_data` copy starts a fresh page, so its run also takes the previous page's
bytes after their last NUL, at most 64. When there are such bytes and they do not end in a
line break, the same rule drops that copy.

Each surviving note scores [`0.4`](../reference/thresholds.md#vmcoreinfo-confidence-base)
`+ 0.1` per evidence item, capped at 0.95
([`_note_result`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L173)).
An item is one kind of line found, and `NUMBER(phys_base)` and `SYMBOL(page_offset_base)`
each add one more. The [three](../reference/thresholds.md#vmcoreinfo-results-kept) best notes are kept
([`_scan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L125)).

The parser keeps these lines and ignores the rest:

| Line | Parsed as | Code |
|---|---|---|
| `OSRELEASE=` | the first such line, stripped | [`L154`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L154) |
| `PAGESIZE=` | decimal; a non-integer value is ignored | [`_record_pagesize`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L207) |
| `SYMBOL(name)=` | hex without `0x` | [`_SYMBOL_RE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L51) |
| `OFFSET(struct.member)=`, `SIZE(name)=` | decimal | [`_OFFSET_RE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L52) |
| `NUMBER(name)=` | `int(value, 0)`: decimal, negative, or hex with `0x` | [`_NUMBER_RE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L58) |
| `KERNELOFFSET=` | bare hex, so `40000` reads as 256 KiB, not forty thousand | [`_KERNELOFFSET_RE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L62) |

`BUILD-ID`, `LENGTH()`, `CONFIG_*` and `CRASHTIME` are not read. `NUMBER(KERNEL_IMAGE_SIZE)`,
which x86_64 prints from v4.10
([`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v4.10/source/arch/x86/kernel/machine_kexec_64.c#L340)),
lands in the parsed `NUMBER()` map like any other number, but nothing consumes it yet: the
x86_64 image window is fixed at 1 GiB (see [Address frames](address-frames.md#details)).
`phys_base` arrives as `NUMBER(phys_base)` from v4.10
([`phys_base`](https://elixir.bootlin.com/linux/v4.10/source/arch/x86/kernel/machine_kexec_64.c#L331)).
Up to v4.9 the kernel printed
[`SYMBOL(phys_base)`](https://elixir.bootlin.com/linux/v4.9/source/arch/x86/kernel/machine_kexec_64.c#L331),
the address of the variable. Pakunoda treats that line as an ordinary symbol, so on such a
kernel the note states no [image delta](../reference/glossary.md#image-delta).
`SYMBOL(page_offset_base)` is recorded separately as the address of that variable, not as
the direct-map base
([`_record_kaslr_witnesses`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L250)).

**Why these values.** The kernel caps the text at
[`VMCOREINFO_BYTES`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L23),
one page, and truncates anything past it
([`VMCOREINFO_BYTES`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L98)).
The read keeps 16,320 bytes from the hit. That holds a whole note on 4 KiB pages; on 16 KiB
pages it misses at most the last 64 bytes of a note that fills its page. On 64 KiB pages the
bound is not derived. The 64-byte back-off only has to reach the NUL before the text. The
cap of 64 hits is a heuristic bound, not calibrated: `OSRELEASE=` also occurs in page-cached
kernel source and in format strings, so too small a cap could let decoys crowd out the
notes, and too large a cap only costs parse time. Keeping three is also a heuristic: the
selection below only needs the running kernel's note to be among them, and byte-identical
copies are expected.

![The VMCOREINFO note text in the ELF note and in vmcoreinfo_data, bytes increasing to the right. Top: the ELF note, with three header words, the padded name, the text and a final header. The 16 KiB read starts 64 bytes before the OSRELEASE= hit, which is 40 bytes before the header. The kept NUL-bounded run is exactly the text. Bottom: vmcoreinfo_data, where the text starts a zeroed page, so the kept run can also take up to 64 bytes of the previous page](../assets/diagrams/vmcoreinfo-note.svg)

**Worked example** (illustrative). A hit at physical `0x7f3c2010` reads `0x7f3c1fd0` to
`0x7f3c5fd0`. In the ELF-note copy the byte before the hit is the last NUL of
`VMCOREINFO\0\0`, and the text ends at its first NUL `0x6d4` bytes later. Those `0x6d4`
bytes are the note. A `SYMBOL(init_task)=…` line in whatever page follows cannot join it.

**Pinned by.** [`TestVMCoreinfoScanner`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_additional_scanners.py#L437),
including `test_a_neighbouring_buffer_cannot_contribute_symbols` and
`test_number_values_parse_in_every_radix_the_kernel_uses`.

### The release check

**What is read.** The note's `OSRELEASE`, which the kernel prints from
`init_uts_ns.name.release`, and the release the [banner](banner.md) reports.

**The check.** [`_judge_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L305)
rejects a note whose `OSRELEASE` differs from the banner's release with
*"note at 0x… describes 'X', not the running 'Y'"*. A note with no `OSRELEASE` is skipped
without a reason. With no banner the release check is skipped and the symbol check decides
alone. Notes are tried in order and the first that passes every check wins
([`select_vmcoreinfo`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L282)).

**Several kernels in RAM.** A dump can hold more than one kernel image, such as the running
one and a page-cached or kexec-staged build. Address order cannot say which one runs. Only
the running kernel writes its note, so the note decides. When the banner scan finds two or
more releases,
[`_settle_running_kernel`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L353)
runs the sweep early and asks
[`running_kernel_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L442)
for the note. That function is stricter than the selection. Notes naming none of the banner
releases are ignored. Notes naming two different releases cancel out. Notes naming one
release must agree on `KERNELOFFSET` and on every `SYMBOL()` value they both state
([`_same_release_notes_disagree`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L490)),
because a warm reboot can leave the previous boot's note in RAM. A fact one note omits is
not a disagreement. Any disagreement returns no note and logs a warning. The note found
re-selects that release's banner.

The note also steers the kallsyms scanner. A decoded table that the note contradicts cannot
end the search, and it ranks below every table the note does not contradict
([`note_agrees_with_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L511),
[`_record_running_kernel_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1326)).
Without such a note, as on a dump with one release, the note that names the banner's release
steers the scanner in the same way
([`_settle_kallsyms_directing_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L394)).
A table agrees when one displacement explains every shared symbol and that displacement is
0 (a runtime-frame decode) or the note's `KERNELOFFSET` (a [link-frame](../reference/glossary.md#link-frame) decode).
When the note states no `KERNELOFFSET`, any single displacement agrees. A table that shares
no symbol with the note is not judged.

**Why this value.** No threshold: release strings either match or they do not. The check
cannot separate two builds of one release, which is what the next two steps are for.

**Pinned by.** [`TestSelection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo.py#L79)
(`test_rejects_a_note_from_a_different_kernel`, `test_skips_a_stale_note_and_takes_the_live_one`),
[`TestRunningKernelNote`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo.py#L384),
[`TestNoteAgreesWithTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo.py#L411)
and the disagreement cases in
[`test_running_kernel_review.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_running_kernel_review.py#L246).

### The `SYMBOL()` range check

**What is read.** Every parsed `SYMBOL()` value. Most are addresses (`&name`), but
[`VMCOREINFO_SYMBOL_ARRAY`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L53)
prints the *value* of its argument. For an array such as `swapper_pg_dir` that is the
address. For the pointer
[`mem_section`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L159) it
is a direct-map pointer, not a symbol.

**The check.** [`_static_kernel_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L167)
keeps an entry only when it is a kernel virtual address and, after tag bits are masked, not
below the floor of the architecture's [kernel-image window](../reference/glossary.md#kernel-image-window)
for the banner's release (without a banner, the lowest candidate window). The window's top is
not tested. After acceptance the symbols are
moved into the link frame and the same check runs again
([`_link_frame_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L373)).

**Why this value.** The floor is the image window's lower bound, an architecture fact: on
x86_64 it is [`0xffffffff80000000`](../reference/thresholds.md#x86-64-text-window-low),
`__START_KERNEL_map`. A statically linked symbol cannot lie below the image. The x86_64
direct map and, since v5.4, the arm64 linear map at
[`PAGE_OFFSET`](https://elixir.bootlin.com/linux/v5.4/source/arch/arm64/include/asm/memory.h#L48)
lie below it, so their pointers fail without a name list. A value above the floor passes, because the top is not tested. The
[`vmemmap`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L156) line is
one: on arm64 that pointer is
[`VMEMMAP_START`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable.h#L31)
less an offset, above the kernel image. On x86_32 the image sits inside the direct map, so
direct-map pointers above it pass too.

**Worked example** (illustrative). `SYMBOL(mem_section)=ffff88807ffd5000` is a kernel
address but lies below `0xffffffff80000000`, so it is dropped.
`SYMBOL(swapper_pg_dir)=ffffffff9a62c000` is kept.

**Pinned by.** `test_a_pointer_value_masquerading_as_a_symbol_is_dropped` and
[`test_x86_64_floor_drops_direct_map_values`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo.py#L290).

### One displacement against kallsyms

**What is read.** The kept `SYMBOL()` values, the kallsyms table in the link frame, and the
note's `KERNELOFFSET`. x86_64 prints it as
[`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L21)
and arm64 as
[`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L35),
both from `kaslr_offset()`.

**The check.** [`_resolve_kernel_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L190)
computes `note − kallsyms` for every name both tables hold:

1. More than one distinct displacement: rejected, *"N distinct displacements against
   kallsyms over M shared symbols (…)"*, with the first four sampled.
2. One displacement, and a stated `KERNELOFFSET` that differs from it: rejected,
   *"KERNELOFFSET 0x… contradicts the 0x… measured over M shared symbols"*.
3. One displacement, agreeing or with no `KERNELOFFSET`: accepted, and that displacement is
   the note's slide. Kernels too old to print `KERNELOFFSET` get it this way.
4. No shared name and no `KERNELOFFSET`: rejected, *"no KERNELOFFSET and no symbol overlap
   with kallsyms"*.
5. No shared name but a `KERNELOFFSET`: accepted on the release alone, marked
   `cross_validated = False`, and warned about
   ([`_absorb_vmcoreinfo_facts`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L182)).

The accepted note's symbols are de-shifted by that displacement into the link frame
([de-shift](../reference/glossary.md#de-shift)). The merge withholds names that are aliases
of others (`swapper_pg_dir`, which x86_64 takes from `init_top_pgt`) from this comparison, because an alias
restates an entry and is not an independent observation. They are compared separately and
a mismatch is warned about as a *"Symbol alias disagreement"*
([`_warn_alias_disagreements`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L205)).

**Why this value.** KASLR moves the whole image by one constant, so every symbol of the
running kernel shows the same displacement. Two displacements mean two kernels. No tolerance
is allowed, because the displacement is exact by construction.

![KASLR on x86_64: the kernel image at its link-time, runtime and physical addresses. One constant slide separates the link-time and runtime addresses of every image symbol, and the image delta leads to physical memory](../assets/diagrams/kaslr-slide.svg)

**Worked example** (illustrative). The note says `SYMBOL(init_uts_ns)=ffffffff9a8165e0` and
`SYMBOL(_stext)=ffffffff99200000`. kallsyms says `init_uts_ns` is at `0xffffffff826165e0`
and `_stext` at `0xffffffff81000000`. Both differ by `0x18200000`, and the note states
`KERNELOFFSET=18200000`, so the note is accepted with a slide of `0x18200000`.

**Pinned by.** [`TestSelection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo.py#L137)
(`test_rejects_a_note_whose_symbols_do_not_share_one_displacement`,
`test_rejects_a_note_whose_stated_offset_contradicts_the_measurement`,
`test_derives_the_offset_when_the_kernel_does_not_print_it`,
`test_refuses_a_note_it_can_neither_place_nor_check`,
`test_accepts_without_overlap_when_the_kernel_states_the_offset`).

### Gates each consumer adds

**What is read.** The accepted `VMCoreinfoFacts`, and for each consumer the evidence it can
check the note against.

**The check.** Acceptance only lets the note fill gaps. A consumer that acts on it more
strongly adds its own gate:

- **The slide for a link-frame kallsyms table.** A self-relative table decodes in the link
  frame and measures a slide of zero, so the note's `KERNELOFFSET` would be the only slide.
  It is adopted only when three gates hold: the note was cross-validated over at least
  [`_MIN_PROMOTION_OVERLAP`](../reference/thresholds.md#kaslr-promotion-overlap), 2 shared
  symbols; the offset is non-negative and a multiple of the
  [KASLR alignment](../reference/thresholds.md#kaslr-alignment-x86-64); and it agrees with
  the slide the table's own image delta implies, when that can be computed
  ([`_note_slide_is_corroborated`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L109)).
- **The image delta for the `__ksymtab` carve.** It is withheld when the note states a
  non-zero `KERNELOFFSET` but no slide has been established, because it names runtime
  addresses that could not be de-shifted
  ([`_usable_note_image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L186)).
  Then it is read back
  ([`_vetted_carve_image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L269)):
  `swapper/` within [`WINDOW_CAP`](../reference/thresholds.md#layout-window-cap) (16 KiB) of
  `init_task`, and, when the release is known, the release within
  [`_RELEASE_SPAN`](../reference/thresholds.md#banner-release-span), 512 bytes, of
  `init_uts_ns` or `linux_proc_banner`. One agreement keeps the delta. Checks that were
  possible but all failed withhold it with
  *"__ksymtab: image delta 0x… withheld: nothing reads back at …"*. With nothing to check,
  the delta is used unvetted.
- **Types built from the note.** A note that publishes `SIZE(task_struct)` and the `comm`,
  `pid` and `tasks` offsets can seed a minimal profile. Without kallsyms overlap it is used
  only if a banner exists, the note names `init_task`, and the `init_task` found by a
  symbol-free scan reads `swapper/0\0` at the note's `comm` offset and pid 0 at its `pid`
  offset ([`_blind_init_task_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo_leg.py#L170)).
- **The address width.** A `VA_BITS` the note states that differs from the width the KASLR
  link base implies is kept, but reported as a conflict
  ([`_reconcile_va_bits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L109)).
- **The emitted types.** Every `SIZE()` and `OFFSET()` is compared with the ISF
  ([`check_vmcoreinfo_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo_layout.py#L148)).
  This only reports; it never refuses a profile.

**Why these values.** Two shared symbols is the smallest set in which displacements can
disagree; with one the agreement test cannot fail. The KASLR alignment is the kernel's
`PHYSICAL_ALIGN` on x86 and `SEGMENT_ALIGN` on arm64 (see the threshold rows). The
512-byte release span is a heuristic bound, not calibrated: its row says what breaks either
way.

**Every check, in one list.** A note passes through these before any part of it is used:

| # | Check | Outcome on failure | Code |
|---|---|---|---|
| 1 | The NUL-bounded text contains an `OSRELEASE=` line | candidate dropped | [`vmcoreinfo_scanner.py#L154`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L154) |
| 2 | Bytes past the terminator are not part of the note | not parsed | [`vmcoreinfo_scanner.py#L77`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L77) |
| 3 | Before kallsyms: notes name exactly one banner release | no running-kernel note | [`vmcoreinfo.py#L456`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L456) |
| 4 | Before kallsyms: same-release notes agree on `KERNELOFFSET` and `SYMBOL()` values | no running-kernel note, warning | [`vmcoreinfo.py#L490`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L490) |
| 5 | A kallsyms table agrees with the running kernel's note | table cannot end the search, ranked below uncontradicted tables | [`vmcoreinfo.py#L511`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L511) |
| 6 | `OSRELEASE` equals the banner's release | rejected | [`vmcoreinfo.py#L319`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L319) |
| 7 | Each `SYMBOL()` is a kernel address at or above the image floor | entry dropped | [`vmcoreinfo.py#L167`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L167) |
| 8 | Shared symbols show one displacement | rejected | [`vmcoreinfo.py#L210`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L210) |
| 9 | A stated `KERNELOFFSET` equals that displacement | rejected | [`vmcoreinfo.py#L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L218) |
| 10 | Some overlap or a stated `KERNELOFFSET` | rejected | [`vmcoreinfo.py#L205`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L205) |
| 11 | De-shifted symbols are still at or above the image floor | entry dropped | [`vmcoreinfo.py#L373`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L373) |
| 12 | Aliased names agree with the note | warning | [`pipeline_stages/vmcoreinfo.py#L205`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L205) |
| 13 | Slide promotion: overlap of at least 2 | slide not adopted, warning | [`kaslr.py#L131`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L131) |
| 14 | Slide promotion: aligned, non-negative offset | slide not adopted, warning | [`kaslr.py#L147`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L147) |
| 15 | Slide promotion: agrees with the table's image delta | slide not adopted, warning | [`kaslr.py#L162`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L162) |
| 16 | Image delta: no runtime-frame delta without a slide | delta withheld | [`kaslr.py#L208`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L208) |
| 17 | Image delta: reads back at `init_task`, `init_uts_ns` or `linux_proc_banner` | delta withheld, warning | [`kernel_tables.py#L269`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L269) |
| 18 | Note-built types without overlap: banner and `SYMBOL(init_task)` present | leg declines | [`pipeline_stages/vmcoreinfo.py#L251`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L251) |
| 19 | Note-built types without overlap: `comm` reads `swapper/0\0`, `pid` reads 0 | leg declines | [`vmcoreinfo_leg.py#L170`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo_leg.py#L170) |
| 20 | Stated `VA_BITS` matches the inferred width | conflict reported, note's width kept | [`translate.py#L109`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L109) |
| 21 | `SIZE()`/`OFFSET()` match the emitted ISF | reported only | [`vmcoreinfo_layout.py#L148`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo_layout.py#L148) |

**Pinned by.** [`test_pipeline_link_frame_promotion.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_link_frame_promotion.py),
[`test_pipeline_ksymtab_delta_vet.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_delta_vet.py),
the blind-leg cases in
[`test_pipeline_vmcoreinfo.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_vmcoreinfo.py#L530)
and [`test_vmcoreinfo_layout.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo_layout.py).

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
  the `comm`, `pid` and `tasks` offsets. The docstring of
  [`_try_vmcoreinfo_types`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo_leg.py#L36)
  names 3.10, 4.15 and 4.19 notes without `SIZE(task_struct)`, and mainline v6.12 prints no
  `task_struct` line at all
  ([`crash_save_vmcoreinfo_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L121)).
  On such kernels the path falls through.

## Where it runs

The note is merged before the `__ksymtab` carve, on both the BTF and the no-BTF path.
The order matters because the carve needs an image delta to name what it finds.
The diagram shows the no-BTF order; on the BTF path the note is merged first and the
hardware anchor runs after it.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    K[kallsyms] --> H[hardware anchor] --> V[vmcoreinfo merge] --> S["__ksymtab carve"]
```

The carve prefers the note's image delta and falls back to the architecture's fixed
delta. Before using it, the pipeline vets that delta by reading back `init_task`,
`init_uts_ns` and `linux_proc_banner`, names it can check partly because the note
merge filled them in first. If at least one check agrees, the delta is used. If
checks are possible and none agree, the delta is withheld and the carve only locates
the table. If none of the three names can be checked, the delta is used unvetted. See
[Without kallsyms](../no-kallsyms/index.md).
