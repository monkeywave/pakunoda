# vmcoreinfo

How does Pakunoda identify the vmcoreinfo note of the running kernel?

To read a memory dump without debug symbols, tools such as `makedumpfile` and `crash` use a
short text that the kernel writes about itself. This text, VMCOREINFO, contains the release,
selected symbol addresses, structure sizes and member offsets. On x86_64 and arm64, it can also
specify the KASLR offset that the kernel selected at boot. Pakunoda reads this information from
memory along with [BTF](btf.md), [kallsyms](kallsyms.md) and the [banner](banner.md).

## What the kernel writes

A live capture can contain the note. With
[`VMCORE_INFO`](https://elixir.bootlin.com/linux/v6.12/source/kernel/Kconfig.kexec#L8) enabled,
the kernel calls
[`crash_save_vmcoreinfo_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L121)
at boot as a
[`subsys_initcall`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L229).
The function
[`vmcoreinfo_append_str`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L88)
appends each line to a buffer of one page, `vmcoreinfo_data`. Next,
[`update_vmcoreinfo_note`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L56)
copies the text into an ELF note with the name
[`VMCOREINFO_NOTE_NAME`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L24)
(`"VMCOREINFO"`). If the kernel crashes,
[`crash_save_vmcoreinfo`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L75)
adds a `CRASHTIME=` line.

In v6.9, the code moved from `kernel/crash_core.c` (see
[v6.1 `crash_save_vmcoreinfo_init`](https://elixir.bootlin.com/linux/v6.1/source/kernel/crash_core.c#L401))
to `kernel/vmcore_info.c`.

The following macros in `include/linux/vmcore_info.h` specify the format of each line.

| Line | Macro | Example |
|---|---|---|
| `OSRELEASE=` | [`VMCOREINFO_OSRELEASE`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L41) | `OSRELEASE=6.12.0` |
| `BUILD-ID=` | [`VMCOREINFO_BUILD_ID`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L43) | 20-byte GNU build ID in hexadecimal |
| `PAGESIZE=` | [`VMCOREINFO_PAGESIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L49) | `PAGESIZE=4096` |
| `SYMBOL(name)=` | [`VMCOREINFO_SYMBOL`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L51) | `SYMBOL(_stext)=ffffffff81000000` (hexadecimal without `0x`) |
| `SIZE(name)=` | [`VMCOREINFO_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L55) | `SIZE(list_head)=16` (decimal) |
| `OFFSET(s.f)=` | [`VMCOREINFO_OFFSET`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L61) | `OFFSET(list_head.prev)=8` (decimal) |
| `LENGTH(name)=` | [`VMCOREINFO_LENGTH`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L67) | array lengths |
| `NUMBER(name)=` | [`VMCOREINFO_NUMBER`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L69) | `NUMBER(phys_base)=...` (signed decimal or hexadecimal with `0x`) |

The generic code records the addresses of
[`init_uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L142),
[`swapper_pg_dir`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L146) and
[`_stext`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L148), among
others. If the build includes kallsyms, the note also gives the addresses of the tables from
[`kallsyms_names`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L215) to
[`kallsyms_relative_base`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L220).

Each architecture adds further information in `arch_crash_save_vmcoreinfo`. On x86_64, this
includes
[`phys_base`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L12),
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L13),
[`pgtable_l5_enabled`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L14),
the KASLR offset
([`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L21))
and
[`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L22).
The arm64 implementation records
[`VA_BITS`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L22),
the module and vmalloc bounds,
[`kimage_voffset`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L29)
and its own
[`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L35).

The kernel writes `SYMBOL()` addresses after it applies KASLR. These addresses are valid for one
boot. A note that remains in the page cache from another boot can therefore give plausible but
incorrect addresses for the running kernel.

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

The values in this example are illustrative.

## How Pakunoda finds it

The scanner `VMCoreinfoScanner`
([`scanners/vmcoreinfo_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py))
searches all physical regions for `OSRELEASE=`. It extracts the text around each occurrence and
parses it without reading the ELF note header.

A dump can contain a note from another kernel in the page cache or in memory that survived a
warm reboot. Using this note could introduce addresses from a different build into the symbol
table. The scanner has neither the banner nor the kallsyms table to check the candidates.
Pakunoda therefore makes this decision separately in `select_vmcoreinfo` and
`running_kernel_note`
([`core/vmcoreinfo.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py)).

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
    D -->|yes, and KERNELOFFSET<br/>agrees or is absent,<br/>or no overlap and<br/>KERNELOFFSET stated| E[accepted, gap-filling]
    E --> F(gates per consumer)
    B -->|no| X[rejected, with reason]
    D -->|otherwise| X
```

During the merge, Pakunoda reports each rejection with a `Vmcoreinfo rejected: …` warning that
gives the reason. If it accepts a note without a single symbol for comparison, the warning
`Vmcoreinfo accepted on its OSRELEASE alone…` indicates the limited evidence. Each component
that uses the note applies further checks as required.

## Details

The five steps in the diagram describe how Pakunoda finds and verifies a note. Each step
identifies the input, the check and the tests that verify it. The numerical limits link to their
entries in [Thresholds](../reference/thresholds.md). The last step lists all checks and the
consequences of a failure.

### Finding the note text

**What is read.** The kernel keeps two copies of the text. It first allocates a zeroed page
([`get_zeroed_page`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L123))
for `vmcoreinfo_data` and writes the lines to this page. The function
[`update_vmcoreinfo_note`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L56)
then calls
[`append_elf_note`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L34) to
copy the text into an ELF note.

Three 32-bit words form the
[`elf64_note`](https://elixir.bootlin.com/linux/v6.12/source/include/uapi/linux/elf.h#L472)
header. First, `n_namesz` gives the length of `"VMCOREINFO"` including its terminating NUL, i.e.
11 bytes. The next word, `n_descsz`, gives the length of the text. In the third word, `n_type`
is 0. The name
[`VMCOREINFO_NOTE_NAME`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L24)
follows the header, with padding to a 4-byte boundary. Next come the text and a final header of
zeros. Through v6.8, this code was in `kernel/crash_core.c`.

**The check.** The scanner searches every physical region for the byte sequence `OSRELEASE=`
([`_VMCOREINFO_PATTERN`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L50))
and keeps up to [64](../reference/thresholds.md#vmcoreinfo-pattern-hits) matches
([`_scan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L121)).
For each match,
[`_read_note_text`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L184)
reads up to 16 KiB ([`_NOTE_READ_BYTES`](../reference/thresholds.md#vmcoreinfo-note-read))
starting 64 bytes before the match or at address zero if the match occurs earlier.

Within this buffer,
[`_isolate_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L77)
extracts the sequence that contains the match, stopping at the nearest NUL on either side or at
the buffer boundary. In the ELF note, the text starts immediately after the padded name. If no
line starts with `OSRELEASE=`,
[`_parse_vmcoreinfo`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L154)
discards the candidate.

The copy in `vmcoreinfo_data` starts on a page boundary. Consequently, the scanner can include
up to 64 bytes from the end of the preceding page, starting after its last NUL. Unless these
additional bytes end in a line break, `OSRELEASE=` no longer starts a line and the scanner
discards this copy.

For each remaining candidate,
[`_note_result`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L173)
starts with a score of [`0.4`](../reference/thresholds.md#vmcoreinfo-confidence-base) and adds
`0.1` for each kind of line it recognises. The entries `NUMBER(phys_base)` and
`SYMBOL(page_offset_base)` each contribute one additional item of evidence. The score cannot
exceed 0.95. Of the candidates,
[`_scan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L125)
keeps the [three](../reference/thresholds.md#vmcoreinfo-results-kept) with the highest scores.

The parser uses only the following lines.

| Line | Parsed as | Code |
|---|---|---|
| `OSRELEASE=` | Value on the first matching line, without surrounding whitespace | [`L154`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L154) |
| `PAGESIZE=` | Decimal integer. The parser ignores invalid values. | [`_record_pagesize`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L207) |
| `SYMBOL(name)=` | Hexadecimal without `0x` | [`_SYMBOL_RE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L51) |
| `OFFSET(struct.member)=`, `SIZE(name)=` | Decimal | [`_OFFSET_RE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L52) |
| `NUMBER(name)=` | `int(value, 0)` accepts decimal, negative and `0x`-prefixed hexadecimal values. | [`_NUMBER_RE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L58) |
| `KERNELOFFSET=` | Hexadecimal without a prefix. Thus, `40000` represents 256 KiB. | [`_KERNELOFFSET_RE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L62) |

The scanner ignores `BUILD-ID`, `LENGTH()`, `CONFIG_*` and `CRASHTIME`. Since v4.10, x86_64 has
included `NUMBER(KERNEL_IMAGE_SIZE)`
([`KERNEL_IMAGE_SIZE`](https://elixir.bootlin.com/linux/v4.10/source/arch/x86/kernel/machine_kexec_64.c#L340)).
Although the parser stores the value with the other `NUMBER()` entries, Pakunoda still uses a
fixed image window of 1 GiB on x86_64 (see [Address frames](address-frames.md#details)).

Version 4.10 also introduced `NUMBER(phys_base)`
([`phys_base`](https://elixir.bootlin.com/linux/v4.10/source/arch/x86/kernel/machine_kexec_64.c#L331)).
Through v4.9, the kernel printed
[`SYMBOL(phys_base)`](https://elixir.bootlin.com/linux/v4.9/source/arch/x86/kernel/machine_kexec_64.c#L331),
which gives the address of the variable. Pakunoda treats the address as an ordinary symbol. On
these kernels, the note therefore supplies no
[image delta](../reference/glossary.md#image-delta). Similarly, `SYMBOL(page_offset_base)` gives
the address of the variable that holds the direct-map base. The parser stores this address
separately
([`_record_kaslr_witnesses`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L250)).

**Why these values.** The kernel limits the text to one page
([`VMCOREINFO_BYTES`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L23))
and truncates it at this boundary
([`VMCOREINFO_BYTES`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L98)).
The scanner begins 64 bytes before a match to include the preceding NUL. This leaves 16,320
bytes from the start of the match, enough for a full note on a kernel with 4 KiB pages. If the
text occupies a full 16 KiB page, the read can omit the last 64 bytes. There is no corresponding
justification for 64 KiB pages.

The limit of 64 matches is a heuristic bound, not calibrated. Both cached kernel source files
and format strings can contain `OSRELEASE=`. With a lower limit, these matches could displace
the actual notes. A higher limit increases the time spent parsing candidates. The choice of
three candidates is also heuristic. Several copies can be identical, and the next step requires
only one copy of the running kernel's note.

![The VMCOREINFO note text in the ELF note and in vmcoreinfo_data, bytes increasing to the right. Top: the ELF note, with three header words, the padded name, the text and a final header. The 16 KiB read starts 64 bytes before the OSRELEASE= hit, which is 40 bytes before the header. The kept NUL-bounded run is exactly the text. Bottom: vmcoreinfo_data, where the text starts a zeroed page, so the kept run can also take up to 64 bytes of the previous page](../assets/diagrams/vmcoreinfo-note.svg)

**Worked example** (illustrative). For a match at physical address `0x7f3c2010`, the read starts
at `0x7f3c1fd0` and ends just before `0x7f3c5fd0`. In the ELF note, the preceding byte is the
last NUL in `VMCOREINFO\0\0`. The next NUL occurs `0x6d4` bytes after the match starts. The
parser examines only these `0x6d4` bytes, so a `SYMBOL(init_task)=…` line on the next page
cannot contribute a symbol.

**Pinned by.** [`TestVMCoreinfoScanner`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_additional_scanners.py#L437),
including `test_a_neighbouring_buffer_cannot_contribute_symbols` and
`test_number_values_parse_in_every_radix_the_kernel_uses`.

### The release check

**What is read.** Pakunoda compares the release in the [banner](banner.md) with `OSRELEASE`,
which the kernel obtains from `init_uts_ns.name.release`.

**The check.** If the releases differ,
[`_judge_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L305)
rejects the note with *"note at 0x… describes 'X', not the running 'Y'"*. It skips a note
without an `OSRELEASE` value silently. In the absence of a banner, only the symbol check
applies. The function
[`select_vmcoreinfo`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L282)
examines the notes in order and returns the first one that passes all applicable checks.

**Several kernels in RAM.** In addition to the running kernel, a dump can contain a second image
in the page cache or one that `kexec` has loaded. The addresses of the images do not identify
the running kernel. Of these images, only the running kernel has executed the code that writes
the note for this boot.

When the banner scan identifies two or more releases,
[`_settle_running_kernel`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L353)
starts the search for notes early. It calls
[`running_kernel_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L442),
which applies stricter criteria than the subsequent selection. A note must name one of the
releases found in the banners. If the remaining notes refer to different releases, the function
returns no note.

Even two notes for the same release can originate from different boots, e.g. after a warm
reboot. The function
[`_same_release_notes_disagree`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L490)
therefore compares `KERNELOFFSET` and all `SYMBOL()` values that the notes have in common. A
missing value does not constitute a disagreement. If any shared values differ, Pakunoda issues a
warning and returns no note. Otherwise, it selects the banner for the release that the note
identifies.

Pakunoda also uses the note to assess each decoded kallsyms table
([`note_agrees_with_table`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L511),
[`_record_running_kernel_verdict`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L1326)).
A contradiction prevents the table from ending the search and places it below all tables for
which there is no contradiction. If the earlier step did not select a note, e.g. when the dump
contains a single release,
[`_settle_kallsyms_directing_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L394)
looks for one that names the release in the banner.

All shared symbols must have the same displacement. For a table decoded in the runtime frame,
this value is 0. For a [link-frame](../reference/glossary.md#link-frame) decode, it is the
note's `KERNELOFFSET`. If the note omits `KERNELOFFSET`, any single displacement suffices.
Without a shared symbol, the comparison gives no verdict.

**Why this value.** The release strings must match exactly. Two builds can have the same
release, so Pakunoda also checks the addresses in the next two steps.

**Pinned by.** [`TestSelection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo.py#L79)
(`test_rejects_a_note_from_a_different_kernel`, `test_skips_a_stale_note_and_takes_the_live_one`),
[`TestRunningKernelNote`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo.py#L384),
[`TestNoteAgreesWithTable`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo.py#L411)
and the disagreement cases in
[`test_running_kernel_review.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_running_kernel_review.py#L246).

### The `SYMBOL()` range check

**What is read.** Pakunoda examines each `SYMBOL()` value. Although most entries give the
address of a symbol (`&name`),
[`VMCOREINFO_SYMBOL_ARRAY`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/vmcore_info.h#L53)
prints the *value* of its argument. For an array such as `swapper_pg_dir`, this is the address
of the array. For the pointer variable
[`mem_section`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L159), the
value points into the direct map and gives no information about the address of the variable
itself.

**The check.** The function
[`_static_kernel_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L167)
first checks that the value is a kernel virtual address. After masking the tag bits, it discards
addresses below the lower bound of the architecture's
[kernel-image window](../reference/glossary.md#kernel-image-window), if defined. The release in
the banner determines the window. Without a banner, Pakunoda uses the lowest candidate window.
It does not check the upper bound. Once it accepts the note, Pakunoda converts the addresses to
the link frame and repeats the check
([`_link_frame_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L373)).

**Why this value.** A statically linked symbol cannot precede the kernel image. On x86_64,
`__START_KERNEL_map` defines the lower bound,
[`0xffffffff80000000`](../reference/thresholds.md#x86-64-text-window-low). The x86_64 direct map
lies below this address. Since v5.4, the arm64 linear map at
[`PAGE_OFFSET`](https://elixir.bootlin.com/linux/v5.4/source/arch/arm64/include/asm/memory.h#L48)
has also been below the corresponding image window. The address check thus excludes pointers
into these regions without a list of symbol names.

The lower bound alone cannot exclude every pointer. On arm64, for example, the
[`vmemmap`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L156) entry gives
[`VMEMMAP_START`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/include/asm/pgtable.h#L31)
less an offset. This address lies above the image and passes the check. On x86_32, the image
itself lies in the direct map, so pointers into that map can also pass if they meet the lower
bound.

**Worked example** (illustrative). On x86_64, `SYMBOL(mem_section)=ffff88807ffd5000` gives a
kernel address below `0xffffffff80000000`. Pakunoda discards this entry and retains
`SYMBOL(swapper_pg_dir)=ffffffff9a62c000`.

**Pinned by.** `test_a_pointer_value_masquerading_as_a_symbol_is_dropped` and
[`test_x86_64_floor_drops_direct_map_values`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo.py#L290).

### One displacement against kallsyms

**What is read.** Pakunoda compares the remaining `SYMBOL()` entries with kallsyms in the link
frame. If available, the note also gives the offset returned by `kaslr_offset()`. Both x86_64
([`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/vmcore_info_64.c#L21))
and arm64
([`KERNELOFFSET`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/vmcore_info.c#L35))
record it under the same key.

**The check.** For each name common to the note and kallsyms,
[`_resolve_kernel_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L190)
calculates `note − kallsyms`. Five cases are possible.

1. If the displacements differ, Pakunoda rejects the note with *"N distinct displacements
   against kallsyms over M shared symbols (…)"*. The message includes a sample for up to four
   shared names.
2. If all displacements agree but the note states a different offset, the reason for rejection
   is *"KERNELOFFSET 0x… contradicts the 0x… measured over M shared symbols"*.
3. If all displacements agree and `KERNELOFFSET` either matches or is absent, Pakunoda accepts
   the note. The measured displacement gives the slide even on kernels that predate
   `KERNELOFFSET`.
4. If there is neither a shared name nor a stated offset, Pakunoda rejects the note with *"no
   KERNELOFFSET and no symbol overlap with kallsyms"*.
5. If the note specifies `KERNELOFFSET` but shares no name with kallsyms, Pakunoda accepts it on
   the release alone. It sets `cross_validated = False`. During the merge,
   [`_absorb_vmcoreinfo_facts`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L182)
   issues a warning.

Pakunoda subtracts the accepted displacement from the addresses in the note to obtain the link
addresses (see [de-shift](../reference/glossary.md#de-shift)). During the merge, it excludes
aliases from the displacement check. For example, on x86_64, `swapper_pg_dir` can be an alias of
`init_top_pgt`. Both names then refer to one observation. Pakunoda compares aliases separately
and reports a mismatch as a *"Symbol alias disagreement"*
([`_warn_alias_disagreements`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L205)).

**Why this value.** KASLR moves the entire image by one constant. Consequently, every shared
symbol must give exactly the same displacement. Pakunoda interprets two distinct displacements
as evidence that the tables describe different kernels.

![KASLR on x86_64: the kernel image at its link-time, runtime and physical addresses. One constant slide separates the link-time and runtime addresses of every image symbol, and the image delta leads to physical memory](../assets/diagrams/kaslr-slide.svg)

**Worked example** (illustrative). The note contains `SYMBOL(init_uts_ns)=ffffffff9a8165e0` and
`SYMBOL(_stext)=ffffffff99200000`. The corresponding kallsyms addresses are `0xffffffff826165e0`
for `init_uts_ns` and `0xffffffff81000000` for `_stext`. In both cases the difference is
`0x18200000`. Since the note also specifies `KERNELOFFSET=18200000`, Pakunoda accepts it with a
slide of `0x18200000`.

**Pinned by.** [`TestSelection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo.py#L137)
(`test_rejects_a_note_whose_symbols_do_not_share_one_displacement`,
`test_rejects_a_note_whose_stated_offset_contradicts_the_measurement`,
`test_derives_the_offset_when_the_kernel_does_not_print_it`,
`test_refuses_a_note_it_can_neither_place_nor_check`,
`test_accepts_without_overlap_when_the_kernel_states_the_offset`).

### Gates each consumer adds

**What is read.** Each component reads the accepted `VMCoreinfoFacts` and the independent
evidence available for its check.

**The check.** An accepted note can supply missing symbols. Before a component uses the note for
other purposes, it performs the applicable checks below.

- **The slide for a link-frame kallsyms table.** A self-relative table decodes in the link
  frame. This gives an *assumed* zero. Only a non-zero `KERNELOFFSET` from the note can replace
  it. To adopt this value, Pakunoda requires at least 2 shared symbols
  ([`_MIN_PROMOTION_OVERLAP`](../reference/thresholds.md#kaslr-promotion-overlap)) that confirm
  the offset. The offset must be non-negative and a multiple of the
  [KASLR alignment](../reference/thresholds.md#kaslr-alignment-x86-64). If the table's image
  delta also implies a slide, the two values must agree
  ([`_note_slide_is_corroborated`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L109)).
- **The image delta for the `__ksymtab` carve.** If the note specifies a non-zero `KERNELOFFSET`
  but Pakunoda has established no positive slide, it cannot convert the runtime addresses to the
  link frame. It therefore withholds the note's delta
  ([`_usable_note_image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L186)).
  Otherwise,
  [`_vetted_carve_image_delta`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L269)
  checks a proposed delta against the dump. It looks for `swapper/` within 16 KiB
  ([`WINDOW_CAP`](../reference/thresholds.md#layout-window-cap)) of `init_task`. When the
  release is known, it also looks for the release string within 512 bytes
  ([`_RELEASE_SPAN`](../reference/thresholds.md#banner-release-span)) of `init_uts_ns` or
  `linux_proc_banner`. One match suffices. If all available checks fail, Pakunoda withholds the
  delta and reports *"__ksymtab: image delta 0x… withheld: nothing reads back at …"*. If no
  check is possible, it uses the delta without verification.
- **Types built from the note.** With `SIZE(task_struct)` and the offsets of `comm`, `pid` and
  `tasks`, Pakunoda can construct a minimal profile. If the note shares no names with the symbol
  table available when Pakunoda selects the note for this step, Pakunoda also requires a banner
  and a symbol for `init_task` in the note. A scan that uses no symbols must locate `init_task`
  independently. At the offsets specified for `comm` and `pid`,
  [`_blind_init_task_matches`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo_leg.py#L170)
  must then read `swapper/0\0` and 0, respectively.
- **The address width.** If `VA_BITS` differs from the width implied by the KASLR link base,
  Pakunoda retains the width from the note and reports the conflict
  ([`_reconcile_va_bits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L109)).
- **The emitted types.** For a profile built from an independent source,
  [`check_vmcoreinfo_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo_layout.py#L148)
  compares the `SIZE()` and `OFFSET()` entries with the ISF. A discrepancy produces a report and
  leaves the profile available.

**Why these values.** One shared symbol can contradict a stated offset. To detect a difference
between two measured displacements, however, Pakunoda needs at least two shared symbols. The
kernel uses `PHYSICAL_ALIGN` on x86 and `SEGMENT_ALIGN` on arm64 for the KASLR alignment (see
the threshold entries). The 512-byte search for the release uses a heuristic bound, not
calibrated. Its entry describes the effect of increasing or decreasing the bound.

**Every check, in one list.** The following table summarises the checks from detection to use.
Which checks apply depends on the available evidence and the intended use of the note. Rows
13–15 describe the warnings for slide promotion on the normal BTF and no-BTF paths.

| # | Check | Outcome on failure | Code |
|---|---|---|---|
| 1 | The text between NULs contains an `OSRELEASE=` line | Discard the candidate | [`vmcoreinfo_scanner.py#L154`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L154) |
| 2 | Parsing stops at the terminating NUL | Ignore subsequent bytes | [`vmcoreinfo_scanner.py#L77`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/vmcoreinfo_scanner.py#L77) |
| 3 | Before the kallsyms scan, the relevant notes identify exactly one banner release | Select no running-kernel note | [`vmcoreinfo.py#L456`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L456) |
| 4 | Notes for that release agree on shared `KERNELOFFSET` and `SYMBOL()` values | Select no note and issue a warning | [`vmcoreinfo.py#L490`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L490) |
| 5 | The running kernel's note does not contradict the decoded kallsyms table | Continue the search and rank the table below all tables without a contradiction | [`vmcoreinfo.py#L511`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L511) |
| 6 | `OSRELEASE` matches the banner release, if available | Reject the note | [`vmcoreinfo.py#L319`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L319) |
| 7 | Each `SYMBOL()` value is a kernel address at or above the image floor | Discard the entry | [`vmcoreinfo.py#L167`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L167) |
| 8 | All shared symbols give one displacement | Reject the note | [`vmcoreinfo.py#L210`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L210) |
| 9 | A stated `KERNELOFFSET` matches the measured displacement | Reject the note | [`vmcoreinfo.py#L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L218) |
| 10 | The note shares a symbol with kallsyms or specifies `KERNELOFFSET` | Reject the note | [`vmcoreinfo.py#L205`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L205) |
| 11 | De-shifted addresses still meet the image floor | Discard the entry | [`vmcoreinfo.py#L373`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L373) |
| 12 | Alias values agree with the note | Issue a warning | [`pipeline_stages/vmcoreinfo.py#L205`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L205) |
| 13 | At least 2 shared symbols confirm the slide | Withhold the slide and issue a warning | [`kaslr.py#L131`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L131) |
| 14 | The proposed slide is aligned and non-negative | Withhold the slide and issue a warning | [`kaslr.py#L147`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L147) |
| 15 | The slide agrees with the table's image delta when comparable | Withhold the slide and issue a warning | [`kaslr.py#L162`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L162) |
| 16 | If `KERNELOFFSET` is non-zero, Pakunoda has established a positive slide | Withhold the note's delta | [`kaslr.py#L208`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kaslr.py#L208) |
| 17 | Where possible, the delta gives a match at `init_task`, `init_uts_ns` or `linux_proc_banner` | Withhold the delta and issue a warning | [`kernel_tables.py#L269`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/kernel_tables.py#L269) |
| 18 | To build types without overlap, Pakunoda has a banner and `SYMBOL(init_task)` | Decline this leg | [`pipeline_stages/vmcoreinfo.py#L251`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L251) |
| 19 | For these types, `comm` reads `swapper/0\0` and `pid` reads 0 | Decline this leg | [`vmcoreinfo_leg.py#L170`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo_leg.py#L170) |
| 20 | The stated `VA_BITS` matches the inferred width | Report the conflict and keep the note's width | [`translate.py#L109`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L109) |
| 21 | `SIZE()` and `OFFSET()` agree with the independently produced ISF | Report discrepancies only | [`vmcoreinfo_layout.py#L148`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo_layout.py#L148) |

**Pinned by.** [`test_pipeline_link_frame_promotion.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_link_frame_promotion.py),
[`test_pipeline_ksymtab_delta_vet.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_delta_vet.py),
the blind-leg cases in
[`test_pipeline_vmcoreinfo.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_vmcoreinfo.py#L530)
and [`test_vmcoreinfo_layout.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_vmcoreinfo_layout.py).

## What Pakunoda adopts

Pakunoda uses the note to supplement a decoded kallsyms table. Existing entries retain their
values.

- **Symbols.** Pakunoda first uses kallsyms, then vmcoreinfo and finally a `System.map` file in
  the page cache. For each missing symbol that the note supplies, the run metadata records the
  name under `vmcoreinfo_adopted` with the provenance `vmcoreinfo`. In particular,
  `SYMBOL(swapper_pg_dir)` can supply Volatility with the page-table root even if kallsyms is
  absent (see [Page tables](page-tables.md)).
- **KASLR slide.** A slide measured from kallsyms takes precedence over a non-zero
  `KERNELOFFSET` from the accepted note. For a self-relative table decoded in the link frame,
  Pakunoda requires independent confirmation of the note's slide (see [KASLR](kaslr.md)).
- **Image delta.** The values of `phys_base` and, on arm64, `kimage_voffset` relate kernel
  virtual addresses to physical addresses. If `KERNELOFFSET` is non-zero, Pakunoda needs a
  positive slide before it can use the note's delta.
- **Paging facts.** On x86_64, `NUMBER(pgtable_l5_enabled)` determines whether five-level paging
  is active. The translation layer also uses the note's `VA_BITS` and its bounds for modules and
  vmalloc.
- **Kallsyms tables.** With the addresses from `SYMBOL(kallsyms_*)`, the scanner can read the
  tables directly (see the directed search in [kallsyms](kallsyms.md)).
- **Layout checks.** For independently obtained types, `check_vmcoreinfo_layout`
  ([`core/vmcoreinfo_layout.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo_layout.py))
  compares the `SIZE()` and `OFFSET()` values with the ISF. It records the result under
  `vmcoreinfo_layout` and warns about contradictions without rejecting the profile. Adjacent
  patch releases can share these values, so the comparison cannot reliably distinguish their
  profiles.
- **Minimal types.** To construct a minimal loadable ISF, `build_vmcoreinfo_type_store`
  ([`generators/vmcoreinfo_types.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/vmcoreinfo_types.py))
  needs `SIZE(task_struct)` and the offsets of `comm`, `pid` and `tasks`. The docstring of
  [`_try_vmcoreinfo_types`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo_leg.py#L36)
  describes notes from 3.10, 4.15 and 4.19 that omit `SIZE(task_struct)`. Mainline v6.12
  supplies no `task_struct` line at all
  ([`crash_save_vmcoreinfo_init`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L121)).
  In these cases, Pakunoda continues with the next source of types.

## Where it runs

With or without BTF, Pakunoda merges the note before it examines `__ksymtab`. The carve needs an
image delta to identify symbols. The diagram shows the order without BTF. On the BTF path,
Pakunoda merges the note before it uses the hardware anchor.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    K[kallsyms] --> H[hardware anchor] --> V[vmcoreinfo merge] --> S["__ksymtab carve"]
```

For the carve, Pakunoda prefers the note's image delta and falls back to the fixed delta for the
architecture. By this point, the note may also have supplied the symbols `init_task`,
`init_uts_ns` and `linux_proc_banner`. Pakunoda uses these names to check the proposed delta
against memory.

One match suffices. If all available checks fail, Pakunoda withholds the proposed delta. Without
a supplied delta, the carve can locate a PREL32 table and count the entries but cannot assign
addresses to the exported names. For an `abs64` table, the carve derives a delta independently.
When none of the three symbols can be checked, the carve uses the delta without verification.
See [Without kallsyms](../no-kallsyms/index.md).
