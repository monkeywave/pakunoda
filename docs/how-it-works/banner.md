# Linux banner

Early in the boot process, the kernel prints the string `linux_banner`. The string starts with
"Linux version" and identifies the kernel release, build user, compiler and build date. Pakunoda
locates this string in memory and includes it in the [ISF](../reference/glossary.md#isf).
Volatility can then match the profile to the image.

## What the kernel stores

Since v6.1, the kernel defines
[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30)
in `init/version-timestamp.c`. The build compiles this file twice. First, `init/version.c`
declares [`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version.c#L50) as
`__weak` and includes the file. The script `scripts/link-vmlinux.sh` links
[`init/version-timestamp.o`](https://elixir.bootlin.com/linux/v6.12/source/scripts/link-vmlinux.sh#L75)
last, so the symbol refers to the strong definition in `version-timestamp.o`.

Older kernels define
[`linux_banner`](https://elixir.bootlin.com/linux/v4.18/source/init/version.c#L44) directly in
`init/version.c`. The format is the same. The `const char[]` array resides in `.rodata` near
[BTF](../reference/glossary.md#btf) and [kallsyms](../reference/glossary.md#kallsyms) and ends
with `"\n"` followed by the NUL byte that the compiler adds.

```text
Linux version <UTS_RELEASE> (<LINUX_COMPILE_BY>@<LINUX_COMPILE_HOST>) (<LINUX_COMPILER>) <UTS_VERSION>\n\0
              6.12.0-1-amd64 (builder@buildhost)                      (gcc ... ld ...)   #1 SMP PREEMPT_DYNAMIC <date>
```

The example shows the mainline format. Distributions can insert additional text before the
newline. For example, an Ubuntu 6.5 banner ends with
`UTC 2 (Ubuntu 6.5.0-41.41~22.04.2-generic 6.5.13)`.

The value of `UTS_VERSION` includes the build number (`#1`), flags such as `SMP` and the build
date. The build limits
[`UTS_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L34-L36) to 64
bytes. A long string can therefore end partway through the date. In the Ubuntu example, the year
ends after the first digit in `UTC 2`.

The file `init/version.c` also defines
[`linux_proc_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version.c#L35). When a
process reads `/proc/version`, the kernel uses
[`seq_printf`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/version.c#L12) to fill in
this format string. Its prefix is `%s version`, whereas the kernel banner starts with
`Linux version`.

The weak copy from `version.o` also remains in `.rodata` and ends in `\n\0`. Since the build
uses [`-fno-data-sections`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L6) for
`init/`, the copy shares a section with the remaining data in `version.o`. Its `UTS_VERSION`
comes from the temporary header
[`utsversion-tmp.h`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L43-L49), which
omits the automatically generated build number and date. Only
[`KBUILD_BUILD_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L31) and
[`KBUILD_BUILD_TIMESTAMP`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L32)
supply these values. If the build sets both, the two copies are byte-for-byte identical.

## Why there are many candidates

A kernel built from v6.1 onwards already contains two banner copies in `.rodata`. Several other
locations in memory can also contain "Linux version ".

- The kernel log buffer contains the boot message printed from the banner.
- The page cache can contain saved `/proc/version` output or log files.
- RAM can hold other kernel images, e.g. a newer kernel prepared for the next boot or a stale
  image in the page cache.
- Drivers and tools can contain format strings such as `"Linux version %s"`.

Only one copy corresponds to the running kernel's `linux_banner` symbol. To identify it,
Pakunoda combines the contents of the string with evidence from the running kernel and the
surrounding memory.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    S("find 'Linux version '<br/>(first 64 hits)") --> R(pattern + evidence rank)
    R -->|no match| X[no banner]
    R --> M{two releases?}
    M -->|yes| N(vmcoreinfo note<br/>names the release)
    M -->|no| A
    N --> A(symbol agreement:<br/>one copy places init_task)
    A --> P(anchor proximity)
    P --> V(banner VA when<br/>kallsyms lacks it)
```

## Details

The six steps below follow the diagram. Each describes the input, the selection criteria and the
tests that verify them. For the numerical limits and their origin, see
[Thresholds](../reference/thresholds.md).

![A strip of physical memory with three "Linux version " hits: a format string the pattern rejects, a copy ending in two NUL bytes that ranks second, and the copy ending in a newline and a NUL that ranks first and is then confirmed by symbol agreement](../assets/diagrams/banner-candidates.svg)

### Find the prefix

**What is read.** During discovery,
[`LinuxBannerScanner._scan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L73)
searches the physical ranges reported by the dump format
([`physical_regions`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L167))
for the 14-byte prefix `Linux version ` at any byte alignment. This search is independent of the
architecture because the banner itself can help identify it.

**The check.** The function
[`scan_pattern`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L83)
returns at most 64 offsets in scan order across all ranges. This limit applies before pattern
matching. A format string or a copy in the log therefore counts towards the limit even if the
scanner subsequently rejects it.

**Why this value.** The [64-hit cap](../reference/thresholds.md#banner-hit-cap) is a heuristic
bound, not calibrated. At a lower limit, copies in the printk ring and page cache at lower
physical addresses can exhaust the available slots before the scan reaches the live banner. Each
additional hit at a higher limit requires one 512-byte read and one pattern match.

The banner scan has no search radius. It examines the physical ranges once and stops at the 64th
hit. The scanners that use the banner as a hint increase their radii in steps. For BTF, the
radii around each banner are [4](../reference/thresholds.md#btf-banner-radius-1),
[32](../reference/thresholds.md#btf-banner-radius-2) and
[128 MiB](../reference/thresholds.md#btf-banner-radius-3) (`_BANNER_RADII` in
[`btf_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L52)).
For kallsyms, the radii around a banner or BTF hint are
[4](../reference/thresholds.md#kallsyms-hint-radius-1),
[16](../reference/thresholds.md#kallsyms-hint-radius-2) and
[64 MiB](../reference/thresholds.md#kallsyms-hint-radius-3) (`_HINT_RADII` in
[`kallsyms_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L731)).
The latter scan uses at most
[four banner hints per release](../reference/thresholds.md#banner-hints-per-version).

We can compare these heuristic radii with the distances in `docs/_tools/measurements.json`.
Across 24 kernels, the largest distance from `linux_banner` to `__start_BTF` was 9,159,304 bytes
(8.7 MiB, `banner_to_btf`). On arm64, it reached 8,452,204 bytes. Across 27 kernels, the maximum
distance to the kallsyms tables was 6,914,496 bytes (6.6 MiB, `banner_to_kallsyms`).

In both cases, the second radius covers the largest measured distance. The third allows for a
hint derived from a copy outside `.rodata`, which can lie much farther from the tables.

**Pinned by.** In
[`test_scanners.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_scanners.py#L32),
`TestLinuxBannerScanner` covers a standard banner, an Android banner and an image without a
banner. No test fixes the limit at 64.

### Match and rank

**What is read.** At each offset,
[`_match_banner_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L125)
reads 512 bytes. The kernel combines fixed strings in
[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30)
(see [`linux_banner`](https://elixir.bootlin.com/linux/v4.18/source/init/version.c#L44) for the
definition before v6.1). As the final string ends in `"\n"` and the compiler appends a
terminating NUL, we expect the `const char[]` array to end in `\n\0`.

**The check.** The scanner applies
[`_BANNER_PATTERN`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L27)
at the start of the buffer.

```text
Linux version (\d+\.\d+\.\d+[^\x00\n]{0,496})
```

A match must start at the reported offset, and the release must begin with a dotted version
number of the form `X.Y.Z`. Matching stops at the first NUL or newline. Pakunoda discards any
hit that fails this test and records the following evidence for each remaining candidate
([`_add_identity_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L141)
and
[`_shape_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L164)).

| Evidence | Condition |
|---|---|
| `pattern_match` | The candidate matches the pattern. Every retained candidate has this item. |
| `version_parsed` | `_VERSION_RE` extracts a release token. |
| `arch_detected` | `detect_arch_from_banner` identifies an architecture. |
| `android_gki` | `detect_android_gki` recognises the form `-androidNN-K`. |
| `long_banner` | The match is at least [150 bytes](../reference/thresholds.md#banner-long-length). |
| `full_banner` | The match is at least [250 bytes](../reference/thresholds.md#banner-full-length). |
| `clean_termination` | The match ends immediately before the two bytes `\n\0` ([`_has_clean_termination`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L180)). |
| `has_build_number` | A digit follows the first `#`, as in `#1 SMP`. The string `# SMP` fails this check. |
| `has_timestamp` | The banner contains a timestamp in the form `Tue Jan 7 12:34:56`. |

Each item contributes equally to the confidence score. Starting at `0.5`, the scanner adds `0.1`
per item up to a maximum of `0.99`
([line 100](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L100)).
Five items suffice to reach this limit.

The function
[`banner_rank_key`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L46)
orders the candidates by decreasing confidence. To resolve ties, it checks `has_build_number`,
`has_timestamp` and `clean_termination` in that order. Candidates with identical keys retain
their scan order.

**Why these values.** The [496-byte tail](../reference/thresholds.md#banner-tail-length), the
[512-byte read](../reference/thresholds.md#banner-read-bytes), the length criteria of 150 and
250 bytes and the [0.5 base](../reference/thresholds.md#banner-confidence-base) are heuristic
values without calibration. The 14-byte prefix, 496-byte tail and two bytes for the terminator
add up to 512 bytes. Since the release number also precedes the tail, the read length limits the
match before the tail limit applies. A match can include at most 510 bytes if both terminating
bytes are to remain visible. A shorter read could truncate long banners and conceal the
terminator.

The kernel definition determines the `\n\0` ending. In the log buffer or page cache, the same
text can be followed by different bytes, often `\0\0`.

Two copies of the same length usually reach the maximum confidence of `0.99` and agree on the
build number and timestamp. The terminator can then decide which copy ranks first. It cannot
distinguish copies that both end in `\n\0`, e.g. a banner in another kernel image's `.rodata`.
Three cases illustrate the limitations of pattern matching.

- A format string can contain the prefix. For example, Bluetooth's
  [`send_monitor_note`](https://elixir.bootlin.com/linux/v6.12/source/net/bluetooth/hci_sock.c#L1380)
  uses `"Linux version %s (%s)"`. Since the next character is not a digit, the pattern rejects
  it.
- A copy can contain the same banner text as the original but end in `\0\0`. It passes the
  pattern check and differs only in `clean_termination`. Checking the version digit alone cannot
  exclude it.
- The pattern can extend into an adjacent string. The resulting match is longer and also lacks
  the `\n\0` ending.

Since v6.1, the weak copy from `version.o` in the running kernel's own `.rodata` also ends in
`\n\0`. If this copy lacks the build number or date, `has_build_number` or `has_timestamp`
usually gives the strong copy precedence.

When both copies are identical, all ranking criteria agree. The weak copy occurs first in scan
order because the linker places it at the lower address. On an SMP kernel whose table names both
`linux_banner` and [`init_task`](../reference/glossary.md#init-task), the symbol comparison
below can identify the strong copy. Otherwise, the weak copy remains selected and supplies the
same bytes.

The prefix `%s version` in `linux_proc_banner` cannot match `Linux version`, so the scanner
excludes this string.

**Worked example.** The table lists three hits in scan order (see the figure above). The strings
and addresses are illustrative.

| Hit | Bytes | Items | Rank key |
|---|---|---|---|
| A `0x37d61b5b` | `Linux version %s (%s)` | no match | dropped |
| B `0x3b3a4e50` | 187-byte Debian banner, then `00 00` | `pattern_match`, `version_parsed`, `arch_detected`, `long_banner`, `has_build_number` | `(0.99, True, False, False)` |
| C `0x3bbf00c0` | the same 187 bytes, then `0a 00` | the same five, plus `clean_termination` | `(0.99, True, False, True)` |

The date `(2024-06-21)` lacks the weekday that the timestamp pattern requires. Neither Debian
copy therefore has `has_timestamp`. Candidates B and C agree on the first three keys, but C
ranks first because it has the expected terminator.

**Pinned by.** The class `TestBannerTerminationEvidenceAtASegmentTail` in
[`test_scanners.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_scanners.py#L282)
compares two copies with the same confidence (`0.99`) that differ only in `clean_termination`.
It also demonstrates a limitation. If the banner text ends at the last byte of a dump segment,
the scanner cannot read `\n\0`. An otherwise equivalent copy with a visible terminator then
ranks higher.

### The running kernel names the release

**What is read.** Pakunoda extracts the release token from each matching banner. Only if the
tokens identify at least two releases does this step search for
[vmcoreinfo](../reference/glossary.md#vmcoreinfo) notes. The running kernel writes its own
release to the note with
[`VMCOREINFO_OSRELEASE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L138).
A second kernel image in memory does not generate a note merely by being present.

**The check.** If the banners identify fewer than two releases,
[`_settle_running_kernel`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L353)
returns immediately. Otherwise, it searches for notes before the regular vmcoreinfo stage. All
notes that identify a candidate release must agree on the release, `KERNELOFFSET` and the symbol
values
([`running_kernel_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L442)).
Pakunoda then selects the highest-ranked banner for that release
([`_best_banner_for_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L117)).

If this choice differs from the original one, Pakunoda reports *"Running kernel is … per its
vmcoreinfo note at …; RAM also holds another kernel image (…), whose banner was set aside"*.
Without a conclusive note, the original selection remains in effect. See
[vmcoreinfo](vmcoreinfo.md).

**Why this value.** The ranking alone cannot establish which of two kernel images is running.
The note can identify the release directly, so no numerical threshold is necessary.

**Pinned by.** The tests in
[`test_pipeline_running_kernel.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_running_kernel.py#L94)
verify that a note can change the selection to the running kernel's banner. The choice remains
unchanged if the note agrees with it or identifies no candidate release. An image with a single
release triggers no early scan. The same file includes
`test_best_banner_for_release_ranks_within_the_release`.

### Symbol agreement picks the copy

**What is read.** After decoding kallsyms, Pakunoda looks up the addresses of `linux_banner` and
`init_task`. For each copy of the selected release, it uses the corresponding
[image delta](../reference/glossary.md#image-delta) to locate `init_task` in memory. If BTF
supplies the offset of `task_struct.comm`, Pakunoda reads 10 bytes at this offset. Otherwise, it
examines a window of [`WINDOW_CAP`](../reference/thresholds.md#layout-window-cap) (16 KiB)
starting at `init_task`.

Since v3.2, SMP kernels rename the idle task of the boot CPU to `swapper/0` (see
[`"%s/%d", INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7741-L7743)
and the corresponding
[`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v3.2/source/kernel/sched.c#L6116-L6118) line
in v3.2).

**The check.** The function
[`settle_banner_copy`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1764)
requires both symbols and at least two copies of the selected release. For each copy,
[`copy_agreement`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L297)
calculates `delta = linux_banner − copy's physical address`. The delta must be a multiple of
[`MIN_PAGE_SIZE`](../reference/thresholds.md#banner-min-page-size) (`0x1000`).

For an aligned delta,
[`image_delta_agreements`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L680)
reads `init_task` at `init_task − delta`. If the member offset is known, `comm` must contain
exactly `swapper/0\0`. Otherwise, the check requires an occurrence of `swapper/` within the
window.

The compiled-in name
[`"swapper"`](https://elixir.bootlin.com/linux/v3.1/source/include/linux/init_task.h#L165) alone
cannot confirm a copy. An image that never booted retains this name. So do kernels before v3.2
and kernels built without `CONFIG_SMP`, even after boot.

Only if exactly one copy passes does
[`choose_banner_copy`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L318)
select it and record `SELECTED_BY_AGREEMENT` (`"symbol_agreement"`). If several copies pass, the
record indicates `ambiguous`. If none passes, as on a kernel that retains `swapper`, the record
shows `candidates: 0`. In both cases, the original choice remains `SELECTED_BY_RANK` (`"rank"`).

Using the same delta,
[`image_delta_agreements`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L702-L705)
also reads 512 bytes from each of `init_uts_ns` and `linux_proc_banner` if the table contains
these symbols. An occurrence of the candidate's release in the corresponding
[512 bytes](../reference/thresholds.md#banner-release-span) adds a `"<name>:release"` label.
Pakunoda records these labels as evidence without using them to rank the copies.

Only [`init_uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L10)
contains the release itself. In v6.12, its first member is
[`name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/utsname.h#L25) and the
release starts at byte 130. Before v5.11, a preceding
[`kref`](https://elixir.bootlin.com/linux/v5.10/source/include/linux/utsname.h#L25) moved the
release to byte 134. Since `linux_proc_banner` contains a format string without a release, its
label can appear only if a subsequent object contains the release.

**Why these values.** All supported architectures map the kernel image in pages of at least 4
KiB. A valid image delta must therefore be a multiple of `0x1000`. Most copies outside the image
yield arbitrary low bits.

A cached copy of the same build's uncompressed `vmlinux` is an exception. It preserves the
offset of the banner within the page and thus produces a page-aligned delta. Only the read at
`init_task` distinguishes this case. The 16 KiB window accommodates the largest `task_struct` we
measured across 27 kernels (14,016 bytes, `task_struct_size`).

The 512-byte search range for the release is a heuristic bound, not calibrated. A shorter range
can miss the release even for a correct delta. A longer one can include an unrelated release
string that appears to confirm an incorrect delta. For this reason, the labels do not influence
the ranking.

**Worked example** (illustrative). Assume that the table places `linux_banner` at
`0xffffffff820000c0`. Copy B at `0x3b3a4e50` produces a delta ending in `0x270`. It fails the
alignment check. Copy C at `0x3bbf00c0` gives `0xffffffff46410000`. Using the `comm` offset from
BTF, Pakunoda reads `swapper/0\0` at `init_task − 0xffffffff46410000 + comm`. Since only C
passes, the record contains `selected_by = "symbol_agreement"`.

**Pinned by.** See `TestChooseBannerCopy` in
[`test_banner_copy_agreement.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_banner_copy_agreement.py#L46)
and the tests in
[`test_profile_selector_banner_copy.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selector_banner_copy.py#L75).
The former verifies that a unique match determines the selection and that neither a bare
`swapper` nor an unaligned delta can confirm a candidate. It also checks that release labels do
not affect the ranking and that several matches leave the highest-ranked copy in place.

### Anchor proximity

**What is read.** Pakunoda obtains the physical offsets of all BTF and kallsyms hits and
translates the symbol table's `linux_banner` address to a physical offset.

**The check.** After the symbol comparison,
[`_revalidate_banner_proximity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery_wave.py#L201)
checks whether exactly one banner lies at the translated offset. If so, Pakunoda selects this
copy
([`_select_translated_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L381)).
Otherwise, it checks the distance to the BTF and kallsyms anchors.

If the current copy is more than
[`_BANNER_ISOLATION_RADIUS`](../reference/thresholds.md#banner-isolation-radius) (128 MiB) from
every anchor and another copy is closer, Pakunoda selects the closer one
([`_isolated_banner_switch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L513)).
It reports *"banner revalidation: banner re-selected from … to … (closer to .rodata anchors)"*.
Once the note identifies the running kernel's release, only copies of that release qualify for
either check.

**Why this value.** The code does not derive the 128 MiB limit. Our measurements provide a lower
bound for the required radius. The largest distance from the banner to the kallsyms tables was
6.6 MiB (27 kernels, `banner_to_kallsyms`). For `__start_BTF`, it was 8.7 MiB (24 kernels,
`banner_to_btf`). A small radius can exclude a genuine banner if the nearest anchor is a distant
BTF hit. A large radius can leave a decoy undetected if it lies within that distance of any
anchor.

**Pinned by.** The tests in
[`test_pipeline_banner_proximity.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_banner_proximity.py#L65)
cover the replacement of a distant banner by a closer one and the precedence of the symbol table
over a nearby decoy. The class `TestA10AfterTheSettle` checks that the choice established by
symbol agreement is retained.

### Banner virtual address

**What is read.** When the kernel is built without
[`KALLSYMS_ALL`](../reference/glossary.md#kallsyms-all), kallsyms omits `linux_banner`.
Volatility still requires the address. On ARM64, its automagic also derives `VA_BITS` from this
address. The function
[`compute_banner_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2447)
examines every banner hit, the image delta obtained from `init_task` and the architecture's
[kernel-image window](../reference/glossary.md#kernel-image-window).

**The check.** The bytes of a candidate must match the selected banner exactly. Adding the image
delta to its physical offset must also yield an address within the runtime window, which depends
on `VA_BITS` and the kernel release. If several copies qualify, Pakunoda selects the one
physically closest to `init_task`. It then converts the result to a
[de-shifted](../reference/glossary.md#de-shift) address in the
[link frame](../reference/glossary.md#link-frame).

If no copy lies in the window, the function returns 0. In this case,
[`_banner_va_stage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L279)
leaves the symbol absent. Storing a zero would prevent later sources, e.g. System.map, from
supplying a valid address. See [Address frames](address-frames.md).

**Why this value.** The x86_64 architecture definition specifies the window directly. On arm64
and [x86_32](../reference/glossary.md#x86-32), the bounds also depend on distances that we can
compare with corpus measurements. These are
[128 MiB](../reference/thresholds.md#arm64-image-reach) for arm64 and
[32 MiB](../reference/thresholds.md#x86-32-image-reach) and
[160 MiB](../reference/thresholds.md#x86-32-kaslr-reach) for x86_32. See
[Address frames](address-frames.md) and the kernel-image window entries in
[Thresholds](../reference/thresholds.md).

**Pinned by.** The tests in
[`test_pipeline_banner_va_zero.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_banner_va_zero.py#L136)
verify that Pakunoda records a valid address, omits a zero and can obtain the banner from
System.map if synthesis fails.

## What the banner tells Pakunoda

- **The release.** Pakunoda reads the complete token after "Linux version", including the ABI
  number and flavour. Examples include `4.15.0-212-generic`, `3.10.0-1160.el7.x86_64` and
  `6.10.11+bpo-amd64`. The separator class `[-+.]` preserves both Debian backport suffixes and
  dotted vendor components. [Donor](../reference/glossary.md#donor) selection needs the full
  token because `X.Y.Z` alone can refer to a different kernel.
- **The architecture.** In
  [`arch/detection.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py),
  `read_banner_arch` first checks anchored rules and then considers substrings. If positional
  rules such as the release and compiler checks disagree, it abstains. The same applies to an
  `i686` token that no anchored rule can place. The result records the source of the reading. On
  x86-32, a Debian `-pae` release suffix also identifies [PAE](../reference/glossary.md#pae).
- **Android GKI.** From a `-androidNN-K` release, Pakunoda extracts the Android release and KMI
  generation. For a known Android release, it also looks up the GKI kernel version.
- **The distribution.** The function `distro_from_banner` in
  [`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
  maps strings such as `ubuntu`, `debian`, `centos` and `suse` to labels in the donor corpus.
- **A `.rodata` anchor.** Since the BTF blob and kallsyms tables usually lie near the banner,
  both scanners use its physical address as a search hint.

## What the ISF needs from it

Volatility 3 uses the banner to match an ISF to a memory image. Its Linux identifier decodes the
base64 data in the `constant_data` field of `linux_banner` and searches the image for the
resulting bytes. The entire sequence must therefore occur in the image.

The `ISFGenerator` adds `constant_data` to `linux_banner`. The function
`encode_banner_constant_data` in
[`core/constants.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py)
removes trailing `\n` and NUL bytes from the recovered banner, appends exactly one `\n\0` and
encodes the result in base64.

```text
constant_data = base64( banner.rstrip("\n\0") + "\n\0" )
```

Removing the existing terminator makes this operation idempotent. Appending it twice would
produce `...\n\0\n\0`, which does not occur in `.rodata`. Volatility would load the profile but
fail to match it to the image without reporting an error.

The ARM64 build of Volatility also checks the address. It reads exactly the number of bytes
obtained by decoding `constant_data`, starting at the ISF's `linux_banner` address. Every byte
must match. See [ISF output](isf-output.md).
