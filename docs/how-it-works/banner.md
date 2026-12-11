# Linux banner

`linux_banner` is one of the first strings the kernel prints at boot: "Linux version",
the release, who built it, with which compiler, and when. Pakunoda carves it out
of memory to learn which kernel it is looking at. It writes the banner into the
[ISF](../reference/glossary.md#isf) so that Volatility can match the profile to the image.

## What the kernel stores

Since v6.1 the banner is defined in `init/version-timestamp.c` as
[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30),
and the build compiles that file twice. `init/version.c` declares
[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version.c#L50) `__weak` and
includes the file, and `scripts/link-vmlinux.sh` links
[`init/version-timestamp.o`](https://elixir.bootlin.com/linux/v6.12/source/scripts/link-vmlinux.sh#L75)
last. The symbol is the strong copy from `version-timestamp.o`.
Older kernels define
[`linux_banner`](https://elixir.bootlin.com/linux/v4.18/source/init/version.c#L44)
directly in `init/version.c`, with the same shape. It is a `const char[]`, so it lives in `.rodata` beside
[BTF](../reference/glossary.md#btf) and [kallsyms](../reference/glossary.md#kallsyms), and it ends in `"\n"` followed by the compiler's NUL.

```text
Linux version <UTS_RELEASE> (<LINUX_COMPILE_BY>@<LINUX_COMPILE_HOST>) (<LINUX_COMPILER>) <UTS_VERSION>\n\0
              6.12.0-1-amd64 (builder@buildhost)                      (gcc ... ld ...)   #1 SMP PREEMPT_DYNAMIC <date>
```

This is the mainline form. Distribution kernels can append text before the newline: an Ubuntu
6.5 banner ends `UTC 2 (Ubuntu 6.5.0-41.41~22.04.2-generic 6.5.13)`.

`UTS_VERSION` carries the build number (`#1`), the build flags such as `SMP`
and the build date. The build cuts
[`UTS_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L34-L36) to 64 bytes,
so a long one loses the end of its date. The Ubuntu banner above is cut inside its year, at
`UTC 2`. The same `init/version.c` also defines
[`linux_proc_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version.c#L35),
a format string that `/proc/version` fills in at read time with
[`seq_printf`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/version.c#L12). It starts with `%s version`, not `Linux version`.

The weak copy from `version.o` stays in `.rodata` too, and it also ends `\n\0`. `init/` is built
with [`-fno-data-sections`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L6), so
the copy shares a section with the rest of `version.o`. Its `UTS_VERSION` comes from the temporary
[`utsversion-tmp.h`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L43-L49), which
lacks the automatic build number and date. Only
[`KBUILD_BUILD_VERSION`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L31) and
[`KBUILD_BUILD_TIMESTAMP`](https://elixir.bootlin.com/linux/v6.12/source/init/Makefile#L32) put
them there, and a build that sets both makes the two copies byte-identical.

## Why there are many candidates

Since v6.1 `.rodata` itself holds two banner copies. The string "Linux version " also appears in
more places than `.rodata`:

- the kernel log buffer, which holds the boot message printed from the banner;
- page-cache copies of files that contain it, such as saved `/proc/version`
  output or logs;
- other kernel images in RAM, for example a newer build staged for the next
  boot, or a stale image in the page cache;
- format strings in drivers or tools, such as `"Linux version %s"`.

Only one copy is the running kernel's `linux_banner` symbol. Picking it is a
sequence of steps, each using more evidence than the one before.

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

The six steps below follow the chart. Each says what is read, the exact check, where every
number comes from, and which test pins it. The constants link to their rows in
[Thresholds](../reference/thresholds.md).

![A strip of physical memory with three "Linux version " hits: a format string the pattern rejects, a copy ending in two NUL bytes that ranks second, and the copy ending in a newline and a NUL that ranks first and is then confirmed by symbol agreement](../assets/diagrams/banner-candidates.svg)

### Find the prefix

**What is read.** Every physical range the dump format reports
([`physical_regions`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L167)),
searched for the 14-byte literal `Linux version ` at any byte alignment.
[`LinuxBannerScanner._scan`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L73)
runs in the discovery wave and does not use the architecture, because the banner is one of the
things the architecture is read from.

**The check.** [`scan_pattern`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L83)
returns at most 64 offsets, counted across all ranges in scan order. The cap applies to prefix
hits, before any pattern is tried. A format string or a log copy therefore uses up a slot, just
as the real banner does.

**Why this value.** The [64-hit cap](../reference/thresholds.md#banner-hit-cap) is a heuristic
bound, not calibrated. If it is too small, printk-ring and page-cache copies that sit lower in
physical memory fill every slot and the live banner is never examined. If it is larger, each
extra hit costs one 512-byte read and one pattern match, nothing more.

The banner scan itself has no radius: it searches every physical range once and stops at the
64th hit. Graduated radii belong to
the scans that *use* the banner as a hint. The BTF scanner widens around each banner at
[4](../reference/thresholds.md#btf-banner-radius-1),
[32](../reference/thresholds.md#btf-banner-radius-2) and
[128 MiB](../reference/thresholds.md#btf-banner-radius-3) (`_BANNER_RADII` in
[`btf_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/btf_scanner.py#L52)).
The kallsyms scanner widens around each banner or BTF hint at
[4](../reference/thresholds.md#kallsyms-hint-radius-1),
[16](../reference/thresholds.md#kallsyms-hint-radius-2) and
[64 MiB](../reference/thresholds.md#kallsyms-hint-radius-3) (`_HINT_RADII` in
[`kallsyms_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/kallsyms_scanner.py#L731)).
It uses at most [four banner hints per release](../reference/thresholds.md#banner-hints-per-version).

The radii are heuristic steps, but corpus measurements bracket them. Across 24 kernels
(`banner_to_btf` in `docs/_tools/measurements.json`), the largest distance between
`linux_banner` and `__start_BTF` is 9,159,304 bytes (8.7 MiB). On arm64 it reaches 8,452,204
bytes. The largest distance between `linux_banner` and the kallsyms tables is 6,914,496 bytes (6.6 MiB)
across 27 kernels (`banner_to_kallsyms`). Both fall inside each scanner's second step. The
wider third step covers banner hints that are not the `.rodata` copy, which can lie far from
the tables.

**Pinned by.** `TestLinuxBannerScanner` in
[`test_scanners.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_scanners.py#L32)
(a banner found, an Android banner found, no banner). No test pins the value 64.

### Match and rank

**What is read.** 512 bytes at each hit
([`_match_banner_at`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L125)).
The kernel builds the banner from fixed strings in
[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30)
(before v6.1 the same definition sits in
[`linux_banner`](https://elixir.bootlin.com/linux/v4.18/source/init/version.c#L44)). It is a
`const char[]` whose last character is `"\n"`, so the compiler's NUL follows the newline and
the array ends `\n\0`.

**The check.** The pattern is
[`_BANNER_PATTERN`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L27):

```text
Linux version (\d+\.\d+\.\d+[^\x00\n]{0,496})
```

The match must begin at the hit, and the release must open with a dotted `X.Y.Z` number. The
match stops at the first NUL or newline. A hit that fails is dropped. Each surviving hit
collects evidence items
([`_add_identity_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L141),
[`_shape_evidence`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L164)):

| Evidence | Condition |
|---|---|
| `pattern_match` | The pattern matched (always present). |
| `version_parsed` | `_VERSION_RE` extracted a release token. |
| `arch_detected` | `detect_arch_from_banner` named an architecture. |
| `android_gki` | `detect_android_gki` found the `-androidNN-K` form. |
| `long_banner` | The match is at least [150 bytes](../reference/thresholds.md#banner-long-length). |
| `full_banner` | The match is at least [250 bytes](../reference/thresholds.md#banner-full-length). |
| `clean_termination` | The two bytes after the match are exactly `\n\0` ([`_has_clean_termination`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L180)). |
| `has_build_number` | The first `#` is followed by a digit (`#1 SMP`, not `# SMP`). |
| `has_timestamp` | A date such as `Tue Jan 7 12:34:56` is present. |

Every item weighs the same. Confidence is `0.5 + 0.1` per item, capped at `0.99`
([line 100](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L100)),
so five items already reach the cap. Hits are then sorted best-first by
[`banner_rank_key`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L46):
confidence, then `has_build_number`, then `has_timestamp`, then `clean_termination`. The sort is
stable, so exact ties keep scan order.

**Why these values.** The [496-byte tail](../reference/thresholds.md#banner-tail-length), the
[512-byte read](../reference/thresholds.md#banner-read-bytes), the 150- and 250-byte length
items and the [0.5 base](../reference/thresholds.md#banner-confidence-base) are heuristic, not
calibrated. The 512 bytes equal the 14-byte prefix, the 496-byte tail and the 2 bytes that the
termination test reads. The release number also comes before the tail, so the read limits a
match before the tail cap does. Only a match of at most 510 bytes can show its termination. A
shorter read cuts long banners and hides their termination.

The `\n\0` test is not a heuristic: it is what the kernel's definition produces.
A copy of the same text in the log buffer or the page cache is followed by whatever came next
there, often `\0\0`.

The termination is what separates the real symbol from decoys of the same length. A decoy that
also ends `\n\0`, such as a copy in a kernel image's `.rodata`, defeats it. Because
confidence saturates at `0.99`, two copies of one banner usually tie on confidence, build
number and timestamp, and the fourth key decides. Three kinds of decoy occur:

- A format string such as Bluetooth's
  [`send_monitor_note`](https://elixir.bootlin.com/linux/v6.12/source/net/bluetooth/hci_sock.c#L1380)
  call with `"Linux version %s (%s)"`. No digit follows the prefix, so the pattern rejects it.
- Copies with a release digit and the same length as the real banner, which end `\0\0`. They
  survive the pattern and earn every item except `clean_termination`. A search that only
  requires a version digit cannot remove them.
- A string that the pattern reads into from a neighbour. It is longer, and it does not end
  `\n\0` either.

Since v6.1 the running image holds a second copy that ends `\n\0` in its own `.rodata`: the
weak copy from `version.o`. When it lacks the build number or the date, `has_build_number` or `has_timestamp`
usually ranks the strong copy first. When the build makes the two copies byte-identical, they tie
on every key. Scan order then puts the weak copy first, because it links first and so sits at the
lower address. On an SMP kernel whose table names `linux_banner` and
[`init_task`](../reference/glossary.md#init-task), the symbol-agreement step below moves the run
to the strong copy. Otherwise nothing moves the run off the weak copy, whose bytes are the same.

`linux_proc_banner` is not a candidate. It starts `%s version`, not `Linux version`.

**Worked example** (illustrative text and addresses; see the figure above). Three hits in scan
order:

| Hit | Bytes | Items | Rank key |
|---|---|---|---|
| A `0x37d61b5b` | `Linux version %s (%s)` | no match | dropped |
| B `0x3b3a4e50` | 187-byte Debian banner, then `00 00` | `pattern_match`, `version_parsed`, `arch_detected`, `long_banner`, `has_build_number` | `(0.99, True, False, False)` |
| C `0x3bbf00c0` | the same 187 bytes, then `0a 00` | the same five, plus `clean_termination` | `(0.99, True, False, True)` |

The Debian date `(2024-06-21)` is not the weekday form, so neither copy has `has_timestamp`.
B and C tie on the first three keys, and C ranks first on the fourth.

**Pinned by.** `TestBannerTerminationEvidenceAtASegmentTail` in
[`test_scanners.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_scanners.py#L282):
two copies that differ in exactly `clean_termination`, at equal confidence `0.99`, and the
ranking that follows from it. The same class records the known cost. A real banner that ends
on the last byte of a dump segment cannot show its `\n\0`, so an equal decoy outranks it.

### The running kernel names the release

**What is read.** The release token of every banner hit, and, only when those name two or more
releases, the [vmcoreinfo](../reference/glossary.md#vmcoreinfo) notes in the image. The kernel writes its release into the note with
[`VMCOREINFO_OSRELEASE`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L138),
and only the running kernel writes one.

**The check.** [`_settle_running_kernel`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L353)
returns at once when fewer than two releases appear, and otherwise sweeps for notes early. The
notes that name a banner release must all name the same one, and they must agree on
`KERNELOFFSET` and on their symbol values
([`running_kernel_note`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vmcoreinfo.py#L442)).
Then the best-ranked hit of that release is selected
([`_best_banner_for_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L117)).

When that hit is not the held banner, the run warns. The warning reads *"Running kernel is …
per its vmcoreinfo note at …; RAM also holds another kernel image (…), whose banner was set
aside"*. With no such note, every choice stands. See [vmcoreinfo](vmcoreinfo.md).

**Why this value.** No threshold is involved. The rank cannot know which of two kernel images
runs, and the note can.

**Pinned by.** [`test_pipeline_running_kernel.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_running_kernel.py#L94):
the note re-selects the running kernel's banner, and an agreeing note changes nothing. A note
that names no banner release keeps the choice, and a single-release dump never sweeps. The same
file holds `test_best_banner_for_release_ranks_within_the_release`.

### Symbol agreement picks the copy

**What is read.** Once kallsyms is decoded, the table's addresses for `linux_banner` and
`init_task`. For each same-release copy, the bytes at `init_task` under that copy's
[image delta](../reference/glossary.md#image-delta). With BTF, the read is the 10 bytes at
`task_struct.comm`. Without BTF, it is a window of
[`WINDOW_CAP`](../reference/thresholds.md#layout-window-cap) (16 KiB) from `init_task`'s base.
On SMP kernels from v3.2 on, the boot CPU's idle task is renamed `swapper/0` by
[`"%s/%d", INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7741-L7743)
(the same [`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v3.2/source/kernel/sched.c#L6116-L6118)
line in v3.2).

**The check.** [`settle_banner_copy`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1764)
runs only when the table names both symbols and at least two copies share the held release.
For each copy, [`copy_agreement`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L297)
computes `delta = linux_banner − copy's physical address`. A delta that is not a multiple of
[`MIN_PAGE_SIZE`](../reference/thresholds.md#banner-min-page-size) (`0x1000`) agrees with
nothing. Otherwise [`image_delta_agreements`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L680)
places `init_task` at `init_task − delta`. The delta agrees when the comm there reads exactly
`swapper/0\0` (with BTF) or when `swapper/` occurs anywhere in the window (without BTF).

A bare [`"swapper"`](https://elixir.bootlin.com/linux/v3.1/source/include/linux/init_task.h#L165)
never agrees. An image that never booted keeps that compiled-in name, and so does a booted
kernel older than v3.2 or built without `CONFIG_SMP`.
[`choose_banner_copy`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py#L318)
adopts a copy only when exactly one survives, and records it as `SELECTED_BY_AGREEMENT`
(`"symbol_agreement"`). With none or several, the held copy stands as `SELECTED_BY_RANK`
(`"rank"`), with `ambiguous` or `candidates: 0` in the record. On a kernel that keeps a bare
`swapper`, no copy survives, so the held copy stands with `candidates: 0`.

Under the same delta,
[`image_delta_agreements`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/translate.py#L702-L705)
also reads 512 bytes forward from `init_uts_ns` and from `linux_proc_banner`, when the table
names them. When the copy's release occurs in those
[512 bytes](../reference/thresholds.md#banner-release-span), it adds a `"<name>:release"` label.
These labels are recorded as evidence and never rank.

Only [`init_uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L10)
holds the release itself. In v6.12 its first member is
[`name`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/utsname.h#L25), so the
release starts at byte 130; before v5.11 a leading
[`kref`](https://elixir.bootlin.com/linux/v5.10/source/include/linux/utsname.h#L25) moves it to
byte 134. `linux_proc_banner` is a format string and holds no release. Its label appears only
when an object that follows it carries the release.

**Why these values.** Every architecture maps the kernel image in pages of at least 4 KiB, so
a real image delta is a multiple of `0x1000`. A copy outside the image usually gives a delta
with arbitrary low bits. A page-cache copy of the same build's uncompressed `vmlinux` file keeps
the banner's offset within its page, so its delta is page-aligned. Only the `init_task` read
rejects such a copy. The 16 KiB window holds the largest `task_struct` measured, 14,016 bytes
across 27 kernels (`task_struct_size`).

The 512-byte release span is a heuristic bound, not calibrated. If it is too small, a correct
delta finds no release. If it is too large, an unrelated release string nearby can confirm a
wrong delta. That risk is why release labels do not rank.

**Worked example** (illustrative). The table names `linux_banner` at `0xffffffff820000c0`.
Copy B at `0x3b3a4e50` gives a delta ending in `0x270`, not page-aligned, so it agrees with
nothing. Copy C at `0x3bbf00c0` gives `0xffffffff46410000`. With BTF's comm offset, the bytes
at `init_task − 0xffffffff46410000 + comm` read `swapper/0\0`. C is the one survivor and is
kept with `selected_by = "symbol_agreement"`.

**Pinned by.** `TestChooseBannerCopy` in
[`test_banner_copy_agreement.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/scanners/test_banner_copy_agreement.py#L46)
and
[`test_profile_selector_banner_copy.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_profile_selector_banner_copy.py#L75).
The first pins that the one survivor wins and that bare `swapper` is no survivor. It also pins
that release read-backs do not rank, that several survivors keep the best-ranked copy and that
an unaligned copy is no candidate.

### Anchor proximity

**What is read.** The physical offsets of every BTF and kallsyms hit, and the symbol table's
`linux_banner` translated to a physical offset.

**The check.** [`_revalidate_banner_proximity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery_wave.py#L201)
runs after the symbol-agreement step. When `linux_banner` translates to exactly one candidate's
offset, that candidate is chosen outright
([`_select_translated_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L381)).
Otherwise, when the held banner is more than
[`_BANNER_ISOLATION_RADIUS`](../reference/thresholds.md#banner-isolation-radius) (128 MiB) from
every anchor and another candidate is closer, the closer one is adopted
([`_isolated_banner_switch`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/discovery.py#L513)).
The run then warns *"banner revalidation: banner re-selected from … to … (closer to .rodata
anchors)"*. Once the running kernel's note has named a release, only that release's copies
are candidates.

**Why this value.** 128 MiB is not derived in the code. Measurements bound it from below. The
banner sits at most 6.6 MiB from the kallsyms tables (27 kernels, `banner_to_kallsyms`) and
8.7 MiB from `__start_BTF` (24 kernels, `banner_to_btf`). A smaller radius risks flagging
a genuine banner whose nearest anchor is a distant BTF hit. A larger one leaves a decoy
unflagged whenever it lies within the radius of any anchor.

**Pinned by.** [`test_pipeline_banner_proximity.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_banner_proximity.py#L65):
a far banner replaced by a closer one, and the symbol table's banner winning over a closer
decoy. Its `TestA10AfterTheSettle` keeps the copy that the agreement step settled.

### Banner virtual address

**What is read.** On kernels built without
[`KALLSYMS_ALL`](../reference/glossary.md#kallsyms-all), the symbol table has no `linux_banner`,
yet Volatility needs its address. On ARM64, Volatility's automagic even derives `VA_BITS` from it.
[`compute_banner_va`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py#L2447)
reads every banner hit, `init_task`'s image delta, and the architecture's
[kernel-image window](../reference/glossary.md#kernel-image-window).

**The check.** A hit counts only when its bytes equal the selected banner's bytes. Its
physical offset plus the image delta must also land inside the runtime window. Among several, the copy
physically nearest `init_task` wins. The result is [de-shifted](../reference/glossary.md#de-shift)
to the [link frame](../reference/glossary.md#link-frame). The window depends on `VA_BITS` and on
the kernel release.

When no copy lands inside the window, the function returns 0 and
[`_banner_va_stage`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis_stage.py#L279)
stores nothing. A stored zero hides the name from later tiers, such as a System.map, that can
supply it. See [Address frames](address-frames.md).

**Why this value.** The x86_64 window is architecture data. The arm64 and [x86_32](../reference/glossary.md#x86-32) windows add
reach values that corpus measurements bracket:
[128 MiB](../reference/thresholds.md#arm64-image-reach) on arm64,
[32 MiB](../reference/thresholds.md#x86-32-image-reach) and
[160 MiB](../reference/thresholds.md#x86-32-kaslr-reach) on x86_32. See
[Address frames](address-frames.md) and the kernel-image window rows in
[Thresholds](../reference/thresholds.md).

**Pinned by.** [`test_pipeline_banner_va_zero.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_banner_va_zero.py#L136):
a zero never reaches the symbol table, and a real address is stored. A System.map supplies the
banner when the synthesis fails.

## What the banner tells Pakunoda

- **The release.** The whole token after "Linux version", ABI number and
  flavour included: `4.15.0-212-generic`, `3.10.0-1160.el7.x86_64`,
  `6.10.11+bpo-amd64`. The separator class is `[-+.]`, so Debian backports and
  vendors that continue the release with a dotted component are read in full.
  [Donor](../reference/glossary.md#donor) selection needs the whole token, because the `X.Y.Z` prefix alone names
  a different kernel.
- **The architecture.** `read_banner_arch` in
  [`arch/detection.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py)
  applies anchored rules first, then bare substrings. It abstains when anchored
  rules that read a fixed position, such as the release and the compiler,
  disagree. It also abstains on an `i686` token that no anchored rule places.
  The reading records where it came from. A Debian
  `-pae` release flavour adds a [PAE](../reference/glossary.md#pae) reading for x86-32.
- **Android GKI.** A `-androidNN-K` release yields the Android release, the KMI
  generation and the GKI kernel version.
- **The distribution.** `distro_from_banner` in
  [`profile_selector.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py)
  maps substrings such as `ubuntu`, `debian`, `centos` or `suse` to a donor
  corpus label.
- **A `.rodata` anchor.** The banner's physical address is a search hint for
  the BTF and kallsyms scanners, which sit nearby.

## What the ISF needs from it

Volatility 3 matches an ISF to an image by its banner. Its Linux identifier
base64-decodes the `constant_data` field of the ISF's `linux_banner` symbol and
scans the image for those bytes. So the bytes must be a genuine substring of
what the kernel wrote.

`ISFGenerator` adds that field to the `linux_banner` symbol. The encoding is
`encode_banner_constant_data` in
[`core/constants.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py):
the carved banner with any trailing `\n` and NUL stripped, plus exactly `\n\0`,
base64-encoded.

```text
constant_data = base64( banner.rstrip("\n\0") + "\n\0" )
```

The strip makes the encoding idempotent. A suffix appended twice gives
`...\n\0\n\0`, which never occurs in `.rodata`. Such a profile still loads,
but Volatility never matches it, and no error appears anywhere.

The ARM64 Volatility build is stricter still. It reads exactly as many bytes as
`constant_data` decodes to, at the ISF's own `linux_banner` address. It demands
byte-exact equality, so the symbol address and the banner bytes must agree. See
[ISF output](isf-output.md).
