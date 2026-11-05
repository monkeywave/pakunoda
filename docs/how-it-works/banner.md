# Linux banner

`linux_banner` is the string the kernel prints first at boot: "Linux version",
the release, who built it, with which compiler, and when. Pakunoda carves it out
of memory to learn which kernel it is looking at, and writes it into the ISF so
Volatility can match the profile to the image.

## What the kernel stores

Since v6.1 the banner is defined in `init/version-timestamp.c`, which
`init/version.c` includes, as
[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28-L30).
Older kernels define
[`linux_banner`](https://elixir.bootlin.com/linux/v4.18/source/init/version.c#L44)
directly in `init/version.c`, with the same shape. It is a `const char[]`, so it lives in `.rodata` beside
BTF and kallsyms, and it ends in `"\n"` followed by the compiler's NUL.

```text
Linux version <UTS_RELEASE> (<LINUX_COMPILE_BY>@<LINUX_COMPILE_HOST>) (<LINUX_COMPILER>) <UTS_VERSION>\n\0
              6.12.0-1-amd64 (builder@buildhost)                      (gcc ... ld ...)   #1 SMP PREEMPT_DYNAMIC <date>
```

`UTS_VERSION` carries the build number (`#1`), the build flags such as `SMP`
and the build date. The same `init/version.c` also defines
[`linux_proc_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version.c#L35),
a format string that `/proc/version` fills in at read time with
[`seq_printf`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/version.c#L12). It starts with `%s version`, not `Linux version`.

## Why there are many candidates

The string "Linux version " appears in more places than `.rodata`:

- the kernel log buffer, which holds the boot message printed from the banner;
- page-cache copies of files that contain it, such as saved `/proc/version`
  output or logs;
- other kernel images in RAM, for example a newer build staged for the next
  boot, or a stale image in the page cache;
- format strings in drivers or tools, such as `"Linux version %s"`.

Only one copy is the running kernel's own `linux_banner`. Picking it is a
sequence of steps, each using more evidence than the one before.

```mermaid
flowchart TD
    scan["Scan every physical range for<br/>'Linux version ' (up to 64 hits)"] --> regex["Keep hits that match the banner regex"]
    regex --> rank["Rank by evidence"]
    rank --> run{"More than one release?"}
    run -- yes --> note["The running kernel's<br/>vmcoreinfo note picks the release"]
    run -- no --> settle
    note --> settle["After kallsyms: keep the one copy whose<br/>delta places a running init_task"]
    settle --> a10["Check against BTF and<br/>kallsyms anchors"]
    a10 --> va["Banner VA, when kallsyms<br/>has no linux_banner"]
```

### Scan and match

`LinuxBannerScanner` in
[`scanners/linux_banner_scanner.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/scanners/linux_banner_scanner.py)
runs in the discovery wave and needs no architecture: the banner is one of
the things the architecture is read from. It searches
every physical range for the literal `Linux version ` and keeps at most 64
hits. At each hit it reads 512 bytes and applies the regex

```text
Linux version (\d+\.\d+\.\d+[^\x00\n]{0,496})
```

A release must start with a dotted `X.Y.Z` number, so a format string such as
`"Linux version %s"` is rejected here. The match stops at the first NUL or
newline.

### Rank

Each surviving hit collects evidence items:

| Evidence | Means |
|---|---|
| `pattern_match` | The regex matched (always present). |
| `version_parsed` | A release token was extracted. |
| `arch_detected` | The banner names an architecture. |
| `android_gki` | The release has the Android GKI `-androidNN-K` form. |
| `long_banner`, `full_banner` | The match is at least 150 or 250 bytes long. |
| `clean_termination` | The match is followed by exactly `\n\0`. |
| `has_build_number` | A `#` is followed by a digit (`#1 SMP`, not `# SMP`). |
| `has_timestamp` | A build date such as `Tue Jan 7 12:34:56` is present. |

Confidence is `0.5 + 0.1` per evidence item, capped at `0.99`. Hits are sorted
by `banner_rank_key`: confidence first, then build number, then timestamp, then
clean termination.

The `\n\0` termination is what separates the real symbol from many decoys. The
kernel's `const char[]` always ends that way. A copy that was overwritten, or
a string the regex read into from an adjacent one, ends some other way. Without
this item a longer but corrupt copy could outrank the real banner; with it, the
real banner carries one more piece of evidence than a copy of equal length.

### The running kernel decides

When the banners name more than one release, ranking cannot know which one is
running. Only the running kernel writes the vmcoreinfo note, and the note's
`OSRELEASE` line names its release. So on a multi-release dump the note sweep
runs early. A note that names exactly one of the banner releases re-selects
that release's banner. With no such note, or notes that disagree, the ranking
stands. See [vmcoreinfo](vmcoreinfo.md).

### Symbol agreement

Once kallsyms is decoded, `settle_banner_copy` checks the copies of the chosen
release against the symbol table. For each copy, the table's `linux_banner`
address minus the copy's physical address gives an image delta. That delta must
be page-aligned, and it must place a running `init_task`. With BTF, the comm at
the exact `task_struct.comm` offset must read `swapper/0` followed by a NUL.
Without BTF, `swapper/` must occur within 16 KiB of where the delta puts
`init_task`. Exactly one surviving copy is
adopted. With none or several, the ranked copy stands. Release read-backs at
`init_uts_ns` and `linux_proc_banner` are recorded as evidence, but they never
rank.

### Anchor proximity

After BTF and kallsyms are located, their physical addresses mark where
`.rodata` is. If the symbol table's `linux_banner` translates to a candidate's
physical address, that candidate is chosen outright. Otherwise a banner more
than 128 MB from every anchor is replaced by a closer candidate, with a
warning naming both. This matters on ARM64 and on images with stale banner
copies in the page cache. Once the running kernel's note has named a release,
only that release's copies are candidates.

### Banner virtual address

On `KALLSYMS_ALL=n` kernels the symbol table has no `linux_banner`, yet
Volatility needs its address. On ARM64, Volatility's automagic even derives
`VA_BITS` from it. `compute_banner_va` in
[`init_task.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/init_task.py)
applies the kernel-image delta from `init_task` to each banner copy's physical
address, and keeps only a copy that lands inside the architecture's kernel-image
window. The window depends on `VA_BITS` and on the kernel release. When no copy
lands inside it, no address is stored at all, because a stored zero would hide
the name from later tiers that could supply it. See
[Address frames](address-frames.md).

## What the banner tells Pakunoda

- **The release.** The whole token after "Linux version", ABI number and
  flavour included: `4.15.0-212-generic`, `3.10.0-1160.el7.x86_64`,
  `6.10.11+bpo-amd64`. The separator class is `[-+.]`, so Debian backports and
  vendors that continue the release with a dotted component are read in full.
  Donor selection needs the whole token, because the `X.Y.Z` prefix alone names
  a different kernel.
- **The architecture.** `read_banner_arch` in
  [`arch/detection.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/detection.py)
  applies anchored rules first, then bare substrings, and abstains where two
  anchored rules disagree. The reading records where it came from. A Debian
  `-pae` release flavour adds a PAE reading for x86-32.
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

The strip makes the encoding idempotent. Appending the suffix twice would give
`...\n\0\n\0`, which never occurs in `.rodata`: the profile would still load,
but Volatility would never match it, with no error anywhere. The ARM64
Volatility build is stricter still. It reads exactly as many bytes as
`constant_data` decodes to at the ISF's own `linux_banner` address and demands
byte-exact equality, so the symbol address and the banner bytes must agree. See
[ISF output](isf-output.md).
