# Donor profiles

A kernel built without `CONFIG_DEBUG_INFO_BTF` carries no [BTF](../reference/glossary.md#btf),
so it embeds little type information.
That covers pre-BTF kernels (RHEL/CentOS 7, Debian 10 and older), custom builds,
and the 32-bit ports of current distributions. For those, Pakunoda borrows the
struct layouts from a [*donor*](../reference/glossary.md#donor): an existing
[ISF](../reference/glossary.md#isf) for the same or a closely matching build. Symbols still come
from the image's own [kallsyms](../reference/glossary.md#kallsyms) where it has them.

## Automatic selection

You normally do nothing. `pakunoda extract` notices the missing BTF and first tries
the image's own [vmcoreinfo](../reference/glossary.md#vmcoreinfo) note and layout recovery. When neither completes the
profile, it matches the image's [banner](../reference/glossary.md#banner-linux-banner) against the donors registered on this
machine. It reads the donor index only when no registered donor is for the image's
architecture. It downloads the selected profile if it is not on disk, checks it,
and uses it.

Pakunoda refuses a donor that it cannot show to fit, and the warning says why. For
example, it refuses an [x86_32](../reference/glossary.md#x86-32) donor matched by version
proximity alone: [PAE](../reference/glossary.md#pae) and non-PAE builds share version numbers
but not page-table geometry.

Two switches change this:

| Flag | Effect |
|---|---|
| `--offline` | Pakunoda does not use the network. Selection still runs against what is on disk, and the run names a missing donor instead of fetching it. |
| `--no-donor` | Pakunoda does not use donors at all. The vmcoreinfo and layout-recovery legs still run first. After them only the structural leg is left, and it runs only with `--research`. |

## The `donor` commands

| Command | What it does |
|---|---|
| `pakunoda donor list` | The donors this machine has (`cache`) and the ones the catalogue knows of (`index`). |
| `pakunoda donor fetch --for <dump>` | Download, ahead of time, the donor that dump would select. With `--offline` it only reports what it would transfer. |
| `pakunoda donor add <isf.json>` | Register a Volatility 3 ISF you already have. A directory imports every profile under it. |
| `pakunoda donor sync` | Refresh the catalogue from upstream. It never rewrites your own registrations. |

The counts and addresses in the examples on this page are illustrative.

```console
$ pakunoda donor list --limit 3
SOURCE    ON DISK ARCH     KERNEL                       DONOR
cache     yes     x86_32   2.6.26-2-686                 Debian_2.6.26-2-686_x86_32.json
index     no      x86_64   4.18.0-240.15.1.el8_3.x86_64 AlmaLinux_4.18.0-240.15.1.el8_3_x86_64.json.xz
index     no      x86_64   4.18.0-240.22.1.el8_3.x86_64 AlmaLinux_4.18.0-240.22.1.el8_3_x86_64.json.xz
11124 donors: 1 cache, 11123 index; 1 on disk
11121 more not shown (--limit 0 for all).
```

Without `--arch`, `donor fetch` reads the architecture from the banner, as
`extract` reads a banner. It carves the banner from the image with `--for`, or
takes it from `--banner`. It names the architecture on stderr (`architecture: x86_32 (read from
the banner)`). An explicit `--arch` always wins.

`donor fetch` reads only the banner. When the banner names no architecture,
`extract` reads the image through the rest of the
[evidence cascade](../reference/glossary.md#evidence-cascade), but `donor fetch` does not. In
that case, and always with a bare `--kernel`, the selector ranks donors of every
architecture, and a warning on stderr says so. Pass `--arch` in that case.
Otherwise the selector can pick a donor for another architecture, one that
`extract` would not select.

## From a Volatility 2 profile: `register-donor`

Older kernels often have a Volatility 2 profile instead: a zip holding
`module.dwarf` (struct layouts, as `dwarfdump` text) and `boot/System.map-<release>`
(symbol addresses). `register-donor` converts it into a Volatility 3 donor.

**Pass both files.** The two halves answer different questions. Without the
System.map the donor has types but no symbols. The profile then lacks the
`linux_banner` that Volatility's stacker matches and the
[`init_task`](../reference/glossary.md#init-task) that `pslist` reads, unless the image's own
metadata supplies them. Also keep the original name of the map. The command reads the
donor's release from the name `System.map-<release>` and checks that it names the same
build as the dump.

```bash
MAP=System.map-2.6.26-2-686
unzip -p PROFILE.zip volatility/tools/linux/module.dwarf > module.dwarf
unzip -p PROFILE.zip boot/$MAP > $MAP
pakunoda register-donor module.dwarf --arch i386 --system-map $MAP --dump memdump.img
```

```console
Scanning 255.94 MB for the kernel banner...
registered: Debian_2.6.26-2-686_x86_32.json
  arch:           x86_32
  kernel version: 2.6.26-2-686
  distro:         Debian
  banner:         Linux version 2.6.26-2-686 (Debian 2.6.26-26lenny1) ...
  ...
```

Add `--dry-run` to convert and check without writing. Register the donor once.
Then run `pakunoda extract` as usual. The next run selects the new donor:

```console
$ pakunoda extract memdump.img -o symbols/
...
  Warning: Donor symbols carried: 15112 donor symbol(s) carried at their link addresses, the donor's build identity proven and the runtime displacement measured at slide 0x0; 13068 left to the live table
  Warning: No BTF available. Using version-matched profile 'Debian_2.6.26-2-686_x86_32.json' (version 2.6.26-2-686). Struct layouts may differ from the running kernel if CONFIG options differ.
```

Read the plugin table that follows. A donor only helps the plugins whose structs
it describes in the shape Volatility expects.

## More

Where the cache lives, how to move it (`PAKUNODA_CACHE_DIR`), how to prepare an
air-gapped machine and how selection is graded: [Profile cache](../PROFILE_CACHE.md).
How a donor is matched and checked against the image:
[Donor ladder](../no-btf/donor-ladder.md).
