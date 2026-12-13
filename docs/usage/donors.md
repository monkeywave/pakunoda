# Donor profiles

Kernels built without `CONFIG_DEBUG_INFO_BTF` contain no [BTF](../reference/glossary.md#btf) and
provide little type information. Examples include kernels that predate BTF (RHEL/CentOS 7,
Debian 10 and older), custom builds and 32-bit ports of current distributions.

For these kernels, Pakunoda can obtain the structure layouts from a
[*donor*](../reference/glossary.md#donor). A donor is an existing
[ISF](../reference/glossary.md#isf) for the same or a closely matching build. Where available,
the symbols still come from the image's own [kallsyms](../reference/glossary.md#kallsyms).

## Automatic selection

Selection is automatic. If BTF is missing, `pakunoda extract` first tries the
[vmcoreinfo](../reference/glossary.md#vmcoreinfo) note and then attempts to recover the layouts
from the image. If neither approach completes the profile, Pakunoda compares the kernel
[banner](../reference/glossary.md#banner-linux-banner) with those of the locally registered
donors.

Pakunoda reads the donor index only if no registered donor matches the architecture of the
image. It downloads the selected profile if necessary and checks it before use.

If Pakunoda cannot establish that a donor matches the image, it rejects the donor and explains
why in a warning. For example, a similar version number alone is insufficient for
[x86_32](../reference/glossary.md#x86-32). Although [PAE](../reference/glossary.md#pae) and
non-PAE builds can have the same version number, their page tables differ in structure.

Two options control donor selection.

| Flag | Effect |
|---|---|
| `--offline` | Use only local data. Pakunoda reports any missing donor without accessing the network. |
| `--no-donor` | Skip donor selection. Pakunoda still tries vmcoreinfo and layout recovery. After these steps, only structural recovery remains, and it requires `--research`. |

## The `donor` commands

| Command | What it does |
|---|---|
| `pakunoda donor list` | List local donors (`cache`) and catalogue entries (`index`). |
| `pakunoda donor fetch --for <dump>` | Download the donor for this dump in advance. With `--offline`, report only what would be transferred. |
| `pakunoda donor add <isf.json>` | Register an existing Volatility 3 ISF. Specify a directory to import every profile under it. |
| `pakunoda donor sync` | Update the catalogue from upstream. Your own registrations remain unchanged. |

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

If you specify `--arch`, `donor fetch` always uses that architecture. Otherwise, it reads the
architecture from the kernel banner, as `extract` does initially. Use `--for` to retrieve the
banner from the image or `--banner` to supply it directly. In the default text output, the
command reports the detected architecture on stderr (e.g.
`architecture: x86_32 (read from the banner)`).

If the banner omits the architecture, `extract` continues through the
[evidence cascade](../reference/glossary.md#evidence-cascade). `donor fetch` examines only the
banner. In this case, or whenever you supply only `--kernel`, it ranks donors across all
architectures and prints a warning on stderr. Specify `--arch` in these cases. Otherwise,
`donor fetch` may select a donor for a different architecture, even though `extract` would
reject that donor.

## From a Volatility 2 profile: `register-donor`

For older kernels, you may have a Volatility 2 profile in a ZIP archive. It contains
`module.dwarf`, which describes the structure layouts as `dwarfdump` text, and
`boot/System.map-<release>`, which lists the symbol addresses. Use `register-donor` to convert
the profile into a Volatility 3 donor.

**Pass both files.** Without System.map, the donor provides types only. Unless the image
supplies the missing symbols, the profile will lack both `linux_banner`, which Volatility's
stacker matches, and [`init_task`](../reference/glossary.md#init-task), which `pslist` reads.

Keep the original file name. The command obtains the donor's release from `System.map-<release>`
and checks whether it refers to the same build as the dump.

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

Use `--dry-run` to convert and check the profile without writing it. Register the donor once,
then run `pakunoda extract` as usual. In this example, the next run selects the newly registered
donor.

```console
$ pakunoda extract memdump.img -o symbols/
...
  Warning: Donor symbols carried: 15112 donor symbol(s) carried at their link addresses, the donor's build identity proven and the runtime displacement measured at slide 0x0; 13068 left to the live table
  Warning: No BTF available. Using version-matched profile 'Debian_2.6.26-2-686_x86_32.json' (version 2.6.26-2-686). Struct layouts may differ from the running kernel if CONFIG options differ.
```

Check the plugin table that follows. A donor can help a plugin only if it provides the structure
layouts that Volatility expects.

## More

See [Profile cache](../PROFILE_CACHE.md) for the cache location, how to change it with
`PAKUNODA_CACHE_DIR`, how to prepare an air-gapped machine and how Pakunoda grades a match. The
[Donor ladder](../no-btf/donor-ladder.md) describes how Pakunoda selects a donor and checks it
against the image.
