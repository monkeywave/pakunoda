# Quickstart

Install Pakunoda with Python 3.10 or later:

```bash
python -m pip install pakunoda
```

For virtual environments, source installs and optional extras, see [Installation](install.md).

Use these five commands to list the processes in a memory image. In this example, `memdump.lime`
is a [LiME](../reference/glossary.md#lime) capture of an x86_64 guest running Ubuntu 22.04 with
kernel 5.15 and [BTF](../reference/glossary.md#btf) enabled. The output comes from a single run.
Counts, offsets, paths and times may differ for your image.

## 1. Look at the image

Run `pakunoda info` to identify the container format, the physical memory segments and the
kernel.

```console
$ pakunoda info memdump.lime
Dump: memdump.lime
  Format: LiME
  Size: 3.00 GB (3,220,668,479 bytes)
  Segments: 2, 3.00 GB of physical memory
    [0] 0x000000001000-0x00000009f000  632.00 KB
    [1] 0x000000100000-0x0000bffd9fff  3.00 GB
Scanning 3.00 GB for the kernel banner...
  Kernel: 5.15.0-173-generic
  Arch: x86_64
  Banner: Linux version 5.15.0-173-generic (buildd@lcy02-amd64-034) (gcc (Ubuntu 11.4.0-1u...
```

## 2. Check what the kernel left behind

`pakunoda probe` reports the offset of each artefact it detects
([banner](../reference/glossary.md#banner-linux-banner), BTF,
[kallsyms](../reference/glossary.md#kallsyms) or device tree) and the evidence for each match.
It does not build a profile. To run only the BTF scanner, specify `-s btf`.

```console
$ pakunoda probe memdump.lime -s btf
[btf] offset=0x561b3c08  confidence=0.6  evidence=['magic_ok', 'header_valid', 'string_section_valid', 'kernel_fingerprint']
[btf] offset=0x7a27fc48  confidence=0.6  evidence=['magic_ok', 'header_valid', 'string_section_valid', 'kernel_fingerprint']
[btf] offset=0x9f34bc88  confidence=0.6  evidence=['magic_ok', 'header_valid', 'string_section_valid', 'kernel_fingerprint']
```

## 3. Build the profile

By default, `pakunoda extract` writes the [ISF](../reference/glossary.md#isf) next to the dump.
To save it elsewhere, pass an existing directory or a path ending in `/` to `-o`. The command
writes `<dumpname>_profile.isf.json` in that directory.

```console
$ pakunoda extract memdump.lime -o symbols/
pakunoda v1.1.0 — Volatility 3 ISF extractor
Dump: memdump.lime
Arch: auto

Detected arch: x86_64
ISF generated: /cases/symbols/memdump_profile.isf.json
  Types: 12219  Symbols: 138234  Enums: 2110  Base types: 21
  Kernel: 5.15.0-173-generic
  ...

ISF document check: 34 of 35 Volatility 3 plugin contracts complete, 1 degraded, 0 broken, 0 n/a
  Checked against the profile only -- the dump was not read, so no verdict here is evidence a plugin will produce correct rows.
  DEGRADED  volatility3.LinuxKernelIntermedSymbols  type maple_tree: no definition
  Re-run with -v for the full per-item detail.

Ready to use with Volatility 3:
  ...
```

`extract` writes the entire report to stderr. The `ISF generated` line gives the absolute path
to the profile. For brevity, the example omits the progress messages (e.g.
`[    0.3s] btf_scan`), the warnings and the `Time:` line that follows the kernel version.

The *ISF document check* compares the profile with Pakunoda's built-in requirements for
Volatility 3 and selected plugins. During extraction, the measured architecture and the
kernel configuration can determine which checks apply. The report cannot establish whether
a plugin will return correct rows for this image.

## 4. Check the profile

```console
$ pakunoda validate symbols/memdump_profile.isf.json
Valid: symbols/memdump_profile.isf.json

ISF document check: 34 of 35 Volatility 3 plugin contracts complete, 1 degraded, 0 broken, 0 n/a
  ...
```

`validate` checks the file against the Volatility 3 ISF schema. It produces the same type of
report using only the profile, so the verdicts can differ. With `--strict`, warnings cause a
non-zero exit status. To display the type and symbol counts and the kernel banner, run
`pakunoda info` on the ISF.

## 5. Run Volatility 3

Listing processes requires [Volatility 3](install.md#volatility-3). Pass the directory that
contains the ISF to `vol` with `-s`.

```console
$ vol -q -s symbols -f memdump.lime linux.pslist.PsList
Volatility 3 Framework 2.28.2

OFFSET (V)      PID  TID  PPID  COMM        UID  GID  EUID  EGID  CREATION TIME                    File output
0x9fc341243080  1    1    0     systemd     0    0    0     0     2026-04-12 18:02:57.640012 UTC   Disabled
0x9fc341246100  2    2    0     kthreadd    0    0    0     0     2026-04-12 18:02:57.644012 UTC   Disabled
0x9fc3412448c0  3    3    2     rcu_gp      0    0    0     0     2026-04-12 18:02:57.752012 UTC   Disabled
...
```

Use a version of Volatility 3 that supports the kernel in the image. The installed command
(`vol`) and the script in a source checkout (`python vol.py`) accept the same arguments.

!!! tip "Headerless images"
    Use `-f` for a local file, including a flat raw image. Volatility recognises LiME and supported
    [ELF64 cores](../reference/glossary.md#elf-core) by their headers. For a VMware `.vmem` file,
    keep the corresponding `.vmsn` or `.vmss` in the same directory. You can also specify a file
    URL with `--single-location "file:///path/to/memdump.img"`. See
    [Raw dumps and containers](raw-dumps.md).

!!! warning "Stale Volatility cache"
    Volatility caches the association between each banner and its ISF. If you see errors or get
    no rows after regenerating a profile, delete `~/.cache/volatility3/identifier.cache`. Keep
    only one ISF for this kernel under the directory you specified with `-s`.

## Next

- For older or custom kernels without BTF, see [Donor profiles](donors.md).
- To build the profile within Volatility, use the [Volatility 3 plugin](volatility-plugin.md).
- If a command fails, see [Troubleshooting](troubleshooting.md).
- The [CLI reference](cli-reference.md) lists all options.
