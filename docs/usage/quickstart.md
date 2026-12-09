# Quickstart

Five commands take you from a memory image to a process list. The examples use a
[LiME](../reference/glossary.md#lime) capture of an x86_64 Ubuntu 22.04 guest (kernel 5.15,
[BTF](../reference/glossary.md#btf) present) named
`memdump.lime`. The outputs come from one run, so their counts, offsets, paths and
times are illustrative.

## 1. Look at the image

`pakunoda info` names the container format, the physical segments and the kernel.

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

`pakunoda probe` lists each artefact it finds ([banner](../reference/glossary.md#banner-linux-banner),
BTF, [kallsyms](../reference/glossary.md#kallsyms), device tree)
with its offset and the evidence behind it. It does not build a profile.
`-s btf` limits it to one scanner.

```console
$ pakunoda probe memdump.lime -s btf
[btf] offset=0x561b3c08  confidence=0.6  evidence=['magic_ok', 'header_valid', 'string_section_valid', 'kernel_fingerprint']
[btf] offset=0x7a27fc48  confidence=0.6  evidence=['magic_ok', 'header_valid', 'string_section_valid', 'kernel_fingerprint']
[btf] offset=0x9f34bc88  confidence=0.6  evidence=['magic_ok', 'header_valid', 'string_section_valid', 'kernel_fingerprint']
```

## 3. Build the profile

`pakunoda extract` writes the [ISF](../reference/glossary.md#isf). When `-o` names a directory
(an existing one, or a path that ends in `/`), `extract` writes
`<dumpname>_profile.isf.json` inside it. Without `-o`, it writes the file next to the dump.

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

`extract` writes this whole report to stderr. The example above omits the progress
lines (`[    0.3s] btf_scan` and so on), the warnings and the `Time:` line after the
kernel line. `ISF generated` names the absolute path of the file.

The *ISF document check* says which Volatility 3 plugins the profile has
everything for. It reads the profile only, so it is a precondition, not a promise
of correct rows.

## 4. Check the profile

```console
$ pakunoda validate symbols/memdump_profile.isf.json
Valid: symbols/memdump_profile.isf.json

ISF document check: 34 of 35 Volatility 3 plugin contracts complete, 1 degraded, 0 broken, 0 n/a
  ...
```

`validate` checks the file against the Volatility 3 ISF schema and prints the same
plugin table. `--strict` turns warnings into a non-zero exit. `pakunoda info` on
the ISF prints its type and symbol counts and its banner.

## 5. Run Volatility 3

Pass the directory that holds the ISF as Volatility's symbol directory:

```console
$ python vol.py -q -s symbols -f memdump.lime linux.pslist.PsList
Volatility 3 Framework 2.28.2

OFFSET (V)      PID  TID  PPID  COMM        UID  GID  EUID  EGID  CREATION TIME                    File output
0x9fc341243080  1    1    0     systemd     0    0    0     0     2026-04-12 18:02:57.640012 UTC   Disabled
0x9fc341246100  2    2    0     kthreadd    0    0    0     0     2026-04-12 18:02:57.644012 UTC   Disabled
0x9fc3412448c0  3    3    2     rcu_gp      0    0    0     0     2026-04-12 18:02:57.752012 UTC   Disabled
...
```

`vol` (the installed entry point) and `python vol.py` (a source checkout) take the
same arguments. Use a Volatility 3 recent enough for the kernel in the image.

!!! tip "Headerless images"
    `-f` works for LiME and [ELF cores](../reference/glossary.md#elf-core), which carry a header
    Volatility can detect.
    It also works for a VMware `.vmem` that has its `.vmsn` or `.vmss` beside it.
    For a flat raw image use `--single-location "file:///path/to/memdump.img"`
    instead. See [Raw dumps and containers](raw-dumps.md).

!!! warning "Stale Volatility cache"
    Volatility caches which ISF matches which banner. If it reports errors or
    no rows after you regenerate a profile, delete
    `~/.cache/volatility3/identifier.cache`. Make sure that only one ISF for this
    kernel is under the `-s` directory.

## Next

- No BTF in the image (older or custom kernels)? See [Donor profiles](donors.md).
- Want Volatility to build the profile itself? See [Volatility 3 plugin](volatility-plugin.md).
- A command failed? See [Troubleshooting](troubleshooting.md).
- Every option: [CLI reference](cli-reference.md).
