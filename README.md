<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./misc/pakunoda-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="./misc/pakunoda-light.png">
    <img alt="Pakunoda" src="./misc/pakunoda-light.png" width="500">
  </picture>
</p>

# pakunoda

Extract Volatility 3 ISF profiles from raw Linux memory dumps via BTF and kallsyms.

Volatility 3 needs a symbol profile (ISF JSON) that matches the exact kernel of the
machine you captured. Normally you build one with `dwarf2json` from a `vmlinux` with
debug symbols, which means tracking down the matching kernel debug package — often
impossible for an unknown or long-decommissioned host. pakunoda skips that step
entirely: it reads the metadata the kernel embeds about itself in its own `.rodata`
(BTF type information, the kallsyms symbol table, and the `linux_banner` string) out
of the raw dump and reconstructs the ISF profile directly. No `vmlinux`, no debug
packages, no matching kernel, and on that path no network access either.

## Paper and supplementary material

Pakunoda was developed as part of the research presented in
*Pakunoda: Kernel Profile Reconstruction from Self-Describing Linux Memory*.

See the [paper and supplementary material](docs/paper.md) for details.
To cite the paper, use the [citation file](CITATION.cff).

## Installation

```bash
pip install pakunoda
```

Requires Python 3.10 or later.

To install from source instead:

```bash
git clone https://github.com/monkeywave/pakunoda.git
cd pakunoda
pip install -e .
```

To run the test suite, install the development extras:

```bash
pip install -e ".[dev]"
pytest
```

## Usage

Generate a profile from a dump. With no `-o`, the profile is written next to the
dump as `<dumpname>_profile.isf.json`:

```bash
pakunoda extract my-webserver-new.lime
```

Point `-o` at a directory (existing, or with a trailing slash to have it created)
to write the default filename inside it:

```bash
pakunoda extract my-webserver-new.lime -o ~/cases/webserver/
```

Or name the output file exactly:

```bash
pakunoda extract my-webserver-new.lime -o webserver.isf.json
```

Other commands:

- `pakunoda probe <dump>` — report which artifacts (banner, DTB, BTF, kallsyms) were
  found and where, without generating a profile.
- `pakunoda info <isf.json | dump>` — summarise either kind of file. Given a profile
  it reports type and symbol counts, the kernel banner, and whether key structs are
  present; given a memory dump it reports the container format, size, physical
  segments and the kernel found inside. Which one it is comes from the file's
  contents, not its extension. The dump summary costs one pass over the image for
  the banner (about 0.4 s per GB warm); `--no-banner` skips it.
- `pakunoda validate <isf.json>` — check an ISF file against the Volatility 3 schema.
  `--strict` also fails on warnings. Handed a memory dump it exits 5 and points at
  `pakunoda extract`.
- `pakunoda donor` — manage the donor profiles a no-BTF run selects from. `list`
  shows what this machine has and what the shipped index knows of, `fetch`
  downloads the donor a given dump would select, `add` registers an ISF you already
  have, and `sync` refreshes the index. See
  [docs/PROFILE_CACHE.md](docs/PROFILE_CACHE.md).
- `pakunoda register-donor <module.dwarf> --arch <arch> --system-map <map> --dump <dump>` —
  convert a Volatility 2 profile's `module.dwarf` into a registered donor. Pass the
  profile's `System.map` too: without it the donor carries types but no symbols.
  The banner comes from `--dump` (or is stated with `--banner`); one of the two is
  required.
- `pakunoda inspect-btf <btf>` — describe a raw `.BTF` blob (for example
  `/sys/kernel/btf/vmlinux`): container version, sections, and whether it parses.

`info` and `validate` both accept lzma-compressed `.json.xz` profiles as well as
plain `.json`.

Common flags: `--arch` selects the target architecture (default `auto`), `-v` enables
verbose logging, `-q` suppresses everything but errors, and `--json` switches to
machine-readable output for scripting.

## Example

```
$ pakunoda extract my-webserver-new.lime
pakunoda v1.0.9 — Volatility 3 ISF extractor
Dump: my-webserver-new.lime
Arch: auto
[    0.0s] viability
[    0.0s] discovery_wave
[   15.1s] btf_scan
[   18.7s] btf_parse
[   21.6s] vmcoreinfo
[   24.2s] kallsyms
[   24.7s] vmcoreinfo
[   24.7s] ksymtab
[   24.7s] banner_revalidate
[   24.7s] system_map
[   24.7s] system_map_residue
[   24.8s] layout_anomalies
[   25.0s] isf_generate
[   25.7s] isf_validate

Detected arch: x86_64
ISF generated: /home/analyst/cases/my-webserver-new_profile.isf.json
  Types: 12219  Symbols: 138234  Enums: 2110  Base types: 21
  Kernel: 5.15.0-173-generic
  Time: 29.32s

ISF document check: 34 of 35 Volatility 3 plugin contracts complete, 1 degraded, 0 broken, 0 n/a
  Checked against the profile only -- the dump was not read, so no verdict here is evidence a plugin will produce correct rows.
  DEGRADED  volatility3.LinuxKernelIntermedSymbols  type maple_tree: no definition
  Re-run with -v for the full per-item detail.

Ready to use with Volatility 3:
  vol -f my-webserver-new.lime -s /home/analyst/cases linux.pslist
  vol -f my-webserver-new.lime -s /home/analyst/cases linux.lsmod

If Vol3 shows errors or empty results, clear its symbol cache:
  rm -f ~/.cache/volatility3/identifier.cache
Also ensure no other ISF files with the same kernel exist under the -s directory.
```

The one degraded contract is expected here: `maple_tree` entered the kernel in 6.1,
so a 5.15 kernel has no definition to emit.

## Using the result with Volatility 3

Pass the directory holding the generated ISF file to Volatility 3 as its symbol
directory:

```bash
vol -f my-webserver-new.lime -s /home/analyst/cases linux.pslist
```

Volatility 3 caches which ISF file matches which kernel banner. If it reports errors
or returns empty results after you generate a new profile, clear that cache:

```bash
rm -f ~/.cache/volatility3/identifier.cache
```

Also make sure no other ISF file for the same kernel sits under the `-s` directory,
or Volatility 3 may pick the wrong one.

## What it needs from the dump

BTF and kallsyms both live in the kernel's `.rodata` section, so a dump that captured
kernel memory normally contains everything pakunoda needs. BTF is present on kernels
built with `CONFIG_DEBUG_INFO_BTF`, which covers mainstream distribution kernels from
roughly 5.2 onwards. When BTF is absent — older kernels, or a custom build without it
— pakunoda falls back to identifying the kernel by structure detection and selecting a
donor profile whose layout matches what the dump actually contains.

That path works out of the box and needs no setup. The wheel ships an 11,123-row
index of every donor ISF that exists in
[Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols),
covering x86-64 and x86-32, so a run that needs a donor downloads exactly the one
profile that matches — mean 1.9 MB — checks it against the size and hash the index
pinned, confirms it parses as an ISF, and only then keeps it. `--offline` keeps
selection but never reaches the network, naming the profile it would have fetched;
`--no-donor` skips the donor leg altogether and falls through to structural
recovery. [docs/PROFILE_CACHE.md](docs/PROFILE_CACHE.md) covers all of it: how
donor selection is graded and recorded in the output, how to refresh or pre-populate
the cache for an air-gapped machine, and how to register donors of your own. For
modern 64-bit kernels you can ignore it entirely.

Supported architectures are x86-64, ARM64, and x86-32 (i386/i686). On a PAE i386
kernel the page-table walk is declined rather than approximated, and is reported as a
capability gap. Dumps in raw, LiME, and ELF core formats are read directly.

## Library API

`pakunoda.extract_isf(path)` runs the whole pipeline and returns a `PipelineResult`.
Besides the ISF (`isf_json`) it carries `kaslr_shift` (the virtual KASLR slide),
`init_task` (`phys`, `va_to_pa_delta`, link-frame `va`) and `paging` — the kernel's
page-table root as a `PagingResult`. These three are reports only: the profile is the
same with or without them, and each is `None` when the run did not establish it.

For single questions against an image you open once, `pakunoda.probes` exposes the
pipeline's own steps as stable functions. Each takes an open dump and, where it
matters, an architecture name (`"x86_64"`, `"aarch64"`, `"x86_32"`) or definition:

```python
from pakunoda import probes

with probes.open_dump("image.lime") as dump:
    banner = probes.best_banner(dump)                    # or probes.scan_banners(dump)
    note = probes.scan_vmcoreinfo(dump, "x86_64")        # [] when the kernel wrote none
    init_task = probes.find_init_task(dump, "x86_64")    # swapper/0 sweep, no symbols needed
    paging = probes.find_page_table_root(dump, "x86_64", init_task)
    # PagingResult(pgd_phys=0x274610000, levels=5, va_bits=57, page_size=4096,
    #              source='vmcoreinfo:swapper_pg_dir', la57_source='vmcoreinfo', verified=True)
```

`scan_kallsyms` and `scan_btf` take an optional `deadline` and `banner_hints`.
`find_page_table_root` takes the root from a runtime-frame `symbols` table and/or a
vmcoreinfo note (scanning for one when given neither), and `verified` is true only
when a walk from it reproduced `init_task`'s known mapping — or, when no `init_task`
could be located, the root's own image address (a weaker, same-delta check). `la57_source` says where
the paging depth came from: the note's `pgtable_l5_enabled` (`"vmcoreinfo"`), an
explicit `va_bits` (`"caller"`), or — when the note does not say — a self-test that
walks the root at both 4 and 5 levels and keeps the one that verifies (`"self_test"`);
`"assumed"` means nothing settled it and the 4-level default was kept.

## Note on `--research`

`--research` enables prototype research algorithms (structural analysis, profile HMMs,
constellation-based reconstruction) that are part of the ongoing research behind the
tool. They are off by default and are **not** needed for normal extraction — the
default path is the one you want. Use `pakunoda extract <dump> --research-list` to see
what is available.

## Note on `--force-recovery`

`--force-recovery [TIERS]` runs the symbol-recovery tiers even when kallsyms already
answered everything they supply (bare flag: all of `synthesis`, `hardware`, `residue`,
`page-cache-map`, `ksymtab`, `tracepoints`, `proc-net`; or a comma-separated list).
They still only fill gaps, so kallsyms keeps every name it has. The `--json` output
gains `metadata.forced_recovery_crosscheck_provenance`, which lists per tier which
names agree with the emitted table, disagree, were answered only by that tier, or were
refused; each disagreement is also a warning. Expect extra full-dump scans.

## Further reading

For reproducing the results in the accompanying paper, see
[README_ARTIFACT.md](README_ARTIFACT.md).

The documentation site's source is in [docs/](docs/); preview it locally with
`zensical serve` (setup in [docs/_tools/README.md](docs/_tools/README.md)).

## Licence

Apache-2.0.
