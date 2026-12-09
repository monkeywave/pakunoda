# The donor profile cache

Most of the time nothing on this page needs doing. A `pip install pakunoda`
handles a dump without BTF with no setup at all: the wheel ships a catalogue of
every donor profile that exists upstream, and a run that needs one downloads
exactly that one and verifies it. Read the first two sections. The rest matters if
you are citing a donor-built profile in a report, preparing a machine that has no
network, or registering donors of your own.

## Do you need to do anything?

No, and there is nothing to install. If your dump is from a kernel built with
`CONFIG_DEBUG_INFO_BTF` — which is every mainstream **64-bit** distribution
kernel from roughly 5.2 onwards — pakunoda reconstructs the profile from the
kernel's own BTF and, when that BTF parses, never looks at a donor at all.
RHEL/CentOS 8 kernels from 4.18.0-193 also have BTF, because they backport the
option. If it is not, pakunoda first tries the kernel's [vmcoreinfo](reference/glossary.md#vmcoreinfo) note and layout
recovery from the image. When they do not complete the profile, it selects a donor
from your manifest. When the manifest has no row for the architecture, it uses the
index shipped inside the wheel. It fetches that profile if it is not cached,
checks it, and carries on. The next section covers that path in full.

A kernel has no BTF in the pre-BTF era (RHEL/CentOS 7, Debian 10 and older) and in
custom builds without the option — but also, and less obviously, in **the 32-bit
ports of current distributions**. The
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v5.2/source/lib/Kconfig.debug#L223)
option first appears in v5.2. Debian 12's i386 kernel 6.1 ships
`# CONFIG_DEBUG_INFO_BTF is not set` (explicitly unset, not merely absent, in that
kernel's config), so "modern
kernel" is not on its own a reason to skip this page. Where there is no BTF the
kernel embeds little type information. Its vmcoreinfo note and layout recovery
from the image can supply part of the layout. When they cannot complete it,
pakunoda borrows the layout from a *donor*: another kernel's already-built ISF.

For scale: the project's own evaluation corpus is 30 images — 29 Linux plus one
Windows negative control. 22 were reconstructed from the dump's own BTF and 4
needed a donor; 3 Linux images yielded no profile at all, and the Windows control
correctly declined. One of the 22 is not a clean success:
`ubuntu-22.04_6.1.128-pakunoda-nokallsyms` writes its ISF and still exits 3,
because Pakunoda's loadability check finds that Volatility 3 cannot load the
profile. That exit-code-beside-an-artifact combination is by design (see
[exit codes](usage/troubleshooting.md#exit-codes)), and it is counted above as
reconstructed rather than folded into the 3 that produced nothing. The counts come
from the ground-truth harness baseline of 2026-09-10 (schema 1.5.0, 30 rows;
`images[].run.profile_mode`: `reconstructed` = built from the dump's own metadata,
`selected` = a donor, `null` = no profile written, and `negative_control` flags the
Windows row). That baseline and the older 26-row schema-1.2.0
`harness_results.json` are local harness outputs under `experiments/`, which is
not part of the repository. The cache is a fallback for kernels without BTF, not a
requirement.

You can check which path a dump takes without building anything:

```bash
pakunoda probe -s btf my-dump.lime
```

There is no "BTF found" line to look for: a hit prints a `[btf]` row with an offset
and a confidence, and a miss prints `No artifacts found.` Without `-s btf` the
command runs all four scanners, which on a multi-gigabyte image is minutes rather
than seconds. If it reports a `[btf]` offset, the cache is irrelevant to that dump.

## The donor index that ships in the wheel

Pakunoda carries a catalogue of the donors that *exist*, which is a different
question from which donors sit on this machine. `profile_manifest.json` answers
the second one and can only ever answer it with donors somebody already
registered on this machine, so on a fresh install it answers "none". The catalogue answers the
first, which is what lets an operator holding an unknown image and an empty cache
get "the exact build is one download away" rather than "no donor".

The file is `src/pakunoda/vendor/donor_index.json.gz`: 725,520 bytes of gzipped
JSON holding 11,123 rows, built from
[Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols)
at ref `master`. (`master`, never `main` — the repository has no `main` branch,
and every URL built against one 404s.) Coverage is 9,870 x86_64 rows and 1,253
x86_32; by distribution, Ubuntu 6,888, Debian 2,822, AlmaLinux 800, RockyLinux
498 and KaliLinux 115. There is no ARM64 upstream at all, which is what the ARM64
section below exists for. Shipping the catalogue took the wheel from 971,123
bytes to 1,696,583.

The index is consulted **only** when your own `profile_manifest.json` holds no
row for the dump's architecture. A machine with a populated manifest selects
exactly as it did before: 25 real x86_64 targets sampled from the live 8,756-row
manifest chose the identical donor with the index enabled and disabled, and the
index was never opened. The trigger is "no architecture-compatible row", not
"manifest missing", because the case that matters has a perfectly good manifest —
that same 8,756-row one holds zero x86_32 rows.

On a cache miss the run downloads **one** profile, mean 1.9 MB. Three checks
stand between the bytes and the cache, cheapest first: the transfer must be the
length the index pinned, it must hash to the `blob_sha1` the index pinned, and it
must parse as an ISF. The parse is not redundant — it is the last defence against
an error page served with HTTP 200, which no status check catches.
Only then is the file moved into place, atomically. A fetch that fails any of
those falls through to the next candidate; nothing raises.

Fetched profiles land at `<cache>/isf_profiles/upstream/<upstream path>`,
mirroring the upstream tree rather than going flat beside the harvested donors.
That is not cosmetic. 400 upstream filenames are shared by two different builds
with different banners — the AlmaLinux and RockyLinux realtime variants, as in
`AlmaLinux/x86_64/5.14.0/X.json.xz` against
`AlmaLinux/x86_64/5.14.0/rt/X.json.xz`. Stored flat, one of the pair would sit
where the other was expected while `exact_banner`, the strongest tier there is,
reported full confidence. Fetching both halves of one such pair yields distinct
paths and distinct bytes.

The whole path has been measured end to end. Against
`debian-10_4.19.0-27-amd64.lime` with a completely empty cache directory, the
manifest is absent, the index supplies an `exact_banner` match, one 1.1 MB donor is
fetched, and a profile with 6,530 types and 101,196 symbols is written in 48.7
seconds. Volatility 3 2.28.2 then lists 62 processes from it, byte-identical to the
recorded reference down to every virtual offset.

`pakunoda donor list` prints both stores in one table. Its `SOURCE` column says
whether a row came from the manifest (`cache`) or the catalogue (`index`). Its
`ON DISK` column (`cached` in `--json`) says whether the row's file is on disk. It is read-only, and it is the
quickest way to answer "why did it pick that donor, or none".

`pakunoda donor sync` refreshes the catalogue. It reads upstream's
`banners/banners.json` and the recursive git tree, converts them with the same
code that produced the bundled copy, and writes
`<cache>/donor_index.json.gz`, which wins over the wheel's copy from then on:
the wheel's is frozen at release time and upstream gains kernels weekly. It
writes nothing else — in particular it never rewrites `profile_manifest.json`.

Two flags on `extract` limit this. `--no-donor` skips the donor
leg entirely — no index lookup, no cache probe, no selection — and still falls
through to structural recovery (which runs only with `--research`) and the
diagnosis, which is how you tell a donor's answer from a structural one. `--offline` keeps selection but never reaches the
network, naming the profile it would have fetched so you can retrieve it by hand.
Both are exposed to the Volatility 3 plugin front end as well.

## What a donor is, and what it costs you

A donor is a complete ISF for *some* kernel, picked because it is close to the one
in your dump — by banner at the strongest tier, by matching [modversions CRCs](reference/glossary.md#modversions-crc) when
the dump carries them, by version number further down.
Almost every donor in the cache was built by `dwarf2json`. The exceptions are a donor
converted from a Volatility 2 profile and an ISF you adopt with `donor add`. The end
of this page covers both.

Pakunoda then rewrites that donor against your image. The symbol table is replaced
with the names and addresses read out of your dump. They come from its kallsyms,
plus the gaps that the vmcoreinfo note and the `__ksymtab` and other table carves
fill. Donor-only
names are dropped, except where a gap-fill below adds them back. The *types* stay
the donor's. Your dump's real `linux_banner` is stamped in last, when the table
names it, so Volatility 3 will match the profile to the image.

Two wrinkles in that rewrite are worth knowing before you cite a donor-built
profile in a report:

- **Some addresses can still be the donor's.** On a kernel built
  `CONFIG_KALLSYMS_ALL=n`, kallsyms publishes function symbols but no data symbols,
  and the data symbols are exactly the ones Volatility needs to bootstrap. Pakunoda
  gap-fills up to five of them — `linux_banner`, `swapper_pg_dir`, `init_task`,
  `init_mm`, `init_files` — from the donor's own link addresses, each confirmed by
  reading the dump before it is adopted. Only names the live table did not supply
  are filled this way. Two more paths carry donor addresses. One is `pkmap_count` on
  x86_32, when the tier settles the PAE flavour. The other, on an `exact_banner`
  match, is every donor symbol that the live table lacks.
- **If the dump yields no symbols at all** (no kallsyms, no vmcoreinfo `SYMBOL()`
  entries, no carved exports), the replacement is skipped and the donor's
  addresses survive into the emitted ISF unchanged.

The trade-off is real and you should state it in any report: **a donor is a near
match, not the same build**, unless it matched at `exact_banner`. Struct layouts drift between builds. If the donor is
one ABI bump away from your kernel, most offsets are right and a few may not be.

Because of that, every donor-built ISF records where it came from. Look inside the
generated JSON at `metadata.producer.pakunoda.donor_profile`:

```bash
python3 -c "
import json,sys
d=json.load(open(sys.argv[1]))
print(json.dumps(d['metadata']['producer']['pakunoda']['donor_profile'],indent=2))
" my-dump_profile.isf.json
```

(On a profile reconstructed from BTF that key does not exist and the snippet raises
`KeyError` — which is itself the answer.)

You get the donor's `filename`, the `sha256` of the donor file **exactly as it sits
on disk** — the cache stores most profiles `lzma`-compressed, so for those this is the hash of
the `.json.xz`, not of the decoded JSON, which is what lets a reviewer re-fetch and
re-hash it — plus its `kernel_version`, its `arch`, the `matched_banner`, the
`selection_tier`, and a `source_url` naming where this run downloaded it from, null
when it did not. A `producer` key also appears when the donor carried a producer
block of its own, copied through verbatim.

That tier is the honest confidence signal:

| Tier | Meaning |
|---|---|
| `exact_banner` | The donor's banner is identical to the dump's, after both are normalised (ASCII-decoded, NULs stripped, trimmed). This is the only tier that proves the donor is the same build. |
| `exact_release` | Same release string (e.g. `3.10.0-1160.el7`), tolerating the architecture suffix (`…el7.x86_64` matches `…el7`). Banner unverified. |
| `crc_certified` | The donor's modversions CRC for `init_task`, and as many of ten other exported anchors as match, equals the dump's own from its `__kcrctab`. The structs those anchors cover are proven identical; the rest are only version-matched. |
| `nearest_build` | Scored match on version, distro, variant and ABI. Refused outright on an x86_32 dump — see below. |
| `closest_version` | Best-effort last resort: nearest version number. Only the architecture filter still applies. Refused outright on an x86_32 dump — see below. |
| `unknown` | No tier was recorded — an older run, or a caller that passed no sink. Carries no claim at all. |

The first four are the tiers of one selector. When the dump's `__kcrctab` gives
anchor CRCs, that selector tries `crc_certified` first and then the others in the
order above; without them it skips `crc_certified`.
`closest_version` is a separate best-effort pass that runs only after that selector
has come back empty.

Anything below `exact_banner` means the donor is not proven to be the same build.
Note that `matched_banner` is the *dump's* banner, not the donor's — only
`exact_banner` proves the two agree.

On an **x86_32** dump the two scored tiers are refused rather than used. PAE and
non-PAE ship as separate builds with different page-table geometry, Volatility
picks its 32-bit paging layer from what the profile says, and only `exact_banner`
and `exact_release` settle which of the two a donor describes — distributions put
the flavour in the release token, as Debian does with `4.19.0-12-686` beside
`4.19.0-12-686-pae`. (A `crc_certified` match on all eleven anchors also settles
it, but the shipped CRC index has no x86_32 rows.) Below `exact_release` the layer
could silently be the wrong one, so the donor is declined with a warning and the
run falls through to structural recovery. `--allow-unvalidated-profile` overrides the refusal and says
in the warning that the paging layer may be wrong.

## The three stores — do not confuse them

| Path | What it is |
|---|---|
| `~/.cache/volatility3/identifier.cache` | Volatility 3's own, not pakunoda's. It remembers which ISF file matched which kernel banner, and it is the one to delete when Vol3 reports errors or empty results after you generate a new profile. |
| `~/.cache/pakunoda/profile_manifest.json` | The **manifest**: the donors this machine *has*. One JSON file listing each one by banner, kernel version, distro and filename. Rows that `donor add` and `register-donor` write also carry `arch` and `isf_path`. These two commands write it. |
| `~/.cache/pakunoda/isf_profiles/` | The **payload**. The donor ISF files themselves: `.json.xz` as fetched from upstream, `.json` from `register-donor`, and the source file's own suffix from `donor add`. Flat for rows the manifest points at — see the flattening note in step 1 — with fetched profiles under `upstream/`. |
| `<wheel>/pakunoda/vendor/donor_index.json.gz`, then `~/.cache/pakunoda/donor_index.json.gz` | The **catalogue**: the donors that *exist* upstream, 11,123 rows naming files this machine may not have. The cache copy wins over the wheel's when it is present. |
| `experiments/ground_truth/isf_cache/` | Unrelated. The ground-truth harness's local run cache (the default `--cache-dir` of the developer script `dev/ground_truth_harness.py`): pakunoda's *own output* for each corpus image, gitignored and regenerable. It is not ground truth and not an oracle. Not something an end user needs or should build. |

Which command touches which matters. `donor sync` writes the catalogue and nothing
else. `donor fetch` writes the payload and nothing else. `donor add` and
`register-donor` write a manifest row and the payload file it points at. `donor
list` writes nothing at all. The `pakunoda` command line never writes Volatility's
`identifier.cache`. The Volatility 3 plugin's automagic does: it saves its profile
under Volatility's `symbols/pakunoda/` directory and asks Volatility to re-index that
cache.

## Putting the cache somewhere else

Set `PAKUNODA_CACHE_DIR` to the root you want. Every path under it moves together
— the variable names the *root*, not any one file:

```bash
export PAKUNODA_CACHE_DIR=/mnt/big/pakunoda
# manifest  -> /mnt/big/pakunoda/profile_manifest.json
# payload   -> /mnt/big/pakunoda/isf_profiles/
# catalogue -> /mnt/big/pakunoda/donor_index.json.gz
```

The catalogue there is the refreshed copy `donor sync` writes. The one inside the
wheel is part of the installation and does not move.

Unset, the root is exactly `~/.cache/pakunoda`, which is what every command in
this document assumes. A value of `~/elsewhere` is expanded even if your shell
did not expand it. An empty or whitespace-only value counts as unset and falls
back to the default, so `export PAKUNODA_CACHE_DIR=` is harmless rather than a
way to point the cache at your current directory. A *relative* value, on the
other hand, is honoured as written and stays relative to whatever directory the
process starts in — give an absolute path unless you mean that.

The root is read **once, the first time `pakunoda.profile_selector` is imported**,
and frozen into module constants: `CACHE_ROOT` and the three paths built from it. It is a property of the process's
environment, not a runtime setting: for a CLI run, set it in the shell or in the
environment you hand the process. (Importing the bare `pakunoda` package does not
pin it — that package defers its imports — so an in-process caller can still set
the variable after `import pakunoda`, as long as it does so before anything pulls
in `profile_selector`.)

The `pakunoda` CLI deliberately has no `--cache-dir` flag; the environment variable
is the only way to move the root. (`dev/ground_truth_harness.py` does have a
`--cache-dir`, but that names the harness's own run cache in the table above, not
this one.) `register-donor` and `donor add` can override the two paths individually
with `-o` and `--manifest`, and `--manifest` is accepted by every `donor`
subcommand that reads one. Symlinking `~/.cache/pakunoda` also works, and the path is not
resolved through the symlink, so logs and diagnostics keep reporting the root you
configured. The exception is the `isf_path` that `register-donor` and `donor add`
write into a row: it is fully resolved, so it names the symlink's target.

## Offline and air-gapped installs

A machine with no route to GitHub cannot fetch a donor, so the profile has to be
on disk before the run. The cheap way to put it there is `pakunoda donor fetch`.
Run it where there is a network, name the target the way you know it — `--for` a
memory image, `--banner` for the banner itself, or `--kernel` for a bare release
— and it selects through the pipeline's own selector, prints the tier it matched
at, and downloads that one profile:

```bash
pakunoda donor fetch --for my-dump.lime
pakunoda donor fetch --kernel 4.19.0-27-amd64 --arch x86_64
```

Copy `~/.cache/pakunoda` to the air-gapped machine afterwards and the extraction
finds its donor waiting. `donor fetch` uses neither the `crc_certified` tier nor
the `closest_version` pass, so on a dump with modversions CRCs the extraction can
still choose another donor. Selection goes through the selector and not some second
resolver deliberately: warming a file the pipeline then declines to use is worse
than warming nothing, because the cache looks prepared. `--offline` reports what
would have been fetched without downloading it, and nothing here writes
`profile_manifest.json` — a catalogue row is selectable without one.

### Building your own cache

A full local mirror is the heavyweight alternative, and worth it only if you
expect to work offline across many unrelated kernels.

The donors come from
[Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols),
a public collection of `dwarf2json`-built ISFs for thousands of distribution
kernels. The flattened payload is about **20 GB** for the x86-64 set (the shipped
catalogue lists 9,870 files), but step 1 clones *and then copies*, so budget
**roughly three times that in free space while it runs** and reclaim the difference
afterwards. This is entirely optional — nothing
else in pakunoda depends on it.

The commands below write to the default `~/.cache/pakunoda`. If you set
`PAKUNODA_CACHE_DIR`, substitute your root everywhere `~/.cache/pakunoda` appears —
that is exactly the 20 GB the variable exists to relocate. Note that the `dev/`
scripts on this page do **not** read `PAKUNODA_CACHE_DIR`; on a relocated cache
you must pass the path explicitly, as step 2 shows.

#### 1. Fetch the payload, and flatten it

```bash
# the clone target must not already exist
git clone --depth 1 \
  https://github.com/Abyss-W4tcher/volatility3-symbols.git \
  ~/.cache/pakunoda/volatility3-symbols

mkdir -p ~/.cache/pakunoda/isf_profiles
find ~/.cache/pakunoda/volatility3-symbols -name '*.json.xz' \
  -exec cp -n {} ~/.cache/pakunoda/isf_profiles/ \;
```

**The flattening step is not optional for a manifest built by step 2.** The upstream
repository stores profiles in a nested tree
(`Debian/amd64/2.6.32/5/Debian_2.6.32-5-amd64_….json.xz`). `harvest_profiles.py`
records that nested location in a field called `path`, and nothing in pakunoda reads
`path` when it goes to load a donor — it is used only to sniff the architecture.
Loading resolves a row's `isf_path` if it has one, and otherwise falls back to
`<cache root>/isf_profiles/<filename>`, bare filename, no subdirectories. Since
step 2 writes no `isf_path`, an unflattened clone means every load fails: the cache
will select a donor and then refuse it, which looks like a selection bug and is not
one.

Keep the clone until step 2 is done — the manifest is built by walking it, and
walking the *flattened* directory instead yields zero profiles and exit 1, because
the harvester needs the architecture to appear as its own path component. Once the
manifest is written you can delete the clone's working tree to get the space back.

#### 2. Build the manifest

```bash
cd /path/to/pakunoda        # the script path below is relative to the repo root
python3 dev/harvest_profiles.py \
  --repo-dir ~/.cache/pakunoda/volatility3-symbols \
  --arch-filter amd64 \
  --skip-verify
# on a relocated cache, add:
#   --output "$PAKUNODA_CACHE_DIR/profile_manifest.json"
```

This does no network I/O. It walks the directory you point it at, filters by
architecture, and writes `~/.cache/pakunoda/profile_manifest.json` — a hardcoded
default, hence the `--output` note above. Drop `--skip-verify` to have it decompress
five sampled profiles as a sanity check.

Two things to know:

- **It overwrites the manifest.** There is no read-modify-write and no backup:
  running it again with `--arch-filter i386` will replace the amd64 index rather
  than add to it. (A filter that matches nothing, such as `arm64` on the upstream
  collection, exits 1 and writes nothing.) Write each architecture to its own `--output` path if you intend
  to combine them.
- **It does not record banners.** The rows it writes have no banner field at all, and
  the `exact_banner` tier compares a stored banner against the dump's, so on such a
  manifest that tier can never fire. Selection still works through `crc_certified`
  (when the dump carries modversions CRCs), `exact_release`, `nearest_build` and
  `closest_version` — you simply lose the one tier that could
  have proven an exact build match. The reference cache used during development was
  built by an ad-hoc script that also recorded banners; that script is not in this
  repository, so a cache you build today runs at the tiers below `exact_banner`.
  `donor add` and `register-donor`, below, are the shipped commands that record a
  banner, and every row in the shipped catalogue is keyed on one.

#### 3. Check it

```bash
python3 - <<'EOF'
import json, os, pathlib
root = os.environ.get("PAKUNODA_CACHE_DIR", "").strip()
cache = pathlib.Path(root).expanduser() if root else pathlib.Path.home() / ".cache/pakunoda"
m = json.load(open(cache / "profile_manifest.json"))
profiles = m["profiles"]
isf = cache / "isf_profiles"

def resolves(p):
    # mirrors resolve_profile_isf_path: isf_path wins, relative to isf_profiles;
    # otherwise the bare filename under isf_profiles.
    raw = p.get("isf_path")
    if raw:
        q = pathlib.Path(raw).expanduser()
        return (q if q.is_absolute() else isf / q).exists()
    name = p.get("filename")
    return bool(name) and (isf / name).exists()

print(f"manifest entries: {len(profiles)}")
print(f"payload files resolvable: {sum(1 for p in profiles if resolves(p))}")
print(f"with banner (enables exact_banner tier): {sum(1 for p in profiles if p.get('banner'))}")
EOF
```

`payload files resolvable` should equal `manifest entries`. If it is zero or far
short, you skipped or botched the flattening in step 1. Equal counts do not prove
that each row has its own file. `cp -n` keeps one file per name, and 400 upstream
filenames are shared by two builds (see the index section above). Both rows of such
a pair then resolve to the same file, so one of them loads the other build's ISF.

To exercise the donor path end to end on a dump that *does* have BTF, force it:

```bash
pakunoda extract my-dump.lime --no-btf --no-layout-leg -o /tmp/donor-test.isf.json
```

`--no-btf` skips BTF scanning and runs the no-BTF legs. The vmcoreinfo and
layout-recovery legs run before profile selection and can complete the run, so
`--no-layout-leg` is there to reach the donor. It exists
for exactly this kind of testing, and for kernels without BTF. There is no flag that
names a donor file directly — selection always runs over the manifest, or over the
catalogue when the manifest has nothing for the architecture — so the way to force a
*particular* donor is to register it (see *Adding a donor of your own*). One
exception: when the dump carries modversions CRCs, the `crc_certified` tier can pick
a donor from the shipped CRC index before it. Expect a forced
donor on a BTF kernel to fail the structural validation gate fairly often;
`--allow-unvalidated-profile` keeps such a profile anyway, which is what you want
when the point is to exercise the path rather than to trust the result.

## ARM64 donors (advanced)

The upstream symbol collection is overwhelmingly x86-64 and has no ARM64 at all, so
building an ARM64 donor set means producing the ISFs yourself from Ubuntu debug
packages:

```bash
python3 dev/harvest_arm64_ddeb.py --dry-run
```

It downloads `linux-image-*-dbgsym` DDEBs from `ddebs.ubuntu.com` over plain HTTP
(public, anonymous, no credentials), extracts `vmlinux`, and runs `dwarf2json` over
it. The `dwarf2json` binary does **not** come from `PATH`: the script defaults to
`experiments/dumps/tools/dwarf2json-darwin-arm64`, a macOS-ARM64 build. That file is
not in the repository, so the default does not exist in a clone. Pass
`--dwarf2json-bin` and point it at a `dwarf2json` binary for your host. You also need `dpkg-deb`, or `ar` and `tar`, which is
the fallback path taken when `dpkg-deb` is absent. Real DDEBs run roughly 0.85–1.8 GB
each and grow with kernel version (measured: 5.4 → 851 MB, 5.15 → 1.03 GB,
6.8 → 1.77 GB), so start with `--dry-run` to see what a given filter selects before
committing the bandwidth. Every flag has a default, so `--dry-run` on its own is a
complete invocation, and it does not need a `dwarf2json` binary to exist.

## Adding a donor of your own

Two commands write a manifest row, and which one you want depends on what you are
holding. `pakunoda donor add` **adopts** a profile that is already a Volatility 3
ISF. `pakunoda register-donor` **converts** a Volatility 2 profile — `module.dwarf`
plus a `System.map` — into one and registers the result. Neither is needed for the
upstream corpus, which the catalogue already covers.

### Adopting a Volatility 3 ISF: `donor add`

A profile that is already an ISF needs no conversion, only a manifest row; without
one the file sits in the cache and nothing will ever select it. `donor add` copies
it into the cache and writes that row:

```bash
pakunoda donor add Ubuntu_5.15.0-173-generic_x86_64.json
pakunoda donor add ~/symbols/linux --arch x86_64
```

Identity is read out of the profile itself. Volatility stores `linux_banner`'s
bytes in that symbol's `constant_data`, and the kernel release and distro are then
read off that banner, so the no-argument form is the normal one. `--banner` and
`--dump` are there for a profile that carries none; a banner is never invented
from a filename, because `exact_banner` matches for equality and a banner one byte
away from the image's own is worse than no donor at all. `--arch` is inferred from
the profile's banner and, failing that, from its pointer width when that names an
architecture uniquely.

A directory argument imports every profile under it — `.json`, `.json.xz`,
`.json.gz`, `.json.bz2` — and one refusal does not abort the walk, unlike
`register-donor`, which fails fast on the single donor it was given. Each file
gets its own verdict and the command exits non-zero only when every one was
refused. `--dry-run` reads and validates without writing anything.

### Converting a Volatility 2 profile: `register-donor`

Pakunoda only ever *emits* a Volatility 3 ISF. A Volatility 2 profile is an **input**
here and nothing more — one more donor whose struct layouts get borrowed for a kernel
that has no BTF of its own.

Such a profile is a zip of exactly two files — `module.dwarf` (dwarfdump *text*) and
`boot/System.map-<release>`, and the two halves answer different questions: the dwarf
gives struct layouts, the map gives addresses. `dwarf2json`, which built every other
donor in the cache, can read the map but not `module.dwarf`, because it reads DWARF
*sections* out of an ELF file. So a V2 profile could never enter the cache no matter
how the harvest was run.
`pakunoda register-donor` converts the pair into a donor ISF and writes the manifest
row in the same step:

```bash
MAP=System.map-4.19.0-12-686

unzip -p PROFILE.zip \
  volatility/tools/linux/module.dwarf > module.dwarf
unzip -p PROFILE.zip \
  "boot/$MAP" > "$MAP"

pakunoda register-donor module.dwarf \
  --arch i386 \
  --system-map "$MAP" \
  --dump /path/to/the/image.raw
```

Unzip the map under its own name rather than to a bare `System.map`: the
`System.map-<release>` filename is the only place the donor states which kernel it
describes, so renaming it on the way out of the zip is what turns the build check
in the fourth bullet below into a warning
([`release_from_system_map_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L84)).

`--arch` is required. So, in effect, is one of `--dump` and `--banner`: with neither,
the command refuses with exit code 7, because a row with no banner cannot be matched
to an image. The rest is optional — `--kernel-version` (which must appear in the
banner) and `--distro` override what is
read from the banner, and `-o` and `--manifest` override the two cache paths
(`-o` otherwise defaults to `<cache>/isf_profiles/<Distro>_<release>_<arch>.json`,
dropping back to `<release>_<arch>.json` only when the banner names no distro this
corpus labels —
[`_donor_isf_out`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py#L1778)). The distro is in the name because
leaving it out was a silent overwrite: `4.19.0-12-686_x86_32.json` is one file for
a Debian donor and an Ubuntu one, so registering the second replaced the first's
bytes while the manifest went on describing the first.

Unlike `harvest_profiles.py`, this **appends** — it reads the manifest, dedups on
the triple of `isf_path`, normalised banner and `kernel_version` so a re-run is a
no-op, writes atomically via a same-directory temp file, and keeps one `.bak` of
the previous manifest. The key was the ISF's filename alone until the live
8,756-row manifest disproved it 268 times over: the harvest files a distro's stock
kernel and its `+rt` realtime variant under one filename, so first-wins was
silently discarding the realtime kernel of every such pair
([`_row_identity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L244),
used by
[`append_donor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L281)).
It also honours `PAKUNODA_CACHE_DIR`, which `dev/harvest_profiles.py` and
`dev/merge_arm64_manifest.py` do not; on a fresh cache directory it creates the
manifest rather than refusing.

Four things decide whether the row is usable:

- **Pass `--system-map`.** Without it the donor carries struct layouts and *zero*
  symbols, so the emitted profile has no `linux_banner` for
  `volatility3.automagic.LinuxStacker` and no `init_task` for `pslist` — and
  Volatility will refuse it unless the dump's own metadata happens to supply both.
  Measured on the 4.19 x86_32 donor, the map is the difference between a refused
  profile and 173 `linux.pslist.PsList` rows. The dump's own kallsyms supplies the
  function symbols either way — what it does not supply on that kernel is the data
  symbols, which is what the map is for. The command warns on stderr when you omit
  it.
- **Prefer `--dump` over `--banner`.** Unlike `donor add`, this command cannot read
  a banner out of what it is given: `module.dwarf` carries struct layouts and the
  `System.map` carries addresses, and neither states a banner. What you pass here
  is therefore the only thing that lets the `exact_banner` tier fire on the
  resulting row (see the note under step 2). That
  tier compares normalised banners for *equality*, so a
  banner typed from a changelog is worse than none. Reading it from the image picks
  the real `linux_banner` out of the several copies of the same version string an
  image can carry: the scanner ranks the copy terminated `\n\x00` above otherwise
  equal copies. Note the precedence runs the other way from the preference:
  if you pass both, the literal `--banner` wins and the image is never read.
- **The `arch` is declared, not sniffed.** `profile_selector._profile_arch` reads
  the row's `arch` field first and otherwise matches whole `/`-delimited path
  components; filenames are never scanned. A row with neither a declared `arch` nor
  an architecture path component resolves to `None`, and an *unknown* profile architecture makes the compatibility gate
  permissive — a 4-byte-pointer donor gets offered to an x86_64 dump. (A declared
  but unmodelled architecture is the opposite: it fails closed.) The command always
  writes the canonical spelling (`i386` in, `x86_32` out).
- **Keep the map named `System.map-<release>`.** That filename is the donor's only
  identity channel. `recovery.system_map` parses address, type letter and name and
  nothing else, so a map's *contents* name no build, and every other input this
  command takes — banner, release, distro — describes the *image*. When the
  filename does carry a release and it disagrees with the row's `kernel_version`,
  the registration is refused with exit code 7 and nothing is written, on the
  grounds that the row would otherwise become a tier-0 `exact_banner` match for a
  kernel the donor does not describe
  ([`_require_consistent_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L222)).
  When the filename
  carries no release — a map unzipped to a bare `System.map`, or named
  `System.map-old` — the check is skipped,
  [`_donor_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py#L1802)
  warns on stderr, and the donor registers with its identity unverified. Renaming the map
  therefore disables the check rather than tripping it. To register a donor that
  genuinely describes another build, give it its own identity instead of the
  image's: pass `--banner` with that kernel's banner and `--kernel-version`, and
  leave `--dump` off.

An appended row lands at the end of `profiles`, so it is outside
`subsets.tiny` and `subsets.medium`. A harvest re-run does not add it to them: it
rewrites the manifest from the walked tree and drops every registered row. Those two
are curated strided samples of the original corpus, and re-drawing them here would
silently change what every subset-driven benchmark measures. `subsets.full` *is*
re-extended, so nothing that iterates the whole corpus misses the new donor.

`--dry-run` converts and validates without writing either file, which is the cheap
way to find out whether a `module.dwarf` defines every type class Volatility 3 binds
unconditionally. It refuses with exit code 7 when it does not, naming the ones that
are missing. That set is derived from the plugin contracts for the supported
Volatility builds rather than hardcoded, so it grows: do not memorise a count.

## Known limitations

**`experiments/profiles/arm64/manifest.json` is not portable — do not merge it.**
That file is not in the repository (`experiments/` is untracked). A copy holds 168
ARM64 entries, but every one carries an
absolute `isf_path` under one developer's home directory, and the `.json.xz` donors it
points at are gitignored and therefore absent from any clone. On any other machine
every one of those 168 entries is dangling. `dev/merge_arm64_manifest.py`
does check for existence and skips dangling entries, so the merge is not dangerous —
for that file it simply adds nothing. On a fresh clone its default `--source` does
not exist, so it exits 1.

**An unloadable donor falls through to the next-best one, five deep.** If selection
picks a profile and the file behind it is missing or corrupt, pakunoda re-selects
over the remaining candidates and tries the next-best, up to five donors in one
run (`MAX_DONOR_LOAD_ATTEMPTS`). Only a *load* failure retries: a donor the
structural probe refuses still ends the leg, because that refusal is a verdict
about the dump rather than about the file. When every donor tried was unreadable
you get a warning that counts and names them — deliberately worded so it cannot be
read as "no donor exists for this kernel", which is a different diagnosis with a
different fix. Hitting the five-donor bound is itself reported. Step 3 above is
still worth running: a cache with a complete manifest and an incomplete payload
now degrades donor quality rather than declining outright, and only the warnings
say so.

**Corrupt-but-present BTF still reaches the cache.** The donor path is entered when
*no BTF blob is located at all* or when you pass `--no-btf`. It is also entered when
blobs are found but none parse: pakunoda then tries the research-only Mode C and
WS8, then the same no-BTF legs, donor included
([`_types_without_parsed_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L651)).
It reports a BTF parse failure only when all of them fail.

**The catalogue does not cover 32-bit as well as its row count suggests.**
Upstream's i386 half is Ubuntu-only across kernel lines 3.13 to 5.4, with no
Debian i386 at all, no 2.6.x and no 4.19.x. Every x86_32 image in this project's
own corpus therefore falls outside it, reaches only the last-resort tier, and is
correctly refused by the flavour guard described above. On 32-bit, in other words,
1,253 catalogue rows is a number about Ubuntu rather than about coverage, and a
donor you register yourself is still often the only answer.

**`source_url` records whether this run downloaded the donor.** Under
`metadata.producer.pakunoda.donor_profile`, a URL there means this run fetched the
file and names where from; a null means the file was already in the cache when the
run started. The key is written either way, so the null is an answer rather than a
missing value, and it is a statement about this copy rather than about the donor's
origin. The `sha256` beside it still hashes the file exactly as it sits on disk,
downloaded or not.
