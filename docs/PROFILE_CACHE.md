# The donor profile cache

Most of the time nothing on this page needs doing. A `pip install pakunoda`
handles a dump without [BTF](reference/glossary.md#btf) with no setup at all. The
wheel ships a catalogue of every [donor](reference/glossary.md#donor) profile that
exists upstream. A run that needs one downloads exactly that one and verifies it.
Read the first two sections. The rest matters if you cite a donor-built profile in
a report, prepare a machine with no network, or register your own donors.

## Do you need to do anything?

No, and there is nothing to install. If your dump is from a kernel built with
`CONFIG_DEBUG_INFO_BTF`, Pakunoda reconstructs the profile from the kernel's own
BTF. When that BTF parses, Pakunoda never looks at a donor at all. The project's
ground-truth measurements find BTF in 24 of 32 kernels, including every **x86_64**
kernel from 5.4 on (`btf_section_size` in `docs/_tools/measurements.json`).
RHEL/CentOS 8 kernels from 4.18.0-193 also have BTF, because they backport the
option
([`_EARLIEST_BTF_CAPABLE_RELEASE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L59-L63)).

If the kernel has no BTF, Pakunoda first tries the kernel's
[vmcoreinfo](reference/glossary.md#vmcoreinfo) note and layout recovery from the
image. When they do not complete the profile, Pakunoda selects a donor from your
[manifest](reference/glossary.md#profile-manifest). When the manifest has no row for
the architecture, it uses the catalogue shipped inside the wheel. It fetches that
profile if it is not cached, checks it, and continues. The next section covers that
path in full.

A kernel has no BTF in the pre-BTF era (RHEL/CentOS 7, Debian 10 and older) and in
custom builds without the option. Less obviously, **the 32-bit ports of current
distributions** also lack it. The
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v5.2/source/lib/Kconfig.debug#L223)
option first appears in v5.2. Debian 12's i386 kernel 6.1 ships
`# CONFIG_DEBUG_INFO_BTF is not set` (explicitly unset, not merely absent, in that
kernel's config). No [x86_32](reference/glossary.md#x86-32) kernel in the
measurements above carries BTF. So "modern kernel" is not on its own a reason to
skip this page.

Where there is no BTF the kernel embeds little type information. Its vmcoreinfo
note and layout recovery from the image can supply part of the layout. When they
cannot complete it, Pakunoda borrows the layout from a *donor*: another kernel's
already-built [ISF](reference/glossary.md#isf).

For scale: the project's own evaluation corpus is 30 images — 29 Linux plus one
Windows negative control. Pakunoda reconstructed 22 from the dump's own BTF, and 4
needed a donor. Three Linux images yielded no profile at all, and the Windows
control correctly [declined](reference/glossary.md#decline-refusal).

One of the 22 is not a clean success.
`ubuntu-22.04_6.1.128-pakunoda-nokallsyms` writes its ISF and still exits 3,
because Pakunoda's loadability check finds that Volatility 3 cannot load it. That
exit-code-beside-an-artifact combination is by design (see
[exit codes](usage/troubleshooting.md#exit-codes)). The count above therefore
includes it as reconstructed, not among the 3 that produced nothing.

The counts come from the ground-truth harness baseline of 2026-09-10 (schema
1.5.0, 30 rows). Its `images[].run.profile_mode` field is `reconstructed` for a
profile built from the dump's own metadata, `selected` for a donor and `null` for
no profile. A `negative_control` field flags the Windows row. That baseline and the
older 26-row schema-1.2.0 `harness_results.json` are local harness outputs under
`experiments/`, which is not part of the repository. The cache is a fallback for
kernels without BTF, not a requirement.

You can check which path a dump takes without building anything:

```bash
pakunoda probe -s btf my-dump.lime
```

There is no "BTF found" line to look for. A hit prints a `[btf]` row with an offset
and a confidence. A miss prints `No artifacts found.` Without `-s btf` the
command runs all four scanners, which on a multi-gigabyte image is minutes rather
than seconds. If it reports a `[btf]` offset, the cache is irrelevant to that dump.

## The donor index that ships in the wheel

Pakunoda carries a catalogue of the donors that *exist*, which is a different
question from which donors sit on this machine. `profile_manifest.json` answers
the second one, and only with donors that somebody already registered on this
machine. On a fresh install it answers "none". The catalogue answers the first. It
lets an operator with an unknown image and an empty cache get "the exact build is
one download away" rather than "no donor".

The file is `src/pakunoda/vendor/donor_index.json.gz`: 725,520 bytes of gzipped
JSON holding 11,123 rows, built from
[Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols)
at ref `master`. (`master`, never `main` — the repository has no `main` branch,
and every URL built against one 404s.) Coverage is 9,870 x86_64 rows and 1,253
x86_32; by distribution, Ubuntu 6,888, Debian 2,822, AlmaLinux 800, RockyLinux
498 and KaliLinux 115. There is no ARM64 upstream at all, which is what the ARM64
section below exists for. Shipping the catalogue took the wheel from 971,123
bytes to 1,696,583.

Pakunoda reads the catalogue **only** when your own `profile_manifest.json` holds
no row for the dump's architecture. A machine with a populated manifest selects
exactly as it did before. In a sample of 25 real x86_64 targets from the live
8,756-row manifest, each chose the identical donor with the catalogue enabled and
disabled. No run opened the catalogue. The trigger is "no architecture-compatible
row", not "manifest missing", because the case that matters has a perfectly good
manifest. That same 8,756-row manifest holds zero x86_32 rows.

On a cache miss the run downloads **one** profile, mean 1.95 MB. Three checks
stand between the bytes and the cache, cheapest first. The transfer must have the
length that the catalogue pinned. It must hash to the `blob_sha1` that the
catalogue pinned, and it must parse as an ISF.

The parse is not redundant — it is the last defence against an error page served
with HTTP 200, which no status check catches. Only then does the fetch move the file
into place, atomically. A fetch that fails any of those falls through to the next
candidate; nothing raises.

Fetched profiles land at `<cache>/isf_profiles/upstream/<upstream path>`,
mirroring the upstream tree rather than going flat beside the harvested donors.
That is not cosmetic. 400 upstream filenames each name two different builds with
different [banners](reference/glossary.md#banner-linux-banner): the AlmaLinux and
RockyLinux realtime variants, as in
`AlmaLinux/x86_64/5.14.0/X.json.xz` against
`AlmaLinux/x86_64/5.14.0/rt/X.json.xz`. Stored flat, one of the pair would sit
where the other was expected while `exact_banner`, the strongest tier there is,
reported full confidence. Fetching both halves of one such pair yields distinct
paths and distinct bytes.

The project measured the whole path end to end. Against
`debian-10_4.19.0-27-amd64.lime` with a completely empty cache directory, the
manifest is absent and the catalogue supplies an `exact_banner` match. The run
fetches one 1.1 MB donor and writes a profile with 6,530 types and 101,196 symbols
in 48.7 seconds. Volatility 3 2.28.2 then lists 62 processes from it, byte-identical
to the recorded reference down to every virtual offset.

`pakunoda donor list` prints both stores in one table. Its `SOURCE` column says
whether a row came from the manifest (`cache`) or the catalogue (`index`). Its
`ON DISK` column (`cached` in `--json`) says whether the row's file is on disk. It is read-only, and it is the
quickest way to answer "why did it pick that donor, or none".

`pakunoda donor sync` refreshes the catalogue. It reads upstream's
`banners/banners.json` and the recursive git tree. It converts them with the same
code that produced the bundled copy and writes `<cache>/donor_index.json.gz`. From
then on that file wins over the wheel's copy, because the wheel's copy is frozen at
release time and upstream gains kernels weekly. It writes nothing else — in
particular it never rewrites `profile_manifest.json`.

Two flags on `extract` limit this. `--no-donor` skips the donor leg entirely: no
catalogue lookup, no cache probe, no selection. The run still falls through to
structural recovery, which runs only with `--research`, and to the diagnosis. That
is how you tell a donor's answer from a structural one. `--offline` keeps selection
but never reaches the network, naming the profile it would have fetched so you can
retrieve it by hand. Both are exposed to the Volatility 3 plugin front end as well.

## What a donor is, and what it costs you

A donor is a complete ISF for *some* kernel, picked because it is close to the one
in your dump. Selection picks it by banner at the strongest tier, by
[modversions CRCs](reference/glossary.md#modversions-crc) when the dump carries
them, and by version number further down. `dwarf2json` built almost every donor in
the cache. The exceptions are a donor converted from a Volatility 2 profile and an
ISF you adopt with `donor add`. The end of this page covers both.

Pakunoda then rewrites that donor against your image. Pakunoda replaces the symbol
table with the names and addresses read out of your dump. They come from its
[kallsyms](reference/glossary.md#kallsyms), plus the gaps that the vmcoreinfo note
and the [`__ksymtab`](reference/glossary.md#ksymtab) and other table carves fill.
Pakunoda drops donor-only names, except where a gap-fill below adds them back. The
*types* stay the donor's. Pakunoda stamps your dump's real `linux_banner` in last,
when the table names it, so Volatility 3 matches the profile to the image.

Two details of that rewrite matter when you cite a donor-built profile in a report:

- **Some addresses can still be the donor's.** On a kernel built
  [`CONFIG_KALLSYMS_ALL=n`](reference/glossary.md#kallsyms-all), kallsyms publishes
  function symbols but no data symbols, and the data symbols are exactly the ones
  Volatility needs to bootstrap. Pakunoda gap-fills up to five of them from the
  donor's own link addresses: `linux_banner`, `swapper_pg_dir`,
  [`init_task`](reference/glossary.md#init-task), `init_mm` and `init_files`. It
  confirms each one by reading the dump before it adopts it, and it fills only names
  that the live table did not supply.

    Two more paths carry donor addresses. One is `pkmap_count` on x86_32, when the
    tier settles the [build flavour](reference/glossary.md#build-flavour),
    [PAE](reference/glossary.md#pae) or non-PAE. The other, on an `exact_banner`
    match, is every donor symbol that the live table lacks.

- **If the dump yields no symbols at all** (no kallsyms, no vmcoreinfo `SYMBOL()`
  entries, no carved exports), Pakunoda skips the replacement. The donor's addresses
  then survive into the emitted ISF unchanged.

The trade-off is real. State it in any report: **a donor is a near match, not the
same build**, unless it matched at `exact_banner`. Struct layouts drift between
builds. If the donor is one ABI number away from your kernel, most offsets are right
and a few can be wrong.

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

You get the donor's `filename` and the `sha256` of the donor file **exactly as it
sits on disk**. The cache stores most profiles `lzma`-compressed, so for those this
is the hash of the `.json.xz`, not of the decoded JSON. That is what lets a reviewer
re-fetch and re-hash it. You also get its `kernel_version`, its `arch`, the
`matched_banner` and the `selection_tier`. A `source_url` names where this run
downloaded the file from, and it is null when the run did not download it. A
`producer` key also appears when the donor carried a producer block of its own,
copied through verbatim.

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
names no donor.

Anything below `exact_banner` means the donor is not proven to be the same build.
Note that `matched_banner` is the *dump's* banner, not the donor's — only
`exact_banner` proves the two agree.

On an **x86_32** dump the [flavour gate](no-btf/donor-ladder.md#gate-flavour)
refuses a donor from `nearest_build` or `closest_version` rather than using it. PAE and non-PAE ship
as separate builds with different page-table geometry. Volatility picks its 32-bit
paging layer from what the profile says. Only `exact_banner` and `exact_release`
settle which of the two a donor describes. Distributions put the flavour in the
release token, as Debian does with `4.19.0-12-686` beside `4.19.0-12-686-pae`. (A
`crc_certified` match on every anchor the dump carried also settles it, but the
shipped CRC index has no x86_32 rows.)

When the tier does not settle the flavour, the layer could silently be the wrong
one. So the flavour gate
declines the donor with a warning, and the run falls through to structural recovery,
which runs only with `--research`. `--allow-unvalidated-profile` overrides the
refusal, and the warning then says *"the paging layer may be the wrong one."*

## The three stores — do not confuse them

| Path | What it is |
|---|---|
| `~/.cache/volatility3/identifier.cache` | Volatility 3's own, not Pakunoda's. It remembers which ISF file matched which kernel banner. Delete it when Volatility 3 reports errors or empty results after you generate a new profile. |
| `~/.cache/pakunoda/profile_manifest.json` | The **manifest**: the donors this machine *has*. One JSON file listing each one by banner, kernel version, distro and filename. Rows that `donor add` and `register-donor` write also carry `arch` and `isf_path`. These two commands write it. |
| `~/.cache/pakunoda/isf_profiles/` | The **payload**. The donor ISF files themselves: `.json.xz` as fetched from upstream, `.json` from `register-donor`, and the source file's own suffix from `donor add`. Flat for rows the manifest points at — see the flattening note in step 1 — with fetched profiles under `upstream/`. |
| `<wheel>/pakunoda/vendor/donor_index.json.gz`, then `~/.cache/pakunoda/donor_index.json.gz` | The **catalogue**: the donors that *exist* upstream, 11,123 rows, whether or not this machine has the files. The cache copy wins over the wheel's when it is present. |
| `experiments/ground_truth/isf_cache/` | Unrelated. The ground-truth harness's local run cache (the default `--cache-dir` of the developer script `dev/ground_truth_harness.py`): Pakunoda's *own output* for each corpus image, gitignored and regenerable. It is not ground truth and not an oracle. An end user does not need to build it. |

Which command touches which matters. `donor sync` writes the catalogue and nothing
else. `donor fetch` writes the payload and nothing else. `donor add` and
`register-donor` write a manifest row and the payload file it points at. `donor
list` writes nothing at all.

The `pakunoda` command line never writes Volatility's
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
this document assumes. Pakunoda expands a value of `~/elsewhere` even if your shell
did not. An empty or whitespace-only value counts as unset and falls back to the
default. So `export PAKUNODA_CACHE_DIR=` is harmless; it does not point the cache at
your current directory. Pakunoda uses a *relative* value as written, so it stays
relative to the directory where the process starts. Give an absolute path unless you
mean that.

Pakunoda reads the root **once, the first time `pakunoda.profile_selector` is
imported**, and freezes it into module constants: `CACHE_ROOT` and the three paths
built from it. It is a property of the process's environment, not a runtime
setting. For a CLI run, set it in the shell or in the environment you give the
process. (Importing the bare `pakunoda` package does not pin it, because that
package defers its imports. An in-process caller can still set the variable after
`import pakunoda`, as long as it does so before anything imports
`profile_selector`.)

The `pakunoda` CLI deliberately has no `--cache-dir` flag; the environment variable
is the only way to move the root. (`dev/ground_truth_harness.py` does have a
`--cache-dir`, but that names the harness's own run cache in the table above, not
this one.) `register-donor` and `donor add` can override the two paths individually
with `-o` and `--manifest`, and `--manifest` is accepted by every `donor`
subcommand that reads one. Symlinking `~/.cache/pakunoda` also works. Pakunoda does
not resolve the path through the symlink, so logs and diagnostics keep reporting the
root you configured. The exception is the `isf_path` that `register-donor` and `donor add`
write into a row: it is fully resolved, so it names the symlink's target.

## Offline and air-gapped installs

A machine with no route to GitHub cannot fetch a donor, so the profile has to be
on disk before the run. The cheap way to put it there is `pakunoda donor fetch`.
Run it where there is a network. Name the target by what you have: `--for` a memory
image, `--banner` a banner, or `--kernel` a bare release. The command selects
through the pipeline's own selector, prints the tier it matched at, and downloads
that one profile:

```bash
pakunoda donor fetch --for my-dump.lime
pakunoda donor fetch --kernel 4.19.0-27-amd64 --arch x86_64
```

Copy `~/.cache/pakunoda` to the air-gapped machine afterwards and the extraction
finds its donor waiting. `donor fetch` uses neither the `crc_certified` tier nor
the `closest_version` pass, so on a dump with modversions CRCs the extraction can
still choose another donor. Selection goes through the selector, not some second
resolver, on purpose. Warming a file that the pipeline then declines to use is worse
than warming nothing, because the cache looks prepared. `--offline` reports what
would have been fetched without downloading it, and nothing here writes
`profile_manifest.json` — a catalogue row is selectable without one.

### Building your own cache

A full local mirror is the heavyweight alternative, and worth it only if you
expect to work offline across many unrelated kernels.

The donors come from
[Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols),
a public collection of `dwarf2json`-built ISFs for thousands of distribution
kernels. The flattened payload is about **20 GB** for the x86_64 set (the shipped
catalogue lists 9,870 files). Step 1 clones *and then copies*, so budget **roughly
three times that in free space while it runs**. Reclaim the difference afterwards.
This is entirely optional — nothing else in Pakunoda depends on it.

The commands below write to the default `~/.cache/pakunoda`. If you set
`PAKUNODA_CACHE_DIR`, substitute your root everywhere `~/.cache/pakunoda` appears.
That is exactly the 20 GB the variable exists to relocate. The `dev/` scripts on
this page do **not** read `PAKUNODA_CACHE_DIR`. On a relocated cache, pass the path
explicitly, as step 2 shows.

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
records that nested location in a field called `path`. Nothing in Pakunoda reads
`path` when it loads a donor; Pakunoda uses it only to sniff the architecture.

Loading resolves a row's `isf_path` if it has one, and otherwise falls back to
`<cache root>/isf_profiles/<filename>`, bare filename, no subdirectories. Since
step 2 writes no `isf_path`, an unflattened clone means every load fails. Pakunoda
then selects a donor and refuses it. That looks like a selection bug, but it is not
one.

Keep the clone until step 2 is done. Step 2 builds the manifest by walking the
clone. Walking the *flattened* directory instead yields zero profiles and exit 1,
because the harvester needs the architecture as its own path component. Once step 2
has written the manifest, you can delete the clone's working tree to free the space.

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
  running it again with `--arch-filter i386` replaces the amd64 manifest rather
  than adding to it. (A filter that matches nothing, such as `arm64` on the upstream
  collection, exits 1 and writes nothing.) Write each architecture to its own `--output` path if you intend
  to combine them.
- **It does not record banners.** Its rows have no banner field, so the
  `exact_banner` tier, which compares a stored banner against the dump's, never
  fires on such a manifest. Selection still works through `crc_certified` (when the
  dump carries modversions CRCs), `exact_release`, `nearest_build` and
  `closest_version`. You lose only the one tier that could have proven an exact
  build match.

    An ad-hoc script built the reference cache used during development, and it also
    recorded banners. That script is not in this repository, so a cache you build
    today runs at the tiers below `exact_banner`. `donor add` and `register-donor`,
    below, are the shipped commands that record a banner, and every row in the
    shipped catalogue is keyed on one.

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

In a correct cache, `payload files resolvable` equals `manifest entries`. If it is
zero or far short, you skipped the flattening in step 1 or it failed. Equal counts do
not prove that each row has its own file. `cp -n` keeps one file per name, and 400
upstream filenames each name two builds (see the donor index section above). Both
rows of such a pair then resolve to the same file, so one of them loads the other
build's ISF.

To exercise the donor path end to end on a dump that *does* have BTF, force it:

```bash
pakunoda extract my-dump.lime --no-btf --no-layout-leg -o /tmp/donor-test.isf.json
```

`--no-btf` skips BTF scanning and runs the no-BTF legs. The vmcoreinfo and
layout-recovery legs run before profile selection and can complete the run.
`--no-layout-leg` removes the layout leg. No flag removes the vmcoreinfo leg, so a note
that declares the `task_struct` layout can still complete the run first
([`_try_vmcoreinfo_types`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo_leg.py#L36)). `--no-btf` exists for exactly this
kind of testing, and for kernels without BTF.

No flag names a donor file directly. Selection runs over the manifest, or over the
catalogue when the manifest has nothing for the architecture. To force a
*particular* donor, register it (see *Adding a donor of your own*). One exception:
when the dump carries modversions CRCs, the `crc_certified` tier can pick a donor
from the shipped CRC index before the registered one.

Expect a forced donor on a BTF kernel to fail the
[`init_task` probe](no-btf/donor-ladder.md#gate-init-task-probe) fairly often.
`--allow-unvalidated-profile` keeps such a profile anyway. Use it when the point is
to exercise the path, not to trust the result.

## ARM64 donors (advanced)

The upstream symbol collection is overwhelmingly x86_64 and has no ARM64 at all. To
build an ARM64 donor set, produce the ISFs yourself from Ubuntu debug packages:

```bash
python3 dev/harvest_arm64_ddeb.py --dry-run
```

It downloads `linux-image-*-dbgsym` DDEBs from `ddebs.ubuntu.com` over plain HTTP
(public, anonymous, no credentials), extracts `vmlinux`, and runs `dwarf2json` over
it. The `dwarf2json` binary does **not** come from `PATH`: the script defaults to
`experiments/dumps/tools/dwarf2json-darwin-arm64`, a macOS-ARM64 build. That file is
not in the repository, so the default does not exist in a clone. Pass
`--dwarf2json-bin` with the path of a `dwarf2json` binary for your host. You also
need `dpkg-deb`, or `ar` and `tar`, which is the fallback path taken when `dpkg-deb`
is absent.

Real DDEBs run roughly 0.85–1.8 GB each and grow with kernel version (measured:
5.4 → 851 MB, 5.15 → 1.03 GB, 6.8 → 1.77 GB). Start with `--dry-run` to see what a
given filter selects before you download anything. Every flag has a default, so
`--dry-run` on its own is a complete invocation, and it does not need a `dwarf2json`
binary to exist.

## Adding a donor of your own

Two commands write a manifest row, and which one you want depends on what you
have. `pakunoda donor add` **adopts** a profile that is already a Volatility 3
ISF. `pakunoda register-donor` **converts** a Volatility 2 profile — `module.dwarf`
plus a `System.map` — into one and registers the result. Neither is needed for the
upstream corpus, which the catalogue already covers.

### Adopting a Volatility 3 ISF: `donor add`

A profile that is already an ISF needs no conversion, only a manifest row. Without
one, the file sits in the cache and nothing ever selects it. `donor add` copies it
into the cache and writes that row:

```bash
pakunoda donor add Ubuntu_5.15.0-173-generic_x86_64.json
pakunoda donor add ~/symbols/linux --arch x86_64
```

`donor add` reads the identity out of the profile itself. Volatility stores
`linux_banner`'s bytes in that symbol's `constant_data`. `donor add` reads the kernel
release and distro off that banner, so the no-argument form is the normal one.

`--banner` and `--dump` are there for a profile that carries none. `donor add`
never invents a banner from a filename, because `exact_banner` matches for equality.
A banner one byte away from the image's own is worse than no donor at all.
`donor add` infers `--arch` from the profile's banner and, failing that, from its
pointer width when that names an architecture uniquely.

A directory argument imports every profile under it: `.json`, `.json.xz`,
`.json.gz` and `.json.bz2`. One refusal does not abort the walk, unlike
`register-donor`, which fails fast on the single donor it was given. Each file
gets its own verdict and the command exits non-zero only when every one was
refused. `--dry-run` reads and validates without writing anything.

### Converting a Volatility 2 profile: `register-donor`

Pakunoda only ever *emits* a Volatility 3 ISF. A Volatility 2 profile is an **input**
here and nothing more. It is one more donor, whose struct layouts Pakunoda borrows
for a kernel that has no BTF of its own.

Such a profile is a zip of exactly two files: `module.dwarf` (dwarfdump *text*) and
`boot/System.map-<release>`. The two halves answer different questions: the dwarf
gives struct layouts, the map gives addresses. `dwarf2json` built almost every other
donor in the cache. It can read the map but not `module.dwarf`, because it reads DWARF
*sections* out of an ELF file. So a Volatility 2 profile could never enter the cache
no matter how the harvest was run.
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

Unzip the map under its own name, not to a bare `System.map`. The
`System.map-<release>` filename is the only place where the donor states which
kernel it describes. Renaming it on the way out of the zip turns the build check in
the fourth bullet below into a warning
([`release_from_system_map_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L84)).

`--arch` is required. So, in effect, is one of `--dump` and `--banner`. With
neither, the command refuses with exit code 7, because a row with no banner can never
match at `exact_banner`
([`_donor_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py#L1732)).

The rest is optional. `--kernel-version` (which must appear in the banner) and
`--distro` override what the command reads from the banner. `-o` and `--manifest`
override the two cache paths. `-o` otherwise defaults to
`<cache>/isf_profiles/<Distro>_<release>_<arch>.json`
([`_donor_isf_out`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py#L1778)).
It falls back to `<release>_<arch>.json` only when the banner names no distro this
corpus labels.

The distro is in the name because leaving it out was a silent overwrite.
`4.19.0-12-686_x86_32.json` is one file for a Debian donor and an Ubuntu one.
Registering the second replaced the first's bytes, while the manifest still
described the first.

Unlike `harvest_profiles.py`, this command **appends**. It reads the manifest and
dedups on the triple of `isf_path`, normalised banner and `kernel_version`, so a
re-run is a no-op. It writes atomically via a same-directory temp file and keeps one
`.bak` of the previous manifest.

The key was the ISF's filename alone until the live 8,756-row manifest disproved it
268 times. The harvest files a distro's stock kernel and its `+rt` realtime variant
under one filename. First-wins therefore silently discarded the realtime kernel of
every such pair
([`_row_identity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L244),
used by
[`append_donor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L281)).
It also honours `PAKUNODA_CACHE_DIR`, which `dev/harvest_profiles.py` and
`dev/merge_arm64_manifest.py` do not; on a fresh cache directory it creates the
manifest rather than refusing.

Four things decide whether the row is usable:

- **Pass `--system-map`.** Without it the donor carries struct layouts and *zero*
  symbols. The emitted profile then has no `linux_banner` for
  `volatility3.automagic.LinuxStacker` and no `init_task` for `pslist`, so
  Volatility refuses it unless the dump's own metadata supplies both. Measured on
  the 4.19 x86_32 donor, the map is the difference between a refused profile and 173
  `linux.pslist.PsList` rows.

    The dump's own kallsyms supplies the function symbols either way. On that kernel
    it does not supply the data symbols, and the map supplies them. The command warns
    on stderr when you omit it.

- **Prefer `--dump` over `--banner`.** Unlike `donor add`, this command cannot read
  a banner from its inputs: `module.dwarf` holds struct layouts, the `System.map`
  holds addresses, and neither states a banner. What you pass here is therefore the
  only thing that lets the `exact_banner` tier fire on the resulting row (see the
  note under step 2). That tier compares normalised banners for *equality*, so a
  banner typed from a changelog is worse than none.

    Reading the banner from the image picks the real `linux_banner` out of the
    several copies of the same version string that an image can carry. The scanner
    ranks the copy terminated `\n\x00` above otherwise equal copies, because the
    kernel defines
    [`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28)
    with a trailing newline. The precedence runs the other way from the preference:
    if you pass both, the literal `--banner` wins and the command never reads the
    image.

- **The `arch` is declared, not sniffed.** `profile_selector._profile_arch` reads
  the row's `arch` field first and otherwise matches whole `/`-delimited path
  components; filenames are never scanned. A row with neither a declared `arch` nor
  an architecture path component resolves to `None`. An *unknown* profile
  architecture makes the compatibility gate permissive, so the selector offers a
  4-byte-pointer donor to an x86_64 dump. (A declared but unmodelled architecture is
  the opposite: it fails closed.) The command always writes the canonical spelling
  (`i386` in, `x86_32` out).
- **Keep the map named `System.map-<release>`.** That filename is the donor's only
  identity channel. `recovery.system_map` parses address, type letter and name and
  nothing else, so a map's *contents* name no build. Every other input this command
  takes (banner, release, distro) describes the *image*. When the filename carries a
  release that disagrees with the row's `kernel_version`, the command refuses with
  exit code 7 and writes nothing. Otherwise the row would become an `exact_banner`
  match for a kernel the donor does not describe
  ([`_require_consistent_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L222)).

    When the filename carries no release, as with a map unzipped to a bare
    `System.map` or named `System.map-old`, the command skips the check.
    [`_donor_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py#L1802)
    warns on stderr, and the donor registers with its identity unverified. Renaming
    the map therefore disables the check rather than tripping it. To register a donor
    that genuinely describes another build, give it its own identity instead of the
    image's. Pass `--banner` with that kernel's banner and `--kernel-version` with its
    release. Leave `--dump` off.

An appended row lands at the end of `profiles`, so it is outside
`subsets.tiny` and `subsets.medium`. A harvest re-run does not add it to them: it
rewrites the manifest from the walked tree and drops every registered row. Those two
are curated strided samples of the original corpus, and re-drawing them here would
silently change what every subset-driven benchmark measures. The command *does*
re-extend `subsets.full`, so nothing that iterates the whole corpus misses the new
donor.

`--dry-run` converts and validates without writing either file. It is the cheap way
to find out whether a `module.dwarf` defines every type class that Volatility 3 binds
unconditionally. It refuses with exit code 7 when it does not, naming the ones that
are missing. Pakunoda derives that set from the plugin contracts for the supported
Volatility builds
([`mandatory_type_class_names`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L2319))
instead of hardcoding it, so the set can grow. Do not memorise a count.

## Known limitations

**`experiments/profiles/arm64/manifest.json` is not portable — do not merge it.**
That file is not in the repository (`experiments/` is untracked). A copy holds 168
ARM64 entries, but every one carries an absolute `isf_path` under one developer's
home directory. The `.json.xz` donors it points at are gitignored and therefore
absent from any clone.

On any other machine every one of those 168 entries is dangling.
`dev/merge_arm64_manifest.py` does check for existence and skips dangling entries,
so the merge is not dangerous — for that file it simply adds nothing. On a fresh
clone its default `--source` does not exist, so it exits 1.

**An unloadable donor falls through to the next-best one, five deep.** If selection
picks a profile and the file behind it is missing or corrupt, Pakunoda re-selects
over the remaining candidates. It tries the next-best, up to five donors in one run
([`MAX_DONOR_LOAD_ATTEMPTS`](reference/thresholds.md#donor-max-load-attempts)).
Only a *load* failure retries. A donor that the
[`init_task` probe](no-btf/donor-ladder.md#gate-init-task-probe) refuses still ends
the leg, because that refusal is a verdict about the dump, not about the file.

When every donor tried was unreadable, you get a warning that counts and names them.
The warning is worded so that it cannot read as "no donor exists for this kernel", a
different diagnosis with a different fix. The run also reports when it hits the
five-donor bound. Step 3 above is still worth running. A cache with a complete
manifest and an incomplete payload now degrades donor quality rather than declining
outright, and only the warnings say so.

**Corrupt-but-present BTF still reaches the cache.** The run enters the donor path
when it locates *no BTF blob at all* or when you pass `--no-btf`. The run also enters
it when it finds blobs but none of them parses. Pakunoda then tries the
research-only Mode C and WS8, then the same no-BTF legs, donor included
([`_types_without_parsed_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L651)).
It reports a BTF parse failure only when all of them fail.

**The catalogue does not cover 32-bit as well as its row count suggests.**
Upstream's i386 part is Ubuntu-only across kernel lines 3.13 to 5.4, with no
Debian i386 at all, no 2.6.x and no 4.19.x. Every x86_32 image in this project's
own corpus therefore falls outside it and reaches only the last-resort tier. The
flavour gate described above then correctly refuses the donor. On 32-bit, in other
words, 1,253 catalogue rows is a number about Ubuntu rather than about coverage. A
donor you register yourself is still often the only answer.

**`source_url` records whether this run downloaded the donor.** Under
`metadata.producer.pakunoda.donor_profile`, a URL there means this run fetched the
file, and the URL names its source. A null means the file was already in the cache
when the run started. Pakunoda writes the key either way, so the null is an answer
rather than a missing value. It is a statement about this copy, not about the
donor's origin. The `sha256` beside it still hashes the file exactly as it sits on
disk, downloaded or not.
