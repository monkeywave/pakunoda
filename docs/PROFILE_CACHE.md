# The donor profile cache

After `pip install pakunoda`, you can analyse a memory image without
[BTF](reference/glossary.md#btf). No further setup is necessary. The wheel contains a catalogue
of all upstream [donor](reference/glossary.md#donor) profiles. If Pakunoda needs a donor, it
downloads and verifies only the selected profile.

The first two sections describe this process. Read the remaining sections if you want to cite a
donor in a report, prepare an offline installation or register your own profiles.

## Do you need to do anything?

No. If the kernel was built with `CONFIG_DEBUG_INFO_BTF` and Pakunoda can parse the BTF, it
reconstructs the profile directly from the image. In this case, Pakunoda never consults a donor.

We found BTF in 24 of the 32 kernels for which we had ground truth, including all **x86_64**
kernels from 5.4 onwards (see `btf_section_size` in `docs/_tools/measurements.json`).
RHEL/CentOS 8 kernels include BTF as of 4.18.0-193 because these distributions backported the
option
([`_EARLIEST_BTF_CAPABLE_RELEASE`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/btf.py#L59-L63)).

Without BTF, Pakunoda first reads the kernel's [vmcoreinfo](reference/glossary.md#vmcoreinfo)
note and tries to recover the layouts from the image. If the profile remains incomplete, it
selects a donor from your [manifest](reference/glossary.md#profile-manifest). Only when the
manifest lacks a usable entry for the architecture does Pakunoda consult the catalogue. The
following section describes how Pakunoda retrieves the selected profile if necessary, checks it
and continues the extraction.

The kernel option
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v5.2/source/lib/Kconfig.debug#L223) first
appeared in v5.2. Older kernels without this backport, e.g. those of RHEL/CentOS 7 and Debian
10, lack BTF. The same applies to custom builds with the option disabled.
**Some current distributions also disable BTF on their 32-bit ports.** The configuration of
Debian 12's i386 kernel 6.1 explicitly states `# CONFIG_DEBUG_INFO_BTF is not set`. None of the
[x86_32](reference/glossary.md#x86-32) kernels in our measurements contained BTF. The kernel
version alone is therefore insufficient to determine whether you need a donor.

A kernel without BTF contains little type information. The vmcoreinfo note and the layouts
recovered from the image can supply some of it. If this information is insufficient, Pakunoda
obtains the layouts from a *donor*, i.e. an existing [ISF](reference/glossary.md#isf) for
another kernel.

Our evaluation corpus comprised 29 Linux images and one Windows image as a negative control. For
22 of these 30 images, Pakunoda reconstructed the profile from the kernel's own BTF. Four
required a donor. The remaining three Linux images yielded no profile, and Pakunoda correctly
[declined](reference/glossary.md#decline-refusal) to produce one for the Windows image.

One of the 22 reconstructed profiles requires further explanation. For
`ubuntu-22.04_6.1.128-pakunoda-nokallsyms`, Pakunoda wrote an ISF but returned exit code 3
because its loadability check determined that Volatility 3 could not load the file. This
behaviour is intentional (see [exit codes](usage/troubleshooting.md#exit-codes)). We counted
this image among the 22 because the extraction produced an ISF.

These figures refer to the ground-truth harness baseline of 2026-09-10 (schema 1.5.0, 30 rows).
The field `images[].run.profile_mode` contains `reconstructed` for profiles built from the
image's own metadata, `selected` for donors and `null` if the run produced no profile. The
`negative_control` field identifies the Windows image. Both this baseline and the older
`harness_results.json` (schema 1.2.0, 26 rows) are local outputs under `experiments/`, outside
the repository. The donor cache is a fallback for kernels without BTF.

To check for BTF without building a profile, run the following command.

```bash
pakunoda probe -s btf my-dump.lime
```

Look for a `[btf]` row with an offset and a confidence value. The scanner prints
`No artifacts found.` if it finds no BTF. There is no "BTF found" message. Keep `-s btf` in the
command. Otherwise, all four scanners run, which can take minutes on a multi-gigabyte image. If
the scanner reports a `[btf]` offset and the BTF parses, the extraction does not need the cache.

## The donor index that ships in the wheel

The catalogue lists all donors available upstream. `profile_manifest.json` lists only the donors
registered on the local machine. On a new installation, this list is empty. Pakunoda can still
find the exact build in the catalogue and retrieve it in a single download.

The source file `src/pakunoda/vendor/donor_index.json.gz` appears in the wheel as
`pakunoda/vendor/donor_index.json.gz`. This compressed JSON file contains 11,123 entries and
occupies 725,520 bytes. We generated it from
[Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols) at ref
`master`. The repository has no `main` branch, so URLs that refer to `main` return HTTP 404.
Including the catalogue increased the size of the wheel from 971,123 to 1,696,583 bytes.

Of these entries, 9,870 refer to x86_64 and 1,253 to x86_32. Ubuntu accounts for 6,888, Debian
for 2,822, AlmaLinux for 800, RockyLinux for 498 and KaliLinux for 115. The upstream collection
contains no ARM64 profiles. The ARM64 section below describes how to build them.

Pakunoda reads the catalogue **only** if `profile_manifest.json` has no entry that both
specifies `kernel_version` and is compatible with the architecture of the dump. To check whether
the catalogue affected local selection, we ran the selector with and without it on 25 real
x86_64 targets. For each target, both runs selected the same donor from a manifest with 8,756
rows. None of the runs opened the catalogue.

For x86_32, the same manifest contains no entries. Consequently, Pakunoda consults the catalogue
even though the manifest exists.

On a cache miss, Pakunoda downloads **one** profile (mean size 1.95 MB). After comparing the
file size with the value in the catalogue, it verifies the file against the recorded `blob_sha1`
and tries to parse it as an ISF.

The last check also detects an error page returned with HTTP status 200. Only after all three
checks succeed does Pakunoda move the file into place in a single atomic operation. If any check
fails, it tries the next candidate without raising an exception.

Pakunoda stores each download under `<cache>/isf_profiles/upstream/<upstream path>`. Preserving
the directory structure matters because 400 upstream file names each refer to two builds with
different [banners](reference/glossary.md#banner-linux-banner). These pairs arise from the
real-time variants of AlmaLinux and RockyLinux. For example, `AlmaLinux/x86_64/5.14.0/X.json.xz`
and `AlmaLinux/x86_64/5.14.0/rt/X.json.xz` have the same file name.

In a single directory, Pakunoda could load the wrong file even after an `exact_banner` match,
the strongest indication of an identical build. When we downloaded both profiles of one such
pair, we obtained two files with different paths and different contents.

We tested the complete procedure on `debian-10_4.19.0-27-amd64.lime` with an empty cache
directory. Since there was no manifest, Pakunoda selected an `exact_banner` match from the
catalogue. It downloaded a single 1.1 MB donor and wrote a profile with 6,530 types and 101,196
symbols in 48.7 seconds. Volatility 3 2.28.2 listed 62 processes. Its output, including every
virtual offset, was byte-for-byte identical to the recorded reference.

To determine why Pakunoda selected a particular donor or found none, run `pakunoda donor list`.
This read-only command lists both sources in one table. The `SOURCE` column identifies the
manifest (`cache`) or catalogue (`index`). The `ON DISK` column (`cached` in `--json`) indicates
whether the corresponding file is available locally.

The catalogue in the wheel reflects the upstream collection at release time. Upstream adds
kernels weekly. To update the local copy, run `pakunoda donor sync`. It reads
`banners/banners.json` and the recursive Git tree from upstream and uses the same code that
generated the bundled catalogue. The command writes only `<cache>/donor_index.json.gz`, which
takes precedence over the bundled copy. Your `profile_manifest.json` remains unchanged.

Two options of `extract` also apply to the Volatility 3 plugin. Use `--no-donor` to determine
whether structural recovery alone can supply the missing information. This option skips the
catalogue lookup, cache check and donor selection. The run proceeds to structural recovery (only
with `--research`) and diagnosis. With `--offline`, selection still runs. Pakunoda makes no
network requests and reports which profile to retrieve manually.

## What a donor is, and what it costs you

A donor is a complete ISF for a kernel that closely matches the one in the dump. Pakunoda
compares banners, uses [modversions CRCs](reference/glossary.md#modversions-crc) when available
and, at lower tiers, compares version numbers. The strongest match is an identical banner.
Almost all donors in the cache were generated with `dwarf2json`. The last sections explain how
to convert a Volatility 2 profile or register an existing ISF with `donor add`.

Pakunoda retains the donor's *types* and replaces its symbol table with the names and addresses
it recovers from the image. The primary source is [kallsyms](reference/glossary.md#kallsyms).
The vmcoreinfo note, [`__ksymtab`](reference/glossary.md#ksymtab) and other tables supply
additional symbols. Only the cases described below allow Pakunoda to retain or restore names
that occur exclusively in the donor. Finally, if the table contains `linux_banner`, Pakunoda
inserts the banner from the dump so that Volatility 3 can associate the profile with the image.

When you cite such a profile in a report, account for two cases.

- **Some addresses can still come from the donor.** On kernels built with
  [`CONFIG_KALLSYMS_ALL=n`](reference/glossary.md#kallsyms-all), kallsyms lists functions but
  omits the data symbols that Volatility needs at startup. Pakunoda can obtain up to five
  missing link addresses from the donor, namely `linux_banner`, `swapper_pg_dir`,
  [`init_task`](reference/glossary.md#init-task), `init_mm` and `init_files`. It checks each
  address against the dump before using it. Existing entries in the live symbol table take
  precedence.

    Two other cases can introduce donor addresses. On x86_32, Pakunoda can use `pkmap_count` if
    the selection tier identifies the [build flavour](reference/glossary.md#build-flavour)
    ([PAE](reference/glossary.md#pae) or non-PAE). With an `exact_banner` match, Pakunoda can
    also add the remaining eligible donor symbols missing from the live table, provided that it
    has measured the slide and verified that the live addresses are in the link frame.

- **If the image supplies no symbols, Pakunoda retains the entire donor symbol table.** This
  occurs when there are no kallsyms, no vmcoreinfo `SYMBOL()` entries and no carved exports. All
  donor addresses then appear unchanged in the ISF.

**Report the selection tier.** Only an `exact_banner` match establishes that the donor describes
the same build. Structure layouts can change between builds. Even if the ABI numbers differ by
only one, a few offsets can be wrong while most remain correct.

Every ISF that uses a donor records its origin. Inspect
`metadata.producer.pakunoda.donor_profile` in the generated JSON.

```bash
python3 -c "
import json,sys
d=json.load(open(sys.argv[1]))
print(json.dumps(d['metadata']['producer']['pakunoda']['donor_profile'],indent=2))
" my-dump_profile.isf.json
```

An ISF reconstructed from BTF has no such key. In this case, the example raises `KeyError`.

The metadata includes the donor's `filename` and the `sha256` of the file
**exactly as stored on disk**. Most profiles use `lzma` compression. For these profiles,
calculate the hash over the compressed `.json.xz` file before decoding the JSON. A reviewer can
thus retrieve the file and verify its contents.

The remaining fields identify the `kernel_version`, `arch`, `matched_banner` and
`selection_tier`. If this run downloaded the file, `source_url` gives its location. Otherwise,
the field is null. When the donor contains a `producer` block, Pakunoda copies it verbatim.

Use `selection_tier` to determine what the comparison established.

| Tier | Meaning |
|---|---|
| `exact_banner` | Both banners are identical after ASCII decoding, removal of NUL bytes and trimming. Only this tier establishes that the donor describes the same build. |
| `exact_release` | The release strings agree when the architecture suffix is ignored (e.g. `3.10.0-1160.el7.x86_64` matches `3.10.0-1160.el7`). The banner remains unverified. |
| `crc_certified` | The donor's modversions CRC for `init_task` agrees with the value in the dump's `__kcrctab`. Pakunoda compares up to ten additional exported anchors. Only the structures covered by matching CRCs are certified as identical. The others match by version alone. |
| `nearest_build` | Pakunoda scores the version, distribution, variant and ABI. The x86_32 check below rejects this tier. |
| `closest_version` | If selection fails, Pakunoda uses the nearest version number subject only to the architecture filter. The x86_32 check also rejects this tier. |
| `unknown` | An older run or a caller that supplied no sink recorded no tier. No conclusion about the match is possible. |

A single selector implements the first four tiers. If `__kcrctab` supplies anchor CRCs, it tries
`crc_certified` first. If this comparison yields no donor, the selector tries the other tiers in
the order shown until it finds a match. Without anchor CRCs, it skips `crc_certified`. Only if
this selector finds no donor does a separate pass try `closest_version`.

The field `matched_banner` contains the banner of the *dump*. You can infer that the donor has
the same banner, and thus the same build, only for `exact_banner`.

On **x86_32**, the [flavour gate](no-btf/donor-ladder.md#gate-flavour) rejects `nearest_build`
and `closest_version` matches. PAE and non-PAE kernels use different page-table layouts, and
Volatility selects its 32-bit paging layer from the profile. Both `exact_banner` and
`exact_release` distinguish the two builds because distributions include the flavour in the
release string. Debian, for example, distinguishes `4.19.0-12-686` from `4.19.0-12-686-pae`. A
`crc_certified` match on every available anchor would also suffice, but the bundled CRC index
contains no x86_32 entries.

If the flavour remains unknown, Volatility could silently select the wrong layer. Pakunoda
therefore issues a warning and rejects the donor. Structural recovery can still run with
`--research`. To override this decision, specify `--allow-unvalidated-profile`. The warning then
states that *"the paging layer may be the wrong one."*

## The three stores — do not confuse them

Pakunoda uses three stores for donors (the manifest, the payload and the catalogue). The table
also lists the separate caches that Volatility 3 and the ground-truth harness maintain.

| Path | What it is |
|---|---|
| `~/.cache/volatility3/identifier.cache` | Volatility 3 records which ISF matches each kernel banner. Delete this file if Volatility 3 reports errors or returns empty results after you generate a new profile. |
| `~/.cache/pakunoda/profile_manifest.json` | The **manifest** lists locally registered donors by banner, kernel version, distribution and file name. Both `donor add` and `register-donor` write entries that also include `arch` and `isf_path`. |
| `~/.cache/pakunoda/isf_profiles/` | The **payload** consists of the ISFs. Upstream downloads retain `.json.xz`, `register-donor` writes `.json` and `donor add` keeps the original suffix. The manifest normally refers to files in a single directory (see step 1). Downloads go under `upstream/`. |
| `<wheel>/pakunoda/vendor/donor_index.json.gz`, then `~/.cache/pakunoda/donor_index.json.gz` | The **catalogue** lists all 11,123 upstream donors, including those absent from this machine. If a local copy exists in the cache, it takes precedence over the bundled one. |
| `experiments/ground_truth/isf_cache/` | The ground-truth harness uses a separate run cache (the default `--cache-dir` of `dev/ground_truth_harness.py`). It contains Pakunoda's *own output* for each image. These files are excluded from Git and can be regenerated. They provide no independent ground truth. Users do not need to build this cache. |

Each command updates a specific part of the cache. `donor sync` writes only the catalogue, and
`donor fetch` writes only the payload. Both `donor add` and `register-donor` write the profile
and a manifest entry that refers to it. `donor list` is read-only.

The `pakunoda` CLI never writes to Volatility's `identifier.cache`. However, the automagic of
the Volatility 3 plugin saves its profile under Volatility's `symbols/pakunoda/` directory and
asks Volatility to update the index.

## Putting the cache somewhere else

Set `PAKUNODA_CACHE_DIR` to change the root directory for the manifest, payload and local
catalogue. This changes where Pakunoda looks for files. It does not move existing files.

```bash
export PAKUNODA_CACHE_DIR=/mnt/big/pakunoda
# manifest  -> /mnt/big/pakunoda/profile_manifest.json
# payload   -> /mnt/big/pakunoda/isf_profiles/
# catalogue -> /mnt/big/pakunoda/donor_index.json.gz
```

The catalogue in this directory is the copy that `donor sync` updates. The bundled copy stays in
the wheel.

The commands in this guide assume the default root, `~/.cache/pakunoda`. Pakunoda uses this path
if the variable is unset, empty or contains only whitespace. For example,
`export PAKUNODA_CACHE_DIR=` restores the default. It does not select the current directory.

Pakunoda expands a leading tilde in `~/elsewhere` even when the shell leaves it intact. Use an
absolute path unless you want the location to depend on the directory in which the process
starts.

**Set the variable before the first import of `pakunoda.profile_selector`.** At that point,
Pakunoda reads the root once and stores it in `CACHE_ROOT`. It also defines three path constants
relative to that root. Later changes to the environment have no effect on these values.

For the CLI, set the variable in the shell or in the environment of the new process. Since
`pakunoda` defers its imports, a library caller can still set it after `import pakunoda`,
provided that no code has imported `profile_selector`.

The `pakunoda` CLI has no `--cache-dir` option. Use the environment variable to change the root.
The `--cache-dir` option of `dev/ground_truth_harness.py` applies only to the separate run cache
described above. To override individual paths for `register-donor` or `donor add`, specify `-o`
and `--manifest`. Every `donor` subcommand that reads a manifest accepts `--manifest`.

You can also use a symbolic link at `~/.cache/pakunoda`. Logs and diagnostics show the
configured path. The `isf_path` field is an exception. Both `register-donor` and `donor add`
resolve the link and store the full path to its target.

## Offline and air-gapped installs

If the machine cannot reach GitHub, copy the required donor to disk before extraction. On a
machine with network access, run `pakunoda donor fetch`. Supply a memory image with `--for`, a
banner with `--banner` or a release string with `--kernel`. The command uses the pipeline's
selector, reports the selection tier and downloads the selected profile.

```bash
pakunoda donor fetch --for my-dump.lime
pakunoda donor fetch --kernel 4.19.0-27-amd64 --arch x86_64
```

Copy `~/.cache/pakunoda` to the offline machine. Using the same selector reduces the risk of
downloading a profile that the extraction will reject. However, `donor fetch` omits both
`crc_certified` and the separate `closest_version` pass. If the image contains modversions CRCs,
extraction may therefore select a different donor.

With `--offline`, the command reports which file it would download without transferring it.
Neither operation writes `profile_manifest.json`. A catalogue entry suffices for selection.

### Building your own cache

A full local mirror is useful if you frequently analyse unrelated kernels without network
access. All other operations in Pakunoda work without it.

The public collection
[Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols)
contains ISFs generated with `dwarf2json` for thousands of distribution kernels. The x86_64
profiles alone occupy about **20 GB** in a single directory (9,870 files in the bundled
catalogue). Step 1 first clones the repository and then copies the profiles. Allow
**approximately three times this amount of free space** during setup. You can reclaim the
additional space afterwards.

The commands below use `~/.cache/pakunoda`. If you have moved the cache, replace each occurrence
of this path with your chosen root. The `dev/` scripts on this page
**do not read `PAKUNODA_CACHE_DIR`**. Supply the path explicitly as shown in step 2.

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

**Step 2 requires a copy of the profiles in a single directory.** Upstream stores each file in a
directory hierarchy, e.g. `Debian/amd64/2.6.32/5/Debian_2.6.32-5-amd64_….json.xz`. Although
`harvest_profiles.py` records this location in `path`, Pakunoda uses that field only to infer
the architecture.

To load a profile, Pakunoda uses `isf_path` if the entry contains it. Otherwise, it looks for
`<cache root>/isf_profiles/<filename>` without any subdirectories. Step 2 omits `isf_path`. If
you keep only the original directory hierarchy, selection succeeds but every attempt to load a
donor fails.

Keep the clone until step 2 finishes. The script builds the manifest from the original directory
hierarchy because it needs the architecture as a separate path component. If you point it at the
directory containing the copies, it finds no profiles and exits with code 1. Once the script has
written the manifest, you can delete the clone's working tree to free the space.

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

The script scans the specified directory and filters the profiles by architecture without
accessing the network. By default, it writes to the fixed path
`~/.cache/pakunoda/profile_manifest.json`. Use `--output` to select another location. To check a
sample of five profiles by decompressing them, omit `--skip-verify`.

Two properties of this manifest affect subsequent use.

- **Each successful run replaces the manifest without a backup.** For example, a second run with
  `--arch-filter i386` replaces all amd64 entries. If the filter matches no files, as with
  `arm64` in the upstream collection, the script exits with code 1 and writes nothing. To
  combine several architectures later, specify a separate `--output` path for each.
- **The script omits kernel banners.** Since `exact_banner` compares the stored banner with the
  one in the dump, this manifest cannot establish an exact build match. Selection can still use
  `crc_certified` if the image contains modversions CRCs, as well as `exact_release`,
  `nearest_build` and `closest_version`.

    During development, we used a separate script that also recorded banners in the reference
    cache. The repository does not include that script. To register a local donor with its
    banner, use `donor add` or `register-donor` as described below. Each entry in the bundled
    catalogue already includes a banner.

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

Compare `payload files resolvable` with `manifest entries`. If the first count is zero or
substantially lower than the second, check whether the copy in step 1 completed. Even equal
counts cannot establish a unique mapping. The command `cp -n` keeps only one file per name. For
the 400 names shared by two upstream builds, both rows then resolve to the same file and one of
them loads the wrong ISF.

To test donor selection on an image that contains BTF, disable the BTF scan.

```bash
pakunoda extract my-dump.lime --no-btf --no-layout-leg -o /tmp/donor-test.isf.json
```

With `--no-btf`, Pakunoda follows the same steps as for kernels without BTF. It tries vmcoreinfo
and layout recovery before donor selection. Either step can complete the profile. To skip layout
recovery, add `--no-layout-leg`. You cannot disable the vmcoreinfo step. If the note describes
the layout of `task_struct`, the run can still finish before selection
([`_try_vmcoreinfo_types`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo_leg.py#L36)).

There is no option to specify a donor file directly. Selection uses the manifest, or the
catalogue if the manifest has no usable entry for the architecture. To select a particular
donor, register it as described in *Adding a donor of your own*. If the dump contains
modversions CRCs, `crc_certified` can still select a donor from the bundled CRC index first.

When you force donor selection on a kernel with BTF, the
[`init_task` probe](no-btf/donor-ladder.md#gate-init-task-probe) often fails. For testing,
`--allow-unvalidated-profile` retains the profile in this case. Do not rely on its results.

## ARM64 donors (advanced)

Most upstream profiles describe x86_64 kernels. The collection contains no ARM64 donors. To
generate ARM64 ISFs from Ubuntu debug packages, start with a dry run.

```bash
python3 dev/harvest_arm64_ddeb.py --dry-run
```

During a full run, the script downloads `linux-image-*-dbgsym` DDEBs from `ddebs.ubuntu.com`
over plain HTTP. Access is public and requires no credentials. The script extracts `vmlinux` and
runs `dwarf2json` on this file. For extraction, install `dpkg-deb` or both `ar` and `tar`, which
the script uses if `dpkg-deb` is unavailable.

**Specify the path to the host's `dwarf2json` binary with `--dwarf2json-bin`.** The script does
not search `PATH`. Its default, `experiments/dumps/tools/dwarf2json-darwin-arm64`, refers to a
macOS ARM64 binary absent from the repository.

Check which packages the filter selects with `--dry-run` before starting the download. This
option works on its own because all flags have defaults, and it requires no `dwarf2json` binary.
In our measurements, the packages ranged from approximately 0.85 to 1.8 GB each. We measured 851
MB for kernel 5.4, 1.03 GB for 5.15 and 1.77 GB for 6.8.

## Adding a donor of your own

Choose the command according to the profile format. Use `pakunoda donor add` to **register** an
existing Volatility 3 ISF. For a Volatility 2 profile, `pakunoda register-donor` **converts**
`module.dwarf` and `System.map` to an ISF and registers it. The upstream collection already has
a catalogue, so neither step is necessary for those profiles.

### Adopting a Volatility 3 ISF: `donor add`

For a local ISF, copying the file into the cache alone is insufficient. The selector also needs
a manifest entry. The following command copies the profile and registers it in one step.

```bash
pakunoda donor add Ubuntu_5.15.0-173-generic_x86_64.json
pakunoda donor add ~/symbols/linux --arch x86_64
```

Volatility stores the bytes of `linux_banner` in the symbol's `constant_data`. Since `donor add`
reads the release and distribution from this banner, you can usually supply the file name alone.

If the profile lacks a banner, specify `--banner` or `--dump`. A difference of one byte can
prevent an `exact_banner` match, so `donor add` never constructs a banner from the file name. It
infers `--arch` from the profile's banner or, if that fails, from the pointer width when the
width identifies a single architecture.

To import several profiles, specify a directory. The command examines every `.json`, `.json.xz`,
`.json.gz` and `.json.bz2` file below it and reports the result for each. A refusal ends
`register-donor` for its single input, whereas `donor add` continues and returns a non-zero
status only if it rejects all files. Use `--dry-run` to read and validate the inputs without
writing any files.

### Converting a Volatility 2 profile: `register-donor`

Pakunoda always writes a Volatility 3 ISF. It accepts a Volatility 2 profile as **input** to
obtain structure layouts for a kernel without BTF.

A Volatility 2 profile is a ZIP archive with two files. The `module.dwarf` file contains the
structure layouts as `dwarfdump` *text*, and `boot/System.map-<release>` lists the symbol
addresses.

The `dwarf2json` tool generated almost all other donors in the cache. It reads System.map, but
expects the DWARF data in the *sections* of an ELF file. Consequently, harvesting profiles with
this tool cannot convert `module.dwarf`. Use `pakunoda register-donor` to convert both files to
a donor ISF and write the manifest entry in the same step.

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

Keep the original file name when you extract the map. Only `System.map-<release>` identifies the
donor's kernel. If you rename it to `System.map`, the command can only issue a warning in place
of the build check described in the fourth item below
([`release_from_system_map_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L84)).

Specify `--arch` and either `--dump` or `--banner`. If you omit both banner sources, the command
exits with code 7. A manifest entry without a banner can never qualify for `exact_banner`
([`_donor_banner`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py#L1732)).

If necessary, use `--kernel-version` and `--distro` to override the values obtained from the
banner. The specified release must occur in the banner. You can override the output and manifest
paths with `-o` and `--manifest`. By default, `-o` uses
`<cache>/isf_profiles/<Distro>_<release>_<arch>.json`
([`_donor_isf_out`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py#L1778)).
If the banner identifies no distribution known to the corpus, the file name is
`<release>_<arch>.json`.

Including the distribution prevents accidental overwrites. For example, a Debian and an Ubuntu
donor could previously both use `4.19.0-12-686_x86_32.json`. Registering the second donor
replaced the contents of the first file while the manifest still referred to the first build.

The command **appends** an entry to the existing manifest. To identify duplicates, it compares
`isf_path`, the normalised banner and `kernel_version`. Repeating the command can refresh the
totals and `subsets.full` without adding the same entry twice. For an atomic update, the command
writes a temporary file in the same directory and retains one `.bak` copy of the previous
manifest.

We found 268 cases in the 8,756-row manifest in which the file name alone, the original key, was
ambiguous. The standard kernel and its `+rt` real-time variant shared a name. Keeping the first
entry silently discarded the real-time variant of each pair (see
[`_row_identity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L244),
used by
[`append_donor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L281)).

The command uses `PAKUNODA_CACHE_DIR` and creates a manifest if the cache directory has none.
Neither `dev/harvest_profiles.py` nor `dev/merge_arm64_manifest.py` reads this variable.

Check the following four points before you register the donor.

- **Pass `--system-map`.** Without the map, the donor provides structure layouts and no symbols.
  Unless the dump supplies both `linux_banner` for `volatility3.automagic.LinuxStacker` and
  `init_task` for `pslist`, Volatility rejects the profile. For our 4.19 x86_32 donor,
  Volatility rejected the profile without the map. With the map, `linux.pslist.PsList` returned
  173 rows.

    On this kernel, kallsyms supplies the function symbols in either case. Only the map provides
    the data symbols. The command prints a warning on stderr if you omit it.

- **Prefer `--dump` to `--banner`.** Neither `module.dwarf` nor `System.map` contains a banner.
  Consequently, `register-donor` depends on the banner you supply for an `exact_banner` match
  (see step 2). The comparison requires identical normalised banners. Do not transcribe the
  version string from a changelog.

    Several copies of the same version string can occur in an image. To identify the kernel's
    own
    [`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28),
    which ends with a newline, the scanner gives a higher rank to a copy ending in `\n\x00` when
    all other criteria agree. Specify only `--dump` to use the scanner. If you also supply
    `--banner`, the command uses the literal string and never reads the image.

- **Declare the architecture.** The command stores its canonical name, e.g. `x86_32` for `i386`.
  The function `profile_selector._profile_arch` first checks the `arch` field and then looks for
  complete path components delimited by `/`. It never searches file names. If neither source
  identifies the architecture, the function returns `None` and the compatibility check permits
  even a donor with 4-byte pointers for an x86_64 image. A declared architecture for which
  Pakunoda has no model fails the check.
- **Keep the name `System.map-<release>`.** Only this file name identifies the donor build. The
  parser in `recovery.system_map` reads the address, type letter and symbol name. The other
  inputs, i.e. the banner, release and distribution, describe the *image*. If the release in the
  file name differs from `kernel_version` in the manifest entry, the command exits with code 7
  and writes nothing. Otherwise, a donor for the wrong kernel could qualify for `exact_banner`
  ([`_require_consistent_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_registry.py#L222)).

    If the file name contains no release, as in `System.map` or `System.map-old`, the command
    skips the check. The function
    [`_donor_release`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py#L1802)
    prints a warning on stderr and registration continues with an unverified donor.

    To register a donor for a different build, specify that build's banner with `--banner` and
    its release with `--kernel-version`. Omit `--dump`.

The new entry appears at the end of `profiles`. The command extends `subsets.full` so that a
scan of the entire corpus includes the donor. It leaves `subsets.tiny` and `subsets.medium`
unchanged. Both are fixed samples taken at regular intervals from the original corpus. Changing
them would also change the input to each benchmark that uses these subsets. Running the harvest
again rebuilds the manifest from the directory tree and discards all registered entries.

Use `--dry-run` to convert and validate the inputs without writing either file. This check
determines whether `module.dwarf` defines every type class that Volatility 3 binds
unconditionally. If any are missing, the command lists them and exits with code 7. The required
set can grow because Pakunoda derives it from the plugin contracts of the supported Volatility
builds
([`mandatory_type_class_names`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L2319)).

## Known limitations

**Do not merge `experiments/profiles/arm64/manifest.json`.** The manifest is local to one
development machine. Its 168 ARM64 entries contain absolute `isf_path` values under the
developer's home directory. Neither the untracked `experiments/` directory nor the referenced
`.json.xz` donors are available in a fresh clone.

On another machine, all 168 paths are invalid. Since `dev/merge_arm64_manifest.py` skips missing
files, merging this copy adds no entries. In a fresh clone, even the default `--source` file is
missing and the script exits with code 1.

**Pakunoda tries up to five donors if loading fails.** When a file is missing or corrupt, the
selector ranks the remaining candidates and tries the next one
([`MAX_DONOR_LOAD_ATTEMPTS`](reference/thresholds.md#donor-max-load-attempts)). A refusal by the
[`init_task` probe](no-btf/donor-ladder.md#gate-init-task-probe) ends the donor step immediately
because the check concerns the dump. Only a failure to load the file triggers another attempt.

If none of the files can be read, a warning gives their number and names. This distinguishes
unreadable files from a lack of matching donors. Pakunoda also reports when it reaches the limit
of five attempts.

Check the cache as described in step 3. Even with a complete manifest, missing files can cause
Pakunoda to select a less suitable donor. Only the warnings indicate that this occurred.

**An image with corrupt BTF can still require a donor.** Pakunoda follows the no-BTF path if it
finds no BTF or you specify `--no-btf`. If it finds BTF blobs but cannot parse any of them, it
first tries the research-only Mode C and WS8 and then the same recovery steps, including donor
selection
([`_types_without_parsed_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L651)).
Only if all attempts fail does it report the BTF parse error.

**Coverage of x86_32 is limited.** All 1,253 i386 entries refer to Ubuntu kernels between 3.13
and 5.4. The i386 catalogue contains no Debian kernels and no 2.6.x or 4.19.x kernels.
Consequently, none of the x86_32 images in our corpus has a suitable entry. Each reaches only
`closest_version`, which the flavour check rejects. For these kernels, you often need to
register your own donor.

**`source_url` describes how this run obtained the file.** The field is always present in
`metadata.producer.pakunoda.donor_profile`. A URL identifies the source of a download during
this run. A null value means that the file was already in the cache and gives no information
about its original source. In both cases, `sha256` identifies the exact file on disk.
