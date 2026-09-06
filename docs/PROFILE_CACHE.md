# The donor profile cache

Most of the time you do not need this. Read the first section, decide, and stop
there if the answer is no.

## Do you need it?

No, if your dump is from a kernel built with `CONFIG_DEBUG_INFO_BTF` — which is
every mainstream distribution kernel from roughly 5.2 onwards. On those dumps
pakunoda reconstructs the profile from the kernel's own BTF and never looks at
the cache at all.

Yes, if you are working with pre-BTF kernels (RHEL/CentOS 7, Debian 9 and older,
custom builds without the option). There the kernel embeds no type information,
so there is nothing to reconstruct from, and pakunoda instead borrows the layout
from a *donor*: another kernel's already-built ISF.

For scale: on the project's own evaluation corpus of 24 Linux images, 18 came out
fully reconstructed from BTF and only 6 needed a donor. The cache is a fallback
for old kernels, not a requirement.

You can check which path a dump takes without building anything:

```bash
pakunoda probe my-dump.lime
```

If it reports BTF found, the cache is irrelevant to that dump.

## What a donor is, and what it costs you

A donor is a complete ISF built by `dwarf2json` for *some* kernel, picked because
its version is close to the one in your dump. Pakunoda takes the type layout from
the donor, then overwrites the symbol table with the addresses it actually read
out of your dump's kallsyms, and stamps your dump's real `linux_banner` so
Volatility 3 will match the profile to the image.

The trade-off is real and you should state it in any report: **a donor is a near
match, not the same build.** Struct layouts drift between builds. If the donor is
one ABI bump away from your kernel, most offsets are right and a few may not be.

Because of that, every donor-built ISF records where it came from. Look inside the
generated JSON at `metadata.producer.pakunoda.donor_profile`:

```bash
python -c "
import json,sys
d=json.load(open(sys.argv[1]))
print(json.dumps(d['metadata']['producer']['pakunoda']['donor_profile'],indent=2))
" my-dump_profile.isf.json
```

You get the donor's `filename`, the `sha256` of the donor file exactly as it sits
on disk (so a reviewer can re-fetch and re-hash it), its `kernel_version`, the
`matched_banner`, and the `selection_tier`.

That tier is the honest confidence signal. Selection runs four tiers, strongest
first:

| Tier | Meaning |
|---|---|
| `exact_banner` | The donor's banner string is identical to the dump's. This is the only tier that proves the donor is the same build. |
| `exact_release` | Same release string (e.g. `3.10.0-1160.el7`), banner unverified. |
| `nearest_build` | Scored match on version, distro, variant and ABI. |
| `closest_version` | Best-effort last resort: nearest version number, nothing else. |

Anything below `exact_banner` means the layout was borrowed from a different
build. Note that `matched_banner` is the *dump's* banner, not the donor's — only
`exact_banner` proves the two agree.

## The two caches — do not confuse them

| Path | What it is |
|---|---|
| `~/.cache/pakunoda/profile_manifest.json` | The **index**. One JSON file listing every donor: banner, kernel version, distro, filename. |
| `~/.cache/pakunoda/isf_profiles/` | The **payload**. The donor `.json.xz` files themselves. Flat directory, no subdirectories. |
| `experiments/ground_truth/isf_cache/` | Unrelated. The project's own regression oracle for its evaluation corpus. Not something an end user needs or should build. |

## Putting the cache somewhere else

Set `PAKUNODA_CACHE_DIR` to the root you want. Both paths move together —
the variable names the *root*, not either file:

```bash
export PAKUNODA_CACHE_DIR=/mnt/big/pakunoda
# manifest -> /mnt/big/pakunoda/profile_manifest.json
# payload  -> /mnt/big/pakunoda/isf_profiles/
```

Unset, the root is exactly `~/.cache/pakunoda`, which is what every command in
this document assumes. A value of `~/elsewhere` is expanded even if your shell
did not expand it. An empty or whitespace-only value counts as unset and falls
back to the default, so `export PAKUNODA_CACHE_DIR=` is harmless rather than a
way to point the cache at your current directory. A *relative* value, on the
other hand, is honoured as written and stays relative to whatever directory the
process starts in — give an absolute path unless you mean that.

The root is read **once, when `pakunoda` is imported**. It is a property of the
process's environment, not a runtime setting: assigning to
`os.environ["PAKUNODA_CACHE_DIR"]` after importing `pakunoda` changes nothing.
Set it in the shell, or in the environment you hand the process.

There is deliberately no `--cache-dir` flag. Symlinking `~/.cache/pakunoda` also
still works, and the path is not resolved through the symlink, so logs and
diagnostics keep reporting the root you configured.

## Building your own cache

The donors come from
[Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols),
a public collection of `dwarf2json`-built ISFs for thousands of distribution
kernels. Budget roughly **15 GB** of disk for the full x86-64 set. This is
entirely optional — nothing else in pakunoda depends on it.

The commands below write to the default `~/.cache/pakunoda`. If you set
`PAKUNODA_CACHE_DIR`, substitute your root everywhere `~/.cache/pakunoda`
appears — that is exactly the 15 GB the variable exists to relocate.

### 1. Fetch the payload, and flatten it

```bash
git clone --depth 1 \
  https://github.com/Abyss-W4tcher/volatility3-symbols.git \
  ~/.cache/pakunoda/volatility3-symbols

mkdir -p ~/.cache/pakunoda/isf_profiles
find ~/.cache/pakunoda/volatility3-symbols -name '*.json.xz' \
  -exec cp -n {} ~/.cache/pakunoda/isf_profiles/ \;
```

**The flattening step is not optional.** The upstream repository stores profiles
in a nested tree (`Debian/amd64/2.6.32/5/Debian_2.6.32-5-amd64_….json.xz`), but
pakunoda resolves a donor as `~/.cache/pakunoda/isf_profiles/<filename>` — bare
filename, no subdirectories. Point it at an unflattened clone and every load
fails. A cache whose payload sits in the nested tree will select a donor and then
refuse it, which looks like a selection bug and is not one.

Once flattened you can delete the clone's working tree if you want the space back,
but keep it until step 2 is done — the manifest is built by walking it.

### 2. Build the manifest

```bash
python experiments/harvest_profiles.py \
  --repo-dir ~/.cache/pakunoda/volatility3-symbols \
  --arch-filter amd64 \
  --skip-verify
```

This does no network I/O. It walks the directory you point it at, filters by
architecture, and writes `~/.cache/pakunoda/profile_manifest.json` (override with
`--output`). Drop `--skip-verify` to have it decompress five random profiles as a
sanity check.

Two things to know:

- **It overwrites the manifest.** Running it again with `--arch-filter arm64` will
  replace the amd64 index rather than add to it. Write each architecture to its own
  `--output` path if you intend to combine them.
- **It does not record banners.** The `exact_banner` tier compares a stored banner
  string against the dump's, and a manifest built this way has no banner field, so
  that tier can never fire. Selection still works through `exact_release`,
  `nearest_build` and `closest_version` — you simply lose the one tier that could
  have proven an exact build match. The reference cache used during development was
  built by an ad-hoc script that also recorded banners; that script is not in this
  repository, so a cache you build today runs at the lower three tiers.

### 3. Check it

```bash
python - <<'EOF'
import json, pathlib
cache = pathlib.Path.home() / ".cache/pakunoda"
m = json.load(open(cache / "profile_manifest.json"))
profiles = m["profiles"]
isf = cache / "isf_profiles"
present = sum(1 for p in profiles
              if (pathlib.Path(p["isf_path"]).expanduser() if p.get("isf_path")
                  else isf / p["filename"]).exists())
print(f"manifest entries: {len(profiles)}")
print(f"payload files resolvable: {present}")
print(f"with banner (enables exact_banner tier): {sum(1 for p in profiles if p.get('banner'))}")
EOF
```

`payload files resolvable` should equal `manifest entries`. If it is zero or far
short, you skipped or botched the flattening in step 1.

To exercise the donor path end to end on a dump that *does* have BTF, force it:

```bash
pakunoda extract my-dump.lime --no-btf -o /tmp/donor-test.isf.json
```

`--no-btf` skips BTF scanning and drives the profile-selection fallback. It exists
for exactly this kind of testing, and for pre-BTF kernels.

## ARM64 donors (advanced)

The upstream symbol collection is overwhelmingly x86-64. Building an ARM64 donor
set means producing the ISFs yourself from Ubuntu debug packages:

```bash
python experiments/harvest_arm64_ddeb.py --dry-run
```

It downloads `linux-image-*-dbgsym` DDEBs from `ddebs.ubuntu.com` (public,
anonymous, no credentials), extracts `vmlinux`, and runs `dwarf2json` over it. You
need a `dwarf2json` binary on `PATH`, plus `dpkg-deb` (or `ar` and `tar` on macOS).
Real DDEBs run about 1.8 GB each, so start with `--dry-run` to see what a given
filter selects before committing the bandwidth.

## Known limitations

**`experiments/profiles/arm64/manifest.json` is not portable — do not merge it.**
That file is tracked in git and holds 168 ARM64 entries, but every one carries an
absolute `isf_path` under `/Users/danielbaier/…`, and the `.json.xz` donors it
points at are gitignored and therefore absent from any clone. Merging it into a
fresh cache (via `experiments/merge_arm64_manifest.py`) produces 168 entries
pointing at files that will never exist on your machine. The merge tool does check
for existence and skips dangling entries, so a merge on a clean checkout should
add nothing — but there is no reason to run it.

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

**Corrupt-but-present BTF never reaches the cache.** The donor path is entered when
*no BTF blob is located at all* (or when you pass `--no-btf`). If blobs are found
but none parse, pakunoda reports a BTF parse failure instead of falling back to a
donor.
