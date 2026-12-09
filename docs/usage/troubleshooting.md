# Troubleshooting

## Exit codes

Every code below is defined in
[`src/pakunoda/cli.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py).

| Code | Meaning | Returned by |
|---|---|---|
| 0 | Success | all commands |
| 1 | Warnings under `--strict` | `validate` |
| 2 | No profile was produced; nothing is written | `extract`, `inspect-btf` (not [BTF](../reference/glossary.md#btf) at all) |
| 2 | The file is an [ISF](../reference/glossary.md#isf) and it is invalid | `validate` |
| 3 | Volatility 3 cannot load the profile; `extract` writes it all the same | `extract`, `validate`, `inspect-btf` (BTF that does not parse) |
| 4 | `--timeout` passed; nothing is written | `extract` |
| 5 | The argument is not an ISF profile (for example a memory dump given to `validate`, or a text file) | `validate`, `info` |
| 6 | The file is a memory dump that cannot be read (mmap failure, or a capture shorter than its declared extents) | `info`, and [donor](../reference/glossary.md#donor) commands that read a dump |
| 7 | A donor command refused its input. The list below the table names the causes. | `register-donor`, `donor add`, `donor fetch`, `donor sync`, `donor list` |

A donor command exits 7 for one of these causes:

- an unknown `--arch`;
- no [banner](../reference/glossary.md#banner-linux-banner), no kernel release in the banner, or a banner of another build;
- a `module.dwarf` that lacks a type Volatility needs;
- a [profile manifest](../reference/glossary.md#profile-manifest) that cannot be read, is not manifest-shaped or cannot be written;
- no matching donor;
- a fetch that could not happen.

Click, the command-line library, also exits 2 on a usage error, for example an
unknown option or a path that does not exist.

For `extract`, exit 2 and 3 mean different things on purpose. After a 3 there is a
file worth inspecting; after a 2 there is none.

## Common declines

### "No BTF blob found and all fallbacks failed"

The kernel has no BTF and no fallback produced a profile it could check. The
message names what the run did find, and each warning below it names one leg's
reason. A typical case is a pre-BTF 32-bit x86 kernel with no matching donor:

```text
Extraction failed:
  Error: No BTF blob found and all fallbacks failed. This run located linux_banner, vmcoreinfo; ...
  The layout-recovery leg declined: linux.pslist.PsList contract unmet: task_struct.cred, ...
  ...
  Warning: Profile 'Ubuntu_3.13.0-100-generic_3.13.0-100.147_i386.json.xz' was matched at tier
  'closest_version', which scores version proximity and never establishes the i386 build flavour; ...
  Profile refused
```

What to try:

1. Without `--offline`, let the run fetch a donor. See [Donor profiles](donors.md).
2. If you have a Volatility 2 profile for this exact kernel, register it with
   `register-donor`, passing both `module.dwarf` and `System.map`.
3. `--allow-unvalidated-profile` keeps a near-miss donor for inspection only. Its
   offsets are unreliable.

### "No kernel artifact was found at all"

```text
  Error: No BTF blob found and all fallbacks failed. This run located nothing; ...
  No kernel artifact was found at all, which points at the capture rather than the kernel:
  verify the dump holds real memory.
```

The image holds no Linux banner, BTF or [kallsyms](../reference/glossary.md#kallsyms). Possible
causes are another operating system, an encrypted or compressed file, and a failed
capture. Run `pakunoda info <dump>`. Check the format and the segments that it prints.

### All pages identical

A pre-flight rejects images whose pages are all the same, which is what a failed
acquisition looks like. `--skip-viability-check` forces the scan anyway.

### "Could not detect architecture; defaulting to x86_64"

Pass `--arch` (`x86_64`, `aarch64`, `x86_32`, ...).

### PAE 32-bit x86 kernels

Pakunoda [declines](../reference/glossary.md#decline-refusal) the page-table walk on a
[PAE](../reference/glossary.md#pae) kernel instead of approximating it. It reports the decline as
a capability gap.

## Profile written, but plugins fail

Read the *ISF document check* table that `extract` and `validate` print. A
`BROKEN` row names the member or symbol the plugin needs and the profile lacks.
Re-run with `-v` for every missing item. For example, a 2.6.26 kernel has no
[`task_struct.cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114),
which first appears in 2.6.29
([`cred`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/sched.h#L1243)). The
check therefore reports `linux.pslist` as `BROKEN`. `linux.lsmod` does not read `cred`, so it
can still be `COMPLETE`.

If Volatility 3 shows errors or no rows after you regenerate a profile:

- Delete `~/.cache/volatility3/identifier.cache`.
- Keep only one ISF for this kernel under the `-s` directory.
- Use a Volatility 3 recent enough for the kernel.
- For a headerless raw image, use `--single-location`, not `-f`. See
  [Raw dumps and containers](raw-dumps.md).
