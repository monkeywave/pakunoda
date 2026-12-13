# Troubleshooting

## Exit codes

[`src/pakunoda/cli.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py)
defines the following exit codes.

| Code | Meaning | Returned by |
|---|---|---|
| 0 | Success | all commands |
| 1 | Warnings under `--strict` | `validate` |
| 2 | The command produced no profile and wrote no file | `extract`, `inspect-btf` (input contains no [BTF](../reference/glossary.md#btf)) |
| 2 | The file is an invalid [ISF](../reference/glossary.md#isf) | `validate` |
| 3 | Volatility 3 cannot load the profile. `extract` still writes the file. | `extract`, `validate`, `inspect-btf` (BTF that does not parse) |
| 4 | The run exceeded `--timeout` and wrote no file | `extract` |
| 5 | The input is not an ISF profile (e.g. a memory dump passed to `validate` or a text file) | `validate`, `info` |
| 6 | The command cannot read the dump because mmap failed or the capture is shorter than its declared extents | `info` and [donor](../reference/glossary.md#donor) commands that read a dump |
| 7 | A donor command rejected its input for one of the reasons listed below | `register-donor`, `donor add`, `donor fetch`, `donor sync`, `donor list` |

A donor command returns 7 in any of the following cases.

- The value of `--arch` is unknown.
- The [banner](../reference/glossary.md#banner-linux-banner) is missing, omits the kernel
  release or identifies a different build.
- The `module.dwarf` file lacks a type that Volatility requires.
- The command cannot read or write the
  [profile manifest](../reference/glossary.md#profile-manifest), or its structure is invalid.
- No donor matches the image.
- The command could not fetch the donor.

Click, the command-line library, also returns 2 for usage errors such as an unknown option or a
path that does not exist.

For `extract`, the distinction between 2 and 3 determines whether you have a file to inspect.
Exit code 3 leaves a profile on disk. Exit code 2 produces none.

## Common declines

### "No BTF blob found and all fallbacks failed"

The kernel lacks BTF, and none of the fallbacks produced a profile that Pakunoda could check.
The error lists the artefacts found in the image. Each warning explains why a particular
recovery step failed. The following example shows a 32-bit x86 kernel that predates BTF and has
no matching donor.

```text
Extraction failed:
  Error: No BTF blob found and all fallbacks failed. This run located linux_banner, vmcoreinfo; ...
  The layout-recovery leg declined: linux.pslist.PsList contract unmet: task_struct.cred, ...
  ...
  Warning: Profile 'Ubuntu_3.13.0-100-generic_3.13.0-100.147_i386.json.xz' was matched at tier
  'closest_version', which scores version proximity and never establishes the i386 build flavour; ...
  Profile refused
```

Try the following steps.

1. Omit `--offline` to let Pakunoda fetch a donor. See [Donor profiles](donors.md).
2. If you have a Volatility 2 profile for this exact kernel, register it with
   `register-donor`, passing both `module.dwarf` and `System.map`.
3. Use `--allow-unvalidated-profile` only to inspect a donor that almost matches. Its offsets
   are unreliable.

### "No kernel artifact was found at all"

```text
  Error: No BTF blob found and all fallbacks failed. This run located nothing; ...
  No kernel artifact was found at all, which points at the capture rather than the kernel:
  verify the dump holds real memory.
```

Pakunoda found no Linux banner, BTF or [kallsyms](../reference/glossary.md#kallsyms). The image
may come from another operating system, the file may be encrypted or compressed, or the
acquisition may have failed. Run `pakunoda info <dump>` and check the reported format and
segments.

### All pages identical

If all pages are identical, the initial check rejects the image because this pattern can
indicate a failed acquisition. Use `--skip-viability-check` to run the scan anyway.

### "Could not detect architecture; defaulting to x86_64"

Specify the architecture with `--arch` (e.g. `x86_64`, `aarch64` or `x86_32`).

### PAE 32-bit x86 kernels

On a [PAE](../reference/glossary.md#pae) kernel, Pakunoda
[declines](../reference/glossary.md#decline-refusal) the page-table walk and reports a
capability gap. It does not approximate the translation.

## Profile written, but plugins fail

Read the *ISF document check* table in the output of `extract` or `validate`. Each `BROKEN` row
identifies a required member or symbol missing from the profile. Run the command again with `-v`
to list all missing items.

For example, kernel 2.6.26 lacks
[`task_struct.cred`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1114),
which first appeared in 2.6.29
([`cred`](https://elixir.bootlin.com/linux/v2.6.29/source/include/linux/sched.h#L1243)). The
check therefore marks `linux.pslist` as `BROKEN`. Since `linux.lsmod` does not read `cred`, it
can still be `COMPLETE`.

If Volatility 3 reports errors or returns no rows after you regenerate a profile, check the
following points.

- Delete `~/.cache/volatility3/identifier.cache`.
- Keep only one ISF for this kernel under the `-s` directory.
- Use a release of Volatility 3 that supports the kernel in the image.
- For a headerless raw image, replace `-f` with `--single-location`. See
  [Raw dumps and containers](raw-dumps.md).
