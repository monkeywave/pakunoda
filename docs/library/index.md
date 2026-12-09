# Library

Pakunoda is a Python package as well as a command. One call, `extract_isf`, runs
the same pipeline as `pakunoda extract` and returns a
[`PipelineResult`](api/pipeline-result.md). For single facts (the
[banner](../reference/glossary.md#banner-linux-banner), the
[kallsyms](../reference/glossary.md#kallsyms) table,
[`init_task`](../reference/glossary.md#init-task)) without a full extraction, use the
[probes](probes.md).

## Install

Install the package as in [Install](../usage/install.md). The library needs
nothing beyond the command's own dependencies:

```bash
pip install -e .
```

`import pakunoda` is cheap. The scanners load only when you first use
`pakunoda.probes`, call `extract_isf` or call `isf.generate_isf`.

## Build a profile

```python
import json
from pathlib import Path

import pakunoda

result = pakunoda.extract_isf(Path("memdump.lime"))

if result.success:
    Path("symbols").mkdir(exist_ok=True)
    Path("symbols/memdump.isf.json").write_text(json.dumps(result.isf_json))
else:
    print("no profile:", result.errors)
```

On an x86_64 Ubuntu 22.04 [LiME](../reference/glossary.md#lime) capture (kernel 5.15,
[BTF](../reference/glossary.md#btf) present), the result reads as follows (illustrative values):

```pycon
>>> result.success, result.kernel_version, result.measured_arch
(True, '5.15.0-173-generic', 'x86_64')
>>> hex(result.kaslr_shift)
'0x8800000'
>>> result.paging
PagingResult(pgd_phys=1451294720, levels=4, va_bits=48, page_size=4096,
             source='symbols:swapper_pg_dir', la57_source='vmcoreinfo', verified=True)
>>> result.loadability.loadable
True
```

The written file is an ordinary [ISF](../reference/glossary.md#isf). Pass its directory
to Volatility 3 with `-s` (illustrative output):

```console
$ python vol.py -q -s symbols -f memdump.lime linux.pslist.PsList
OFFSET (V)      PID  TID  PPID  COMM      ...
0x9fc341243080  1    1    0     systemd   ...
0x9fc341246100  2    2    0     kthreadd  ...
```

## What the result carries

The full field list is on the [`PipelineResult`](api/pipeline-result.md) page.
These are the ones a caller reads:

| Field | Meaning |
|---|---|
| `success` | The run produced an ISF document. |
| `isf_json` | The ISF as a `dict`, or `None`. Serialise it with `json.dumps`. |
| `errors` | Why the run failed or [declined](../reference/glossary.md#decline-refusal), as prose. A successful run can still hold `Validation: ` lines here. |
| `warnings` | Non-fatal findings. |
| `validation_findings` | One `Finding` per `Validation: ` line in `errors` and `warnings`, in order. Built-in checks are named `isf.*`; any other name is one of your advisory [checks](checks.md#checks-during-extraction). |
| `timed_out` | The run passed its `timeout_s` deadline. |
| `cancelled` | The `cancel` predicate stopped the run. |
| `loadability` | Whether Volatility 3 can load the profile at all. `None` means not assessed. `.loadable` and `.reason` say the rest. |
| `kernel_version`, `banner_bytes` | The kernel release and the `linux_banner` the run chose. |
| `measured_arch` | The architecture name the run resolved (`"x86_64"`, `"aarch64"`, `"x86_32"`, ...). |
| `kaslr_shift` | The virtual [KASLR](../reference/glossary.md#kaslr) [slide](../reference/glossary.md#slide) (runtime minus link VA). `None` means no step published one, which is not the same as `0`. |
| `init_task` | `init_task` as the run placed it: `phys`, `va_to_pa_delta`, [link-frame](../reference/glossary.md#link-frame) `va`, `verified`. |
| `paging` | The kernel page-table root as a [`PagingResult`](api/probes.md). |
| `metadata` | Per-step details keyed by name. Useful for logs, not a stable schema. |
| `timings` | Seconds per stage. |

`kaslr_shift`, `init_task` and `paging` are reports. The profile is the same with
or without them, and each is `None` when the run did not establish it.

!!! note "`success` is not `loadable`"
    `success` says that the run built a document. `loadability` says whether
    Volatility 3 will accept it. Before you pass the profile to another tool, check
    both, as in the [MemDiver example](memdiver-integration.md).

## Logging

Pakunoda logs through the standard `logging` module under the `pakunoda`
logger. It attaches a `logging.NullHandler` to that logger, so a caller that
configures no logging sees nothing on stderr. Findings that affect the result are in
`result.warnings` and `result.errors`. The log also carries diagnostics that Pakunoda
does not copy there, such as which [donor](../reference/glossary.md#donor) catalogue
the run consulted. To see them, configure logging in your application, for example
`logging.basicConfig(level=logging.WARNING)`. The CLI does this itself.

## Options

`extract_isf(dump_path, arch="auto", *, config=None, progress=None, cancel=None, timeout_s=None, checks=None, **kwargs)`.

- `arch` forces an architecture name instead of detecting it from the image.
- `progress`, `cancel` and `timeout_s` are the job controls. See
  [Progress and cancellation](progress-and-cancel.md).
- `checks` runs your validation checks over a successful run's profile;
  `None` runs the registered ones. They are advisory. See
  [Checks during extraction](checks.md#checks-during-extraction).
- Every other keyword is a [`PakunodaConfig`](api/config.md) field, for example
  `offline=True` (never reach the network), `skip_donor=True` or
  `skip_btf=True`.
- `config` takes a prepared [`PakunodaConfig`](api/config.md) instead. Keywords
  still override its fields, and `arch="auto"` keeps `config.arch`.

```python
result = pakunoda.extract_isf("memdump.img", offline=True, skip_donor=True)

config = pakunoda.PakunodaConfig(offline=True, skip_donor=True)
result = pakunoda.extract_isf("memdump.img", config=config)
```

## Errors and declines

`extract_isf` is built to run as a background job. It does **not** raise for a
run that stops early. For a missing file, a timeout, a cancel or a kernel that
Pakunoda cannot profile, `extract_isf` returns a `PipelineResult`. Its `success` is
False, and `errors` holds the reason.

A 32-bit Debian 5 image (kernel 2.6.26, no BTF, no donor cached) declines:

```pycon
>>> result = pakunoda.extract_isf("memdump.img", offline=True)
>>> result.success, result.timed_out, result.kernel_version
(False, False, '2.6.26-2-686')
>>> result.errors[0]
'No BTF blob found and all fallbacks failed. ... The layout-recovery leg declined:
 linux.pslist.PsList contract unmet: task_struct.cred, cred.uid, ...'
```

A declined run still records what it found (`kernel_version`, `paging`, and so
on). See [Donor profiles](../usage/donors.md) for how to give such a kernel a
profile.

Two mistakes in the call itself do raise, before any scan starts:

| Exception | Cause |
|---|---|
| `ValueError` | `timeout_s` and `scan_timeout_seconds` are both given with different values, or `arch` and `config.arch` name different architectures. |
| `TypeError` | A keyword is not a `PakunodaConfig` field. |

## Next

- [Probes](probes.md): single facts without a full extraction.
- [Progress and cancellation](progress-and-cancel.md): running `extract_isf` as a job.
- [MemDiver integration](memdiver-integration.md): Pakunoda as a profile provider.
- [API stability](stability.md): what you can rely on.
