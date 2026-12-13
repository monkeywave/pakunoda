# Library

You can use Pakunoda from Python or from the command line. A single call to `extract_isf` runs
the same pipeline as `pakunoda extract` and returns a
[`PipelineResult`](api/pipeline-result.md). If you need only the
[banner](../reference/glossary.md#banner-linux-banner), the
[kallsyms](../reference/glossary.md#kallsyms) table or the location of
[`init_task`](../reference/glossary.md#init-task), use the [probes](probes.md) to avoid a full
extraction.

## Install

Follow the instructions in [Install](../usage/install.md). The library uses the same
dependencies as the command.

```bash
pip install -e .
```

`import pakunoda` does not load the scanners. They load when you first use `pakunoda.probes`,
call `extract_isf` or invoke `isf.generate_isf`.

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

The following example shows illustrative results for a [LiME](../reference/glossary.md#lime)
capture of an x86_64 Ubuntu 22.04 system running kernel 5.15 with
[BTF](../reference/glossary.md#btf) enabled.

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

The file contains a standard [ISF](../reference/glossary.md#isf). Use `-s` to pass its directory
to Volatility 3. The output below is illustrative.

```console
$ python vol.py -q -s symbols -f memdump.lime linux.pslist.PsList
OFFSET (V)      PID  TID  PPID  COMM      ...
0x9fc341243080  1    1    0     systemd   ...
0x9fc341246100  2    2    0     kthreadd  ...
```

## What the result carries

The table describes the fields you can use in your application. For the full list, see
[`PipelineResult`](api/pipeline-result.md).

| Field | Meaning |
|---|---|
| `success` | The run produced an ISF document. |
| `isf_json` | The ISF as a `dict`, or `None`. Serialise it with `json.dumps`. |
| `errors` | Messages that explain why the run failed or [declined](../reference/glossary.md#decline-refusal). Even a successful run can include `Validation: ` messages here. |
| `warnings` | Non-fatal findings. |
| `validation_findings` | One `Finding` for each `Validation: ` line in `errors` and `warnings`, in the same order. Names of the form `isf.*` identify built-in checks. All other names refer to your advisory [checks](checks.md#checks-during-extraction). |
| `timed_out` | The run exceeded its `timeout_s` deadline. |
| `cancelled` | The `cancel` predicate stopped the run. |
| `loadability` | Indicates whether Volatility 3 can load the profile. If Pakunoda assessed the profile, inspect `.loadable` and `.reason`. Otherwise, the value is `None`. |
| `kernel_version`, `banner_bytes` | The kernel release and the selected `linux_banner`. |
| `measured_arch` | The architecture that Pakunoda identified (`"x86_64"`, `"aarch64"`, `"x86_32"`, ...). |
| `kaslr_shift` | The virtual [KASLR](../reference/glossary.md#kaslr) [slide](../reference/glossary.md#slide) (runtime VA minus link VA). A value of `0` indicates zero displacement. `None` means that no step reported a slide. |
| `init_task` | The location of `init_task` and its verification status (`phys`, `va_to_pa_delta`, [link-frame](../reference/glossary.md#link-frame) `va` and `verified`). |
| `paging` | The kernel page-table root as a [`PagingResult`](api/probes.md). |
| `metadata` | Details for each step, keyed by name. Use them for logging. The schema can change. |
| `timings` | Seconds per stage. |

The fields `kaslr_shift`, `init_task` and `paging` report the results of individual steps. Each
is `None` if the run could not establish the corresponding value. Their presence does not change
the profile.

!!! note "`success` is not `loadable`"
    `success` indicates that Pakunoda built a document. `loadability` tells you whether
    Volatility 3 will accept it. Check both before passing the profile to another tool, as shown
    in the [MemDiver example](memdiver-integration.md).

## Logging

Pakunoda uses the standard `logging` module and attaches a `logging.NullHandler` to the
`pakunoda` logger. Unless you configure logging in your application, no log messages appear on
stderr.

Findings that affect the result appear in `result.warnings` and `result.errors`. The log also
contains diagnostics that do not appear in either list. For example, it identifies the
[donor](../reference/glossary.md#donor) catalogue that Pakunoda consulted. To see these
messages, configure logging in your application, e.g. with
`logging.basicConfig(level=logging.WARNING)`. The CLI configures logging automatically.

## Options

`extract_isf(dump_path, arch="auto", *, config=None, progress=None, cancel=None, timeout_s=None, checks=None, **kwargs)`.

- Set `arch` to specify the architecture instead of detecting it from the image.
- Use `progress`, `cancel` and `timeout_s` to control a job. See
  [Progress and cancellation](progress-and-cancel.md).
- Pass `checks` to run your own validation checks on the profile after a successful extraction.
  With `None`, Pakunoda runs the registered checks. Their findings are advisory. See
  [Checks during extraction](checks.md#checks-during-extraction).
- Additional keywords override [`PakunodaConfig`](api/config.md) fields. For example,
  `offline=True` disables network access. You can also specify `skip_donor=True` or
  `skip_btf=True`.
- To reuse a prepared [`PakunodaConfig`](api/config.md), pass it as `config`. Keyword arguments
  still override its fields, while `arch="auto"` preserves `config.arch`.

```python
result = pakunoda.extract_isf("memdump.img", offline=True, skip_donor=True)

config = pakunoda.PakunodaConfig(offline=True, skip_donor=True)
result = pakunoda.extract_isf("memdump.img", config=config)
```

## Errors and declines

You can run `extract_isf` as a background job. If the file is missing, the run times out, the
caller cancels it or Pakunoda cannot build a profile for the kernel, the function returns a
`PipelineResult` without raising an exception. In each case, `success` is False and `errors`
gives the reason.

In this example, Pakunoda declines to build a profile for a 32-bit Debian 5 image (kernel
2.6.26, no BTF and no cached donor).

```pycon
>>> result = pakunoda.extract_isf("memdump.img", offline=True)
>>> result.success, result.timed_out, result.kernel_version
(False, False, '2.6.26-2-686')
>>> result.errors[0]
'No BTF blob found and all fallbacks failed. ... The layout-recovery leg declined:
 linux.pslist.PsList contract unmet: task_struct.cred, cred.uid, ...'
```

Even when extraction stops at this point, the result retains earlier findings such as
`kernel_version` and `paging`. See [Donor profiles](../usage/donors.md) for how to supply a
profile for such a kernel.

Two argument errors raise exceptions before the scan starts.

| Exception | Cause |
|---|---|
| `ValueError` | `timeout_s` and `scan_timeout_seconds` are both given with different values, or `arch` and `config.arch` name different architectures. |
| `TypeError` | A keyword is not a `PakunodaConfig` field. |

## Next

- Use [Probes](probes.md) to obtain individual results without a full extraction.
- See [Progress and cancellation](progress-and-cancel.md) to run `extract_isf` as a job.
- [MemDiver integration](memdiver-integration.md) shows how to use Pakunoda as a profile
  provider.
- [API stability](stability.md) describes which interfaces you can rely on.
