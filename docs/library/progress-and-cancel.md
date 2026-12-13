# Progress and cancellation

Depending on the image and the recovery method that succeeds, extraction can take a few seconds
or many minutes. Use the following arguments to `extract_isf` to monitor progress, cancel a job
or limit its duration.

| Keyword | Type | Effect |
|---|---|---|
| `progress` | `StageProgress = Callable[[str, float], None]` | Pakunoda calls this function once at each stage boundary. |
| `cancel` | `CancelRequested = Callable[[], bool]` | Pakunoda checks this predicate at every checkpoint. A true result stops the run if no profile exists yet. |
| `timeout_s` | `float` | Time limit in seconds. |

For type annotations, you can import both aliases with
`from pakunoda import StageProgress, CancelRequested`. The imports are optional. Any callable
with the corresponding signature works.

```mermaid
sequenceDiagram
    participant C as Caller
    participant P as extract_isf
    C->>P: extract_isf(path, progress, cancel, timeout_s)
    loop each stage
        P->>P: cancel()? deadline passed?
        P->>C: progress(stage, elapsed)
        P->>P: run stage (polls cancel inside long scans)
    end
    P-->>C: PipelineResult
```

## Progress

Just before each stage starts, Pakunoda calls `progress(stage, elapsed_seconds)` on the calling
thread. The second argument gives the number of seconds since extraction began. Since the
pipeline can skip or repeat stages depending on the image, the elapsed time does not indicate
the fraction of work completed.

If the callback raises an exception, Pakunoda logs it and continues the run.

```python
import pakunoda

def show(stage: str, elapsed: float) -> None:
    print(f"[{elapsed:6.1f}s] {stage}")

result = pakunoda.extract_isf("memdump.lime", progress=show)
```

The following timings illustrate a run on the x86_64 Ubuntu 22.04 capture from the
[Quickstart](../usage/quickstart.md).

```text
[   0.0s] viability
[   0.0s] discovery_wave
[   9.7s] btf_scan
[  12.2s] btf_parse
[  14.2s] vmcoreinfo
[  15.5s] kallsyms
...
[  16.1s] isf_generate
[  16.6s] isf_validate
```

Use stage names for display only. The stages that run and their order depend on the image, so
your code must not rely on either.

## Cancel

`cancel` takes no arguments. Pakunoda polls it at each stage boundary, at the start of each scan
and repeatedly during the [BTF](../reference/glossary.md#btf) and
[kallsyms](../reference/glossary.md#kallsyms) sweeps. Since these sweeps may call the predicate
frequently, use a fast function that never raises an exception, such as
`threading.Event().is_set`.

```python
import threading

import pakunoda

stop = threading.Event()
threading.Timer(5.0, stop.set).start()   # stands in for a "Cancel" button

result = pakunoda.extract_isf("memdump.lime", progress=show, cancel=stop.is_set)
```

The following output shows illustrative timings.

```pycon
>>> result.success, result.timed_out
(False, False)
>>> result.errors[0]
"Cancelled by the caller after 4.9s, during 'BTF candidate validation'. No profile was written."
```

After cancellation, the function returns normally. The result has `success` set to False,
`cancelled` set to True and `timed_out` set to False. The first error starts with
`"Cancelled by the caller"`. Once Pakunoda has built a profile, it ignores `cancel` and returns
the profile even if the caller requests cancellation.

To keep the main thread free, call `extract_isf` from a worker thread or a `concurrent.futures`
executor. Set the event from the UI thread. In this setup, the worker thread also runs the
`progress` callback.

## Timeout

`timeout_s` corresponds to the configuration field `scan_timeout_seconds` and the CLI option
`--timeout`. By default, there is no timeout. The example uses illustrative timings.

```pycon
>>> result = pakunoda.extract_isf("memdump.lime", timeout_s=3)
>>> result.success, result.timed_out
(False, True)
>>> result.errors[0]
"Timed out after 4.2s (limit 3.0s), before stage 'btf_scan'. ..."
```

Pakunoda checks the deadline at the same checkpoints as `cancel`. Consequently, the run may
continue briefly after the deadline. Pakunoda cannot interrupt an individual pattern search over
the image, and [donor](../reference/glossary.md#donor) downloads use a separate socket timeout.
If you need a hard time limit, run the extraction in a subprocess.

If you supply different values for `timeout_s` and `scan_timeout_seconds`, the call raises
`ValueError`.

```pycon
>>> pakunoda.extract_isf("memdump.lime", timeout_s=60, scan_timeout_seconds=120)
ValueError: timeout_s=60 conflicts with scan_timeout_seconds=120; pass one of them
```

## Telling the outcomes apart

| Outcome | `success` | `cancelled` | `timed_out` | `errors[0]` |
|---|---|---|---|---|
| Profile built | True | False | False | (empty list), or a `Validation: ` line |
| Cancelled | False | True | False | starts with `Cancelled by the caller` |
| Timed out | False | False | True | starts with `Timed out after` |
| [Declined](../reference/glossary.md#decline-refusal) or failed | False | False | False | the reason |

Volatility 3 may reject a profile even after a successful extraction. Check
`result.loadability.loadable` before you pass the profile to another tool.
