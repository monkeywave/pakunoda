# Progress and cancellation

An extraction can take from seconds to many minutes, depending on the image and
the leg that answers. `extract_isf` takes three job controls so a caller can show
progress, stop a run, or bound it:

| Keyword | Type | Effect |
|---|---|---|
| `progress` | `StageProgress = Callable[[str, float], None]` | Called once per stage boundary. |
| `cancel` | `CancelRequested = Callable[[], bool]` | Polled at every checkpoint; true stops the run. |
| `timeout_s` | `float` | Seconds before the run stops. |

The package exports both type aliases for annotations
(`from pakunoda import StageProgress, CancelRequested`). You do not need to
import them; any matching callable works.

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

Pakunoda calls `progress(stage, elapsed_seconds)` on the calling thread, just before
the named stage starts. The second argument is seconds since the run began. It is
**not** a fraction done: the run skips or repeats stages per image, so there is no
honest fraction to report. Pakunoda logs and ignores an exception that the callback
raises; it never fails the run.

```python
import pakunoda

def show(stage: str, elapsed: float) -> None:
    print(f"[{elapsed:6.1f}s] {stage}")

result = pakunoda.extract_isf("memdump.lime", progress=show)
```

On the x86_64 Ubuntu 22.04 capture from the [Quickstart](../usage/quickstart.md)
(illustrative timings):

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

Stage names are for display. Their set and order depend on the image. Do not
write code that depends on them.

## Cancel

`cancel` is a zero-argument predicate. Pakunoda polls it at every stage boundary,
when each scanner starts, and inside the [BTF](../reference/glossary.md#btf) and
[kallsyms](../reference/glossary.md#kallsyms) sweeps. The sweeps can poll it very
often. Keep it cheap. Make sure that it never raises.
`threading.Event().is_set` is the intended shape.

```python
import threading

import pakunoda

stop = threading.Event()
threading.Timer(5.0, stop.set).start()   # stands in for a "Cancel" button

result = pakunoda.extract_isf("memdump.lime", progress=show, cancel=stop.is_set)
```

The output below shows illustrative times:

```pycon
>>> result.success, result.timed_out
(False, False)
>>> result.errors[0]
"Cancelled by the caller after 4.9s, during 'BTF candidate validation'. No profile was written."
```

A cancelled run returns normally. `success` is False, `cancelled` is True,
`timed_out` stays False, and the first error starts with `"Cancelled by the caller"`.
Once the run has built a profile, Pakunoda ignores `cancel`, so the run still returns
that profile after a late cancel.

To run the extraction off the main thread, call `extract_isf` from a worker thread
(or a `concurrent.futures` executor). Set the event from the UI thread. The
`progress` callback then runs on the worker thread.

## Timeout

`timeout_s` is the same setting as the `scan_timeout_seconds` config field and the
CLI's `--timeout`. It is off by default. The output below shows illustrative
times:

```pycon
>>> result = pakunoda.extract_isf("memdump.lime", timeout_s=3)
>>> result.success, result.timed_out
(False, True)
>>> result.errors[0]
"Timed out after 4.2s (limit 3.0s), before stage 'btf_scan'. ..."
```

Pakunoda checks the deadline at the same checkpoints as `cancel`, so a run stops
shortly after the limit, not exactly on it. Pakunoda cannot interrupt one pattern
search over the image, and [donor](../reference/glossary.md#donor) downloads have
their own socket timeout.
For a hard bound, run the extraction in a subprocess.

Passing `timeout_s` together with a different `scan_timeout_seconds` raises
`ValueError`:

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

A built profile can still be one Volatility 3 refuses. Check
`result.loadability.loadable` before you pass the profile to another tool.
