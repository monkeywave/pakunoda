# MemDiver integration

MemDiver, a memory-analysis workbench, embeds Pakunoda in two ways. It uses
`extract_isf` as one *provider* in a chain that finds a kernel profile for an
image. And it calls the [probes](probes.md) as individual analysis tools. This
page shows both patterns in a generic form you can adapt to your own tool.

## A profile provider chain

A consumer rarely wants to run a full extraction every time it opens an image.
MemDiver resolves a profile through a chain of providers and stops at the first
hit:

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    E[explicit ISF<br/>from the user] -->|miss| D[selected draft]
    D -->|miss| C[cache<br/>keyed by image hash]
    C -->|miss| P[Pakunoda<br/>extract_isf]
    P -->|miss| V[Volatility 3<br/>symbol dirs]
    V -->|miss| F[error listing<br/>every attempt]
    P -->|hit| W[write to cache]
```

Pakunoda sits after the cheap lookups and before Volatility's own symbol
directories. The provider writes a successful extraction to the cache, so the next
open of the same image is a cache hit.

## The Pakunoda provider

The provider below follows the rules MemDiver applies. It is a sketch, not
MemDiver's code.

```python
import hashlib
import json
from pathlib import Path


class Cancelled(Exception):
    """The user stopped the extraction; the chain must stop too."""


class PakunodaProvider:
    name = "pakunoda"

    def __init__(self, cache_dir: Path, progress=None, cancel=None):
        self.cache_dir = cache_dir
        self.controls = {k: v for k, v in (("progress", progress), ("cancel", cancel)) if v}
        self.cancel = cancel
        self.last_reason = ""

    def resolve(self, image: Path, image_sha256: str) -> Path | None:
        try:
            import pakunoda
        except ImportError:
            return self._miss("pakunoda is not installed")

        result = pakunoda.extract_isf(image, **self.controls)

        if any(e.startswith("Cancelled by the caller") for e in result.errors):
            raise Cancelled()
        if not result.success or not result.isf_json:
            return self._miss("; ".join(result.errors) or "no reason given")
        if result.loadability is not None and not result.loadability.loadable:
            return self._miss(result.loadability.reason)

        out = self.cache_dir / image_sha256 / "pakunoda.isf.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.isf_json))
        (out.parent / "provenance.json").write_text(json.dumps({
            "producer": "pakunoda",
            "pakunoda_version": pakunoda.__version__,
            "kernel_version": result.kernel_version,
        }))
        return out

    def _miss(self, reason: str) -> None:
        self.last_reason = reason
        return None
```

Four rules define the design.

1. **Pakunoda is optional.** The import happens inside `resolve`. When the package
   is missing, the provider is a miss with a clear reason, and the rest of the chain
   still runs.
2. **A [decline](../reference/glossary.md#decline-refusal) is a miss, not an exception.**
   `extract_isf` does not raise for a run that stops early, so the provider reads
   `success` and `errors` and passes the reason to the chain. The chain collects these
   reasons and shows them all when every provider misses.
3. **A cancel is not a miss.** If the user pressed Cancel, a move to the next
   provider would start new work that the user did not ask for. The provider finds the
   `"Cancelled by the caller"` prefix in `errors` and raises `Cancelled` instead.
4. **Built is not usable.** A profile with `success` True can still fail
   Volatility's load gates. The provider checks `loadability` and treats an
   unloadable profile as a miss, quoting `loadability.reason`.

Recording `pakunoda.__version__` next to the cached file lets you invalidate the
cache when you upgrade Pakunoda.

## Wiring progress and cancel through a job

MemDiver runs extraction as a background job. The job hands its own progress
reporter and its cancel flag to the chain, which passes them to the Pakunoda
provider:

```python
import threading
from pathlib import Path

stop = threading.Event()
job_log: list[str] = []
cache_dir = Path("profile-cache")

def on_stage(stage: str, elapsed: float) -> None:
    job_log.append(f"{elapsed:.1f}s {stage}")      # your UI or log

provider = PakunodaProvider(cache_dir, progress=on_stage, cancel=stop.is_set)
```

The rules for both callbacks are on [Progress and cancellation](progress-and-cancel.md).

## Probes as analysis tools

For interactive questions MemDiver does not build a profile. It opens the image
once per session and calls probes. It keeps the
[banner](../reference/glossary.md#banner-linux-banner),
[kallsyms](../reference/glossary.md#kallsyms) and
[`init_task`](../reference/glossary.md#init-task) answers for the session:

- `open_dump` once, closed when the session ends.
- `best_banner` for the kernel and a first guess at the architecture.
- `scan_vmcoreinfo` for the [vmcoreinfo](../reference/glossary.md#vmcoreinfo) note
  that `find_init_task` and the architecture
  [self-test](../reference/glossary.md#self-test) below take.
- `scan_kallsyms` with the banner offset as a hint.
- `find_init_task` once per session, with the kallsyms runtime symbols and the
  note. MemDiver walks `task_struct` only from a `verified` base.
- `find_page_table_root` for the DTB.

When the user names no architecture and neither the banner nor the ELF header
gives one, MemDiver runs a self-test. It runs `find_page_table_root` once per
candidate architecture, `x86_64` and `aarch64`. It accepts the answer only when
exactly one candidate gives a `verified` root. A wrong architecture decodes the
table entries in the wrong format, so its walk does not reproduce `init_task`'s
mapping. A verified root is therefore evidence, not a guess.

```python
from pakunoda import probes

def architecture_by_self_test(dump, candidates=("x86_64", "aarch64", "x86_32")):
    note = next(iter(probes.scan_vmcoreinfo(dump, candidates[0])), None)
    verified = []
    for name in candidates:
        root = probes.find_page_table_root(dump, name, vmcoreinfo=note)
        if root is not None and root.verified:
            verified.append(name)
    return verified[0] if len(verified) == 1 else None
```

MemDiver also imports internal modules, for example
[BTF](../reference/glossary.md#btf) parsing,
[`__ksymtab`](../reference/glossary.md#ksymtab) carving and the
[ISF](../reference/glossary.md#isf) validator. [API stability](stability.md) lists
them, with the warning that they can change.
