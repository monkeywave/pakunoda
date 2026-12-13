# MemDiver integration

MemDiver is a memory analysis workbench that integrates Pakunoda in two ways. It calls
`extract_isf` as one of several *providers* that can supply a kernel profile for an image. For
individual analyses, it calls the [probes](probes.md) directly. You can adapt both approaches to
your own tools.

## A profile provider chain

Repeating the full extraction each time you open an image can be expensive. MemDiver queries a
sequence of providers and stops as soon as one returns a profile.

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

MemDiver performs the inexpensive lookups first. It then tries Pakunoda before searching
Volatility's own symbol directories. If extraction succeeds, the provider caches the profile so
that MemDiver can reuse it the next time it opens the same image.

## The Pakunoda provider

This example shows how to implement MemDiver's rules in a generic provider. The code is
illustrative and does not reproduce MemDiver's implementation.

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

The provider follows four rules.

1. **Keep Pakunoda optional.** Import the package inside `resolve`. If the package is missing,
   the provider records the reason for the miss and the chain continues.
2. **Record each [decline](../reference/glossary.md#decline-refusal) as a miss.** When
   extraction stops early, `extract_isf` returns a result without raising an exception. The
   provider reads `success` and `errors` and passes the reason to the chain. If every provider
   misses, the chain displays all the reasons.
3. **Stop the chain on cancellation.** A user who selects Cancel expects the work to stop. If a
   message in `errors` starts with `"Cancelled by the caller"`, the provider raises `Cancelled`
   to prevent the next provider from starting.
4. **Check loadability.** Even if `success` is True, Volatility may reject the profile. The
   provider inspects `loadability` and records a miss with the explanation from
   `loadability.reason` if Volatility cannot load the profile.

Store `pakunoda.__version__` alongside the cached file so you can invalidate the cache after an
upgrade.

## Wiring progress and cancel through a job

MemDiver runs extraction as a background job. The job supplies its progress reporter and
cancellation flag to the chain, which forwards both to the Pakunoda provider.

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

See [Progress and cancellation](progress-and-cancel.md) for the requirements of both callbacks.

## Probes as analysis tools

For interactive analysis, MemDiver opens the image once per session and calls individual probes
without building a profile. It retains the results for the
[banner](../reference/glossary.md#banner-linux-banner),
[kallsyms](../reference/glossary.md#kallsyms) and
[`init_task`](../reference/glossary.md#init-task) throughout the session.

- Open the image with `open_dump` and close it when the session ends.
- Call `best_banner` to identify the kernel and obtain an initial estimate of the architecture.
- Use `scan_vmcoreinfo` to retrieve the [vmcoreinfo](../reference/glossary.md#vmcoreinfo) note
  for `find_init_task` and the architecture [self-test](../reference/glossary.md#self-test)
  described below.
- Pass the banner offset to `scan_kallsyms` as a hint.
- Call `find_init_task` once per session with the runtime symbols from kallsyms and the note.
  MemDiver walks `task_struct` only from a `verified` base.
- Use `find_page_table_root` to locate the DTB.

If the user omits the architecture and neither the banner nor the ELF header identifies it,
MemDiver tests both candidates. It calls `find_page_table_root` once for `x86_64` and once for
`aarch64`. MemDiver accepts the result only if exactly one candidate yields a `verified` root.

This test works because the format of a page-table entry depends on the architecture. With the
wrong format, the walk fails to reproduce the mapping of `init_task`. A verified root therefore
provides evidence for the selected architecture. The example below also tests `x86_32`.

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

MemDiver also imports internal modules to parse [BTF](../reference/glossary.md#btf), carve
[`__ksymtab`](../reference/glossary.md#ksymtab) and validate the
[ISF](../reference/glossary.md#isf). See [API stability](stability.md) for a list of these
interfaces and the limitations on their stability.
