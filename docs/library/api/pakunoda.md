# `pakunoda`

The top-level package. `import pakunoda` is cheap; every name below except
`extract_isf` and `__version__` is imported on first access.

| Name | Kind |
|---|---|
| `extract_isf` | function, below |
| `__version__` | version string |
| `probes` | module, see [`pakunoda.probes`](probes.md) |
| `PagingResult` | dataclass, see [`pakunoda.probes`](probes.md#pakunoda.probes.PagingResult) |
| `PipelineResult` | dataclass, see [`PipelineResult`](pipeline-result.md) |
| `StageProgress` | type alias `Callable[[str, float], None]`, see [Progress and cancellation](../progress-and-cancel.md) |
| `CancelRequested` | type alias `Callable[[], bool]`, see [Progress and cancellation](../progress-and-cancel.md) |

::: pakunoda.extract_isf
    options:
      show_root_heading: true
      show_root_full_path: true
      heading_level: 2
