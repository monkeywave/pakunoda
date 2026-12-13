# `pakunoda`

`import pakunoda` loads the top-level package and makes `extract_isf` and `__version__`
available immediately. To keep the initial import fast, the package loads each remaining name
when you first access it.

| Name | Kind |
|---|---|
| `extract_isf` | function, below |
| `__version__` | version string |
| `probes` | module, see [`pakunoda.probes`](probes.md) |
| `btf` | module, see [`pakunoda.btf`](btf.md) |
| `isf` | module, see [`pakunoda.isf`](isf.md) |
| `checks` | module, see [`pakunoda.checks`](checks.md) |
| `errors` | module, see [`pakunoda.errors`](errors.md) |
| `PakunodaConfig` | dataclass, see [`PakunodaConfig`](config.md) |
| `PagingResult` | dataclass, see [`pakunoda.probes`](probes.md#pakunoda.probes.PagingResult) |
| `PipelineResult` | dataclass, see [`PipelineResult`](pipeline-result.md) |
| `StageProgress` | type alias `Callable[[str, float], None]`, see [Progress and cancellation](../progress-and-cancel.md) |
| `CancelRequested` | type alias `Callable[[], bool]`, see [Progress and cancellation](../progress-and-cancel.md) |

::: pakunoda.extract_isf
    options:
      show_root_heading: true
      show_root_full_path: true
      heading_level: 2
