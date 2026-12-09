# `PipelineResult`

`PipelineResult` is what [`extract_isf`](pakunoda.md) returns for every run,
including runs that stop early. Import it from the package
(`from pakunoda import PipelineResult`) if you need the type for annotations.

The attributes listed below are the ones a library consumer reads. The class
carries further fields that record intermediate findings for the CLI and the
reports. Treat those as internal.

`timed_out` and `cancelled` say why a run stopped early without matching prose.
At most one of them is True, and the reason is also in `errors`.

::: pakunoda.PipelineResult
    options:
      show_root_heading: true
      heading_level: 2
      show_bases: false
      members:
        - kaslr_shift
        - measured_arch
        - validation_findings

## `loadability`

`result.loadability` is a `Vol3Loadability`, or `None` when the run built no
profile to judge. It answers one question: will Volatility 3 load this profile at
all?

| Member | Meaning |
|---|---|
| `loadable` | True when the document is valid and no Volatility load gate is broken. |
| `reason` | Why Volatility cannot load it, as prose. Empty when it can. |
| `document_valid`, `document_errors` | The [ISF](../../reference/glossary.md#isf) schema and structure check. |
| `broken_gates` | The pre-plugin Volatility gates the profile fails, each with its first missing item. |

It is not a quality score. Which plugins will run is a separate, per-plugin
question; the CLI's *ISF document check* prints it.
