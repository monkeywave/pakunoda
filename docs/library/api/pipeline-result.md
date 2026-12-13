# `PipelineResult`

[`extract_isf`](pakunoda.md) returns a `PipelineResult` even if the run stops early. For type
annotations, import the class directly with `from pakunoda import PipelineResult`.

Use the attributes listed below in your application. Other fields record intermediate findings
for the CLI and its reports. Treat those fields as internal.

To distinguish a timeout from a cancellation, check `timed_out` and `cancelled`. At most one can
be True. The `errors` list also gives the reason, so you can display it without parsing the
message.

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

If the run produced a profile, `result.loadability` contains a `Vol3Loadability` object that
indicates whether Volatility 3 can load it. Otherwise, the value is `None`.

| Member | Meaning |
|---|---|
| `loadable` | True if the document is valid and passes all of Volatility's load checks. |
| `reason` | Explains why Volatility cannot load the profile. Empty if loading is possible. |
| `document_valid`, `document_errors` | Results of the [ISF](../../reference/glossary.md#isf) schema and structure checks. |
| `broken_gates` | Checks that fail before any plugin runs, with the first missing item for each check. |

Loadability does not measure profile quality. To determine which plugin requirements the profile
meets, see the *ISF document check* in the CLI output.
