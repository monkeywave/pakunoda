# `pakunoda.errors`

All Pakunoda exceptions derive from `PakunodaError`. If a run stops early, `extract_isf` records
the message in `PipelineResult.errors` without raising the exception. The probes and the `btf`
functions raise these exceptions directly.

The `isf` functions do not raise Pakunoda exceptions. `validate` reports problems as findings.
The only exception `generate_isf` raises is `ValueError` for an unknown architecture.

| Branch | Disposition |
|---|---|
| `ScanError` | A scan or run exceeded its deadline (`ScanTimeoutError`), or the caller cancelled the run (`ScanCancelledError`). An unknown `arch` causes `ArchDetectionError` during extraction and `ValueError` in a probe. No code currently raises `NoMatchFoundError`. |
| `ParseError` | The input is truncated, corrupt or in an unsupported format, or the file is not an [ISF](../../reference/glossary.md#isf). |
| `MemoryAccessError` | Pakunoda cannot open or read the image, or the image contains no memory data. The run stops. |
| `GenerationError`, `ValidationError` | The pointer width in a [donor](../../reference/glossary.md#donor)'s `module.dwarf` differs from that of the architecture (`GenerationError`). Validation reports findings. No code currently raises `ValidationError` or `InsufficientDataError`. |
| `ResearchError` | Reserved for failures in `--research` algorithms. These failures never stop the run. No code currently raises this exception. |

::: pakunoda.errors
    options:
      show_root_heading: false
      show_root_toc_entry: false
      heading_level: 2
      members_order: source
      show_bases: true
      members:
        - PakunodaError
        - ScanError
        - ArchDetectionError
        - NoMatchFoundError
        - ScanTimeoutError
        - ScanCancelledError
        - ParseError
        - CorruptedDataError
        - TruncatedDataError
        - UnsupportedFormatError
        - NotAnISFError
        - MemoryAccessError
        - MemoryMapError
        - OutOfBoundsError
        - UnusableDumpError
        - GenerationError
        - ValidationError
        - InsufficientDataError
        - ResearchError
