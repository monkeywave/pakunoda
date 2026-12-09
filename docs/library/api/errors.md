# `pakunoda.errors`

Every exception Pakunoda defines derives from `PakunodaError`. `extract_isf`
does not raise them for a run that stops early: it records the message in
`PipelineResult.errors`. The probes and the `btf` functions raise them directly.
The `isf` functions raise none of them: `validate` reports problems as findings,
and `generate_isf` raises only `ValueError`, for an unknown architecture.

| Branch | Disposition |
|---|---|
| `ScanError` | A scan or a run passed its deadline (`ScanTimeoutError`), or the caller cancelled the run (`ScanCancelledError`). A run's `arch` names no known architecture (`ArchDetectionError`); a probe raises `ValueError` for that instead. No code raises `NoMatchFoundError` at present. |
| `ParseError` | Bytes that do not parse: truncated, corrupt, an unsupported format, or a file that is not an [ISF](../../reference/glossary.md#isf). |
| `MemoryAccessError` | Pakunoda cannot open or read the image, or the image holds no memory content. It is fatal to a run. |
| `GenerationError`, `ValidationError` | A [donor](../../reference/glossary.md#donor)'s `module.dwarf` has a pointer width that differs from the architecture's (`GenerationError`). No code raises `ValidationError` or `InsufficientDataError` at present: validation reports findings. |
| `ResearchError` | Reserved for a failed `--research` algorithm, which is never fatal. No code raises it at present. |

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
