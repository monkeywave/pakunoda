# `pakunoda.errors`

Every exception Pakunoda defines derives from `PakunodaError`. `extract_isf`
does not raise them for a run that stops early: it records the message in
`PipelineResult.errors`. The probes and the `btf` and `isf` functions raise them
directly.

| Branch | Disposition |
|---|---|
| `ScanError` | A scan found nothing usable, timed out (`ScanTimeoutError`) or was cancelled (`ScanCancelledError`). |
| `ParseError` | Bytes that do not parse: truncated, corrupt, an unsupported format, or a file that is not an ISF. |
| `MemoryAccessError` | The image cannot be read at all, or holds no memory content. Fatal to a run. |
| `GenerationError`, `ValidationError` | ISF generation or validation failed. |
| `ResearchError` | A `--research` algorithm failed; never fatal. |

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
