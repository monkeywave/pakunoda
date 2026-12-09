# `pakunoda.isf`

`pakunoda.isf` builds an [ISF](../../reference/glossary.md#isf) document from a parsed
[BTF](../../reference/glossary.md#btf) table, validates it, and judges it against each
Volatility plugin's contract. `extract_isf` runs all of this as part of the pipeline.
Use these functions when you hold the pieces yourself.

`validate` runs the built-in checks and then your own. See
[Writing a check](../checks.md).

::: pakunoda.isf
    options:
      show_root_heading: false
      show_root_toc_entry: false
      heading_level: 2
      members_order: source
      filters: ["!^_"]
      members:
        - generate_isf
        - validate

::: pakunoda.isf.document_plugin_readiness
    options:
      show_root_heading: true
      heading_level: 2

::: pakunoda.isf.readiness_summary
    options:
      show_root_heading: true
      heading_level: 2

::: pakunoda.isf.ValidationResult
    options:
      show_root_heading: true
      heading_level: 2
      members: false

::: pakunoda.isf.PluginReadiness
    options:
      show_root_heading: true
      heading_level: 2
      members: false

::: pakunoda.isf.Verdict
    options:
      show_root_heading: true
      heading_level: 2
      members: false

::: pakunoda.isf.MissingRequirement
    options:
      show_root_heading: true
      heading_level: 2
      members: false
