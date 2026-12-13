# `pakunoda.isf`

`pakunoda.isf` generates an [ISF](../../reference/glossary.md#isf) document from a parsed
[BTF](../../reference/glossary.md#btf) table, validates the document and checks whether it meets
each Volatility plugin's requirements. `extract_isf` performs all three steps. If you already
have the inputs, you can call the functions individually.

`validate` runs the built-in checks before it runs your own. See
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
