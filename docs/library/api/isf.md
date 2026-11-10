# `pakunoda.isf`

Build an ISF document from a parsed BTF table, validate it, and judge it against
each Volatility plugin's contract. `extract_isf` runs all of this as part of the
pipeline; use these functions when you hold the pieces yourself.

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

::: pakunoda.generators.isf_validator.document_plugin_readiness
    options:
      show_root_heading: true
      heading_level: 2

::: pakunoda.generators.isf_validator.readiness_summary
    options:
      show_root_heading: true
      heading_level: 2

::: pakunoda.generators.isf_validator.ValidationResult
    options:
      show_root_heading: true
      heading_level: 2
      members: false

::: pakunoda.generators.isf_validator.PluginReadiness
    options:
      show_root_heading: true
      heading_level: 2
      members: false

::: pakunoda.generators.isf_validator.Verdict
    options:
      show_root_heading: true
      heading_level: 2
      members: false

::: pakunoda.generators.isf_validator.MissingRequirement
    options:
      show_root_heading: true
      heading_level: 2
      members: false
