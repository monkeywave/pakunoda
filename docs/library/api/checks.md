# `pakunoda.checks`

`pakunoda.checks` is the extension point for checking an
[ISF](../../reference/glossary.md#isf) document. The guide with an example is
[Writing a check](../checks.md).

::: pakunoda.checks
    options:
      show_root_heading: false
      show_root_toc_entry: false
      heading_level: 2
      members_order: source
      filters: ["!^_"]
      members:
        - check
        - register_check
        - unregister_check
        - registered_checks
        - run_checks
        - Check
        - CheckContext
        - Finding
        - Severity
