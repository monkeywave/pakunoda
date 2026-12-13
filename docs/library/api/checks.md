# `pakunoda.checks`

Use `pakunoda.checks` to add your own validation rules for an
[ISF](../../reference/glossary.md#isf) document. For an example, see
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
