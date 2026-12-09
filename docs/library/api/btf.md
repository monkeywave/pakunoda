# `pakunoda.btf`

`pakunoda.btf` reads and parses a kernel's [BTF](../../reference/glossary.md#btf) blob.
[`pakunoda.probes.scan_btf`](probes.md)
finds the candidates; [`pakunoda.isf.generate_isf`](isf.md) turns the parsed
table into a profile.

::: pakunoda.btf
    options:
      show_root_heading: false
      show_root_toc_entry: false
      heading_level: 2
      members_order: source
      filters: ["!^_"]
      members:
        - parse_btf
        - read_btf_blob
        - BTFTypeTable
