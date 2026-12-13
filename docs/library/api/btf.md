# `pakunoda.btf`

Use [`pakunoda.probes.scan_btf`](probes.md) to locate candidate
[BTF](../../reference/glossary.md#btf) blobs in the image. `pakunoda.btf` reads and parses the
kernel's blob. Once you have the type table, call [`pakunoda.isf.generate_isf`](isf.md) to
generate a profile.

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
