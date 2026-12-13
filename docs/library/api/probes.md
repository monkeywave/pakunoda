# `pakunoda.probes`

Use `pakunoda.probes` to run individual pipeline steps on an open memory image. The
[Probes](../probes.md) guide includes examples.

::: pakunoda.probes
    options:
      show_root_heading: false
      show_root_toc_entry: false
      heading_level: 2
      members_order: source
      filters: ["!^_", "!^CHECK_"]
      members:
        - ArchLike
        - NoteLike
        - open_dump
        - resolve_arch
        - detect_arch
        - assess_dump_viability
        - scan_banners
        - best_banner
        - scan_vmcoreinfo
        - scan_kallsyms
        - scan_btf
        - find_init_task
        - find_page_table_root
        - PagingResult
        - PagingFormat
        - InitTaskResult
        - InitTaskCandidate
        - ScanResult
        - DumpViability
