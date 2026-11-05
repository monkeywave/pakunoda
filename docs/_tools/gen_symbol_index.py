"""Render the symbol table of ``docs/no-kallsyms/symbols/index.md``.

The page is hand-written except for the table between the ``symbol-table``
marker comments, which this script owns. Rows come from
``inventory.expected_symbol_pages()``; each row links its page and takes the
Architectures cell from that page's front-matter ``arch:`` list. The technique
family has no registry in the code, so ``TECHNIQUES`` below names it per page.

Usage: ``python docs/_tools/gen_symbol_index.py [--check]``.
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from _generated import generated_banner, run
from front_matter import front_matter_lists
from inventory import SYMBOL_PAGE_DIR, expected_symbol_pages

if TYPE_CHECKING:
    from pathlib import Path

INDEX_PAGE = SYMBOL_PAGE_DIR / "index.md"
TABLE_START = "<!-- symbol-table:start -->"
TABLE_END = "<!-- symbol-table:end -->"
HEADER = ("| Page | Symbols covered | Technique | Architectures |", "|---|---|---|---|")

#: The technique families each page describes (see the page's "Technique families" table).
TECHNIQUES: dict[str, str] = {
    "_etext": "code-anchored, post-merge",
    "_text": "post-merge",
    "ftrace_mod_maps": "code-anchored",
    "ftrace_ops": "code-anchored",
    "idt_table": "pointer chain, fingerprint",
    "init_cred": "pointer chain",
    "init_files": "pointer chain",
    "init_fs": "pointer chain",
    "init_mm": "pointer chain, data scan",
    "init_net": "pointer chain",
    "init_nsproxy": "pointer chain",
    "init_pid_ns": "pointer chain",
    "init_task": "anchor",
    "init_user_ns": "pointer chain",
    "iomem_resource": "data scan",
    "keyboard_notifier_list": "code-anchored",
    "kthreadd": "list walk",
    "linux_banner": "anchor",
    "log_buf": "code-anchored",
    "mod_tree": "code-anchored, list walk",
    "module_kset": "data scan",
    "modules": "data scan, list walk",
    "mount_hash": "code-anchored, data scan",
    "net_namespace_list": "list walk",
    "proc_net_seq": "pointer chain, post-merge",
    "prog_idr": "data scan, code-anchored",
    "sched_classes": "list walk",
    "sockfs_ops": "fingerprint, pointer chain",
    "super_blocks": "list walk",
    "swapper_pg_dir": "pointer chain",
    "sys_call_table": "fingerprint",
    "sysctl_table_root": "data scan",
    "timekeeping": "code-anchored, data scan, post-merge",
    "tracepoints_ptrs": "table carve",
    "tty_drivers": "code-anchored",
    "vdso_mapping": "code-anchored",
}


def page_architectures(page: Path) -> str:
    """The page's front-matter ``arch:`` list, comma-joined."""
    arches = front_matter_lists(page.read_text(encoding="utf-8")).get("arch")
    if not arches:
        raise ValueError(f"{page} has no front-matter arch: list")
    return ", ".join(arches)


def symbol_row(slug: str, names: set[str]) -> str:
    """One table row: the linked page, its member symbols, technique and architectures."""
    members = ", ".join(f"`{name}`" for name in sorted(names))
    architectures = page_architectures(SYMBOL_PAGE_DIR / f"{slug}.md")
    return f"| [`{slug}`]({slug}.md) | {members} | {TECHNIQUES[slug]} | {architectures} |"


def render_table() -> str:
    """The generated block between the markers, banner included."""
    pages = expected_symbol_pages()
    if set(pages) != set(TECHNIQUES):
        drift = sorted(set(pages) ^ set(TECHNIQUES))
        raise ValueError(f"TECHNIQUES out of step with the inventory: {drift}")
    rows = (symbol_row(slug, names) for slug, names in pages.items())
    banner = generated_banner(__file__)
    return banner + "\n".join((*HEADER, *rows)) + "\n"


def splice(text: str, table: str) -> str:
    """*text* with everything between the table markers replaced by *table*."""
    start = text.index(TABLE_START) + len(TABLE_START)
    end = text.index(TABLE_END)
    return text[:start] + "\n" + table + text[end:]


def render() -> dict[Path, str]:
    return {INDEX_PAGE: splice(INDEX_PAGE.read_text(encoding="utf-8"), render_table())}


if __name__ == "__main__":
    sys.exit(run(render, __doc__ or ""))
