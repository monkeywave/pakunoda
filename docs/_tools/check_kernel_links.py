"""Verify that every elixir kernel-source link in the docs points at its identifier.

A link is written ``[`identifier`](https://elixir.bootlin.com/linux/<tag>/source/<path>#L<n>)``
(or ``#L<a>-L<b>`` for a range). The checker fetches the file at that tag from
``raw.githubusercontent.com/torvalds/linux``, caches it, and asserts the line (or
any line of the range) contains the identifier named by the link text. For link
text such as ``struct task_struct`` or ``task_struct.comm`` the last identifier
token is the one checked.

Network-only, so it runs in docs CI rather than in the unit tests.
Usage: ``python docs/_tools/check_kernel_links.py [--paths FILE ...] [--cache DIR]``.
"""

from __future__ import annotations

import argparse
import functools
import re
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from inventory import DOCS_ROOT

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

ELIXIR_LINK = re.compile(
    r"\[(?P<text>[^\]]+)\]\("
    r"https://elixir\.bootlin\.com/linux/(?P<tag>v[^/]+)/source/(?P<path>[^#)\s]+)"
    r"#L(?P<start>\d+)(?:-L(?P<end>\d+))?\)"
)
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
RAW_URL = "https://raw.githubusercontent.com/torvalds/linux/{tag}/{path}"
DEFAULT_CACHE = Path.home() / ".cache" / "pakunoda-docs" / "kernel"


@dataclass(frozen=True)
class KernelLink:
    """One elixir link and where it was written."""

    page: Path
    line: int
    text: str
    tag: str
    path: str
    start: int
    end: int

    @property
    def location(self) -> str:
        """Where the link was written, as ``page:line``."""
        return f"{self.page}:{self.line}"


def link_identifier(text: str) -> str | None:
    """The identifier a link's text names: the last identifier token, backticks stripped."""
    tokens = IDENTIFIER.findall(text.replace("`", ""))
    return tokens[-1] if tokens else None


def parse_links(page: Path, markdown: str) -> Iterator[KernelLink]:
    """Every elixir link in *markdown*, with its 1-based line number."""
    for number, line in enumerate(markdown.splitlines(), start=1):
        for match in ELIXIR_LINK.finditer(line):
            start = int(match["start"])
            end = int(match["end"]) if match["end"] else start
            yield KernelLink(page, number, match["text"], match["tag"], match["path"], start, end)


def line_range_contains(lines: list[str], start: int, end: int, identifier: str) -> bool:
    """True when *identifier* occurs as a whole word on any of lines *start*..*end*."""
    word = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(identifier)}(?![A-Za-z0-9_])")
    return any(word.search(line) for line in lines[max(start - 1, 0) : end])


@functools.cache
def fetch_source(tag: str, path: str, cache: Path) -> list[str]:
    """The kernel file *path* at *tag*, from *cache* or fetched into it (memoised per run)."""
    cached = cache / tag / path
    if not cached.is_file():
        url = RAW_URL.format(tag=tag, path=path)
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read()
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(data)
    return cached.read_text(encoding="utf-8", errors="replace").splitlines()


def check_link(link: KernelLink, cache: Path) -> str | None:
    """A failure message for *link*, or None when it points at its identifier."""
    identifier = link_identifier(link.text)
    if identifier is None:
        return f"{link.location}: link text {link.text!r} names no identifier"
    try:
        lines = fetch_source(link.tag, link.path, cache)
    except OSError as error:
        return f"{link.location}: cannot fetch {link.tag}/{link.path}: {error}"
    if not line_range_contains(lines, link.start, link.end, identifier):
        where = f"L{link.start}" + (f"-L{link.end}" if link.end != link.start else "")
        return f"{link.location}: {identifier!r} not on {link.tag}/{link.path}#{where}"
    return None


def pages_to_check(paths: Iterable[Path] | None) -> list[Path]:
    """The given *paths* sorted, or every Markdown page under the docs root."""
    return sorted(paths or DOCS_ROOT.rglob("*.md"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check elixir kernel links in the docs.")
    parser.add_argument("--paths", nargs="+", type=Path, help="only check these pages")
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE, help="source cache dir")
    args = parser.parse_args(argv)
    links = [
        link
        for page in pages_to_check(args.paths)
        for link in parse_links(page, page.read_text(encoding="utf-8"))
    ]
    failures = [message for link in links if (message := check_link(link, args.cache))]
    for message in failures:
        print(message, file=sys.stderr)
    print(f"{len(links)} kernel links checked, {len(failures)} failing")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
