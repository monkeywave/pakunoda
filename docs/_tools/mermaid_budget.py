"""Size budget for the Mermaid flowcharts on the docs site.

Zensical renders every chart into a closed shadow root, so the site stylesheet
cannot shrink the drawing itself: only the source can. A flowchart stays legible
at the capped width when it has few nodes, few diamonds and short diamond labels,
and when it carries the shared ``config:`` header that tightens spacing and font.
Detail belongs in the page's ``## Details`` section, not in the chart.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

MAX_NODES = 8
MAX_DIAMONDS = 2
MAX_DIAMOND_LABEL = 18

#: The header every flowchart opens with (see docs/_tools/AUTHORING.md).
CONFIG_HEADER = (
    "---\n"
    "config:\n"
    "  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}\n"
    "  themeVariables: {fontSize: 13px}\n"
    "---"
)

_FENCE = re.compile(r"^```mermaid\n(.*?)^```", re.MULTILINE | re.DOTALL)
_FRONT_MATTER = re.compile(r"\A---\n.*?\n---\n", re.DOTALL)
_DIAMOND = re.compile(r"([A-Za-z_]\w*)\s*\{(?!\{)(.*?)\}")
_SHAPE_BODY = re.compile(
    r"\[\[.*?\]\]|\[\(.*?\)\]|\(\[.*?\]\)|\(\(.*?\)\)|\{\{.*?\}\}"
    r"|\[.*?\]|\(.*?\)|\{.*?\}"
)
_EDGE_LABEL = re.compile(r"\|[^|]*\||--\s[^->]*?\s-->|-\.\s[^.]*?\s\.->")
_IDENTIFIER = re.compile(r"\b[A-Za-z_]\w*\b")
_HTML = re.compile(r"<[^>]+>")
_KEYWORDS = frozenset({"flowchart", "graph", "TD", "TB", "LR", "RL", "BT", "end"})
_SKIPPED_LINES = ("%%", "classDef", "class ", "style ", "linkStyle", "click ", "subgraph")


@dataclass(frozen=True)
class Chart:
    """One Mermaid block: where it is and the numbers its budget is judged on."""

    page: Path
    line: int
    is_flowchart: bool
    has_config: bool
    nodes: int
    diamonds: int
    longest_diamond_label: int

    def violations(self) -> list[str]:
        """Every budget rule this chart breaks, in words; empty when it fits."""
        if not self.is_flowchart:
            return []
        found = []
        if not self.has_config:
            found.append("missing the shared config: header")
        if self.nodes > MAX_NODES:
            found.append(f"{self.nodes} nodes > {MAX_NODES}")
        if self.diamonds > MAX_DIAMONDS:
            found.append(f"{self.diamonds} diamonds > {MAX_DIAMONDS}")
        if self.longest_diamond_label > MAX_DIAMOND_LABEL:
            longest = self.longest_diamond_label
            found.append(f"diamond label of {longest} chars > {MAX_DIAMOND_LABEL}")
        return found


def visible_length(label: str) -> int:
    """Characters a reader sees: HTML tags dropped, quotes and spaces trimmed."""
    return len(" ".join(_HTML.sub(" ", label).strip().strip('"').split()))


def _graph_lines(body: str) -> list[str]:
    return [
        line.strip()
        for line in body.splitlines()
        if line.strip() and not line.strip().startswith(_SKIPPED_LINES)
    ]


def _node_ids(lines: list[str]) -> set[str]:
    ids: set[str] = set()
    for line in lines:
        bare = _SHAPE_BODY.sub(" ", _EDGE_LABEL.sub(" ", line))
        ids.update(token for token in _IDENTIFIER.findall(bare) if token not in _KEYWORDS)
    return ids


def measure(page: Path, line: int, source: str) -> Chart:
    """The budget figures of one Mermaid block's *source* (the text inside the fence)."""
    has_config = source.startswith(CONFIG_HEADER + "\n")
    body = _FRONT_MATTER.sub("", source, count=1)
    lines = _graph_lines(body)
    is_flowchart = bool(lines) and lines[0].split()[0] in {"flowchart", "graph"}
    diamonds = {node: label for line_ in lines for node, label in _DIAMOND.findall(line_)}
    return Chart(
        page=page,
        line=line,
        is_flowchart=is_flowchart,
        has_config=has_config,
        nodes=len(_node_ids(lines[1:])) if is_flowchart else 0,
        diamonds=len(diamonds),
        longest_diamond_label=max((visible_length(text) for text in diamonds.values()), default=0),
    )


def charts_in(page: Path) -> list[Chart]:
    """Every Mermaid block on *page*, with the 1-based line of its opening fence."""
    text = page.read_text(encoding="utf-8")
    return [
        measure(page, text.count("\n", 0, match.start()) + 1, match.group(1))
        for match in _FENCE.finditer(text)
    ]
