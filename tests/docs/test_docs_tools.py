"""Unit tests for the pure helpers in docs/_tools."""

from __future__ import annotations

import io
from pathlib import Path

import check_kernel_links as links
import gen_cli_reference
import gen_layout_tables
import gen_symbol_index
import pytest
from _generated import generated_banner, is_fresh, write_or_check
from front_matter import front_matter_block, front_matter_lists

from pakunoda.recovery.accessor_model import (
    AccessorFunction,
    AccessorLabel,
    AccessorModel,
    AccessorVariant,
    ModelSource,
)

ELIXIR = "https://elixir.bootlin.com/linux"

# -- check_kernel_links ------------------------------------------------------


def test_parse_links_single_line_and_range() -> None:
    text = (
        "intro\n"
        f"see [`init_task`]({ELIXIR}/v6.12/source/init/init_task.c#L65) and "
        f"[struct cred]({ELIXIR}/v4.18/source/include/linux/cred.h#L110-L150)\n"
    )
    found = list(links.parse_links(Path("p.md"), text))
    assert [(k.line, k.tag, k.path, k.start, k.end) for k in found] == [
        (2, "v6.12", "init/init_task.c", 65, 65),
        (2, "v4.18", "include/linux/cred.h", 110, 150),
    ]
    assert found[0].location == "p.md:2"


def test_parse_links_ignores_other_and_placeholder_links() -> None:
    text = f"[x](https://example.org/a#L1) [`y`]({ELIXIR}/v6.12/source/<path>#L<n>)"
    assert list(links.parse_links(Path("p.md"), text)) == []


@pytest.mark.parametrize(
    ("text", "identifier"),
    [
        ("`init_task`", "init_task"),
        ("struct task_struct", "task_struct"),
        ("`task_struct.comm`", "comm"),
        ("`sys_call_table[]`", "sys_call_table"),
        ("``", None),
    ],
)
def test_link_identifier(text: str, identifier: str | None) -> None:
    assert links.link_identifier(text) == identifier


def test_line_range_contains_matches_whole_words() -> None:
    lines = ["struct task_struct init_task = {", "\t.comm = INIT_TASK_COMM,"]
    assert links.line_range_contains(lines, 1, 1, "init_task")
    assert links.line_range_contains(lines, 1, 2, "comm")
    assert not links.line_range_contains(lines, 2, 2, "init_task")
    assert not links.line_range_contains(lines, 1, 1, "task")


def _cached(tmp_path: Path, body: str) -> Path:
    source = tmp_path / "v6.12" / "init" / "init_task.c"
    source.parent.mkdir(parents=True)
    source.write_text(body)
    return tmp_path


def _link(start: int, end: int, text: str = "`init_task`") -> links.KernelLink:
    return links.KernelLink(Path("p.md"), 3, text, "v6.12", "init/init_task.c", start, end)


def test_check_link_reads_the_cache(tmp_path: Path) -> None:
    cache = _cached(tmp_path, "a\nstruct task_struct init_task = {\n")
    assert links.check_link(_link(2, 2), cache) is None
    failure = links.check_link(_link(1, 1), cache)
    assert failure is not None and failure.startswith("p.md:3:")
    assert links.check_link(_link(1, 1, text="``"), cache) is not None


def test_main_reports_failures(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache = _cached(tmp_path / "cache", "struct task_struct init_task = {\n")
    page = tmp_path / "page.md"
    page.write_text(f"[`init_task`]({ELIXIR}/v6.12/source/init/init_task.c#L1)\n")
    assert links.main(["--paths", str(page), "--cache", str(cache)]) == 0
    page.write_text(f"[`init_mm`]({ELIXIR}/v6.12/source/init/init_task.c#L1)\n")
    assert links.main(["--paths", str(page), "--cache", str(cache)]) == 1
    assert "1 failing" in capsys.readouterr().out


class _FakeResponse(io.BytesIO):
    """A stand-in for the urlopen context manager, serving fixed bytes."""


def test_fetch_source_prefers_the_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    links.fetch_source.cache_clear()
    cache = _cached(tmp_path, "cached line\n")

    def no_network(url: str, timeout: int) -> _FakeResponse:
        raise AssertionError(f"unexpected fetch of {url}")

    monkeypatch.setattr(links.urllib.request, "urlopen", no_network)
    assert links.fetch_source("v6.12", "init/init_task.c", cache) == ["cached line"]


def test_fetch_source_fills_the_cache_on_a_miss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    links.fetch_source.cache_clear()
    requested: list[str] = []

    def fake_urlopen(url: str, timeout: int) -> _FakeResponse:
        requested.append(url)
        return _FakeResponse(b"one\ntwo\n")

    monkeypatch.setattr(links.urllib.request, "urlopen", fake_urlopen)
    assert links.fetch_source("v6.1", "mm/init-mm.c", tmp_path) == ["one", "two"]
    assert requested == [links.RAW_URL.format(tag="v6.1", path="mm/init-mm.c")]
    assert (tmp_path / "v6.1" / "mm" / "init-mm.c").read_bytes() == b"one\ntwo\n"


def test_pages_to_check_sorts_given_paths_or_walks_the_docs() -> None:
    assert links.pages_to_check([Path("b.md"), Path("a.md")]) == [Path("a.md"), Path("b.md")]
    every_page = links.pages_to_check(None)
    assert every_page == sorted(every_page)
    assert links.DOCS_ROOT / "index.md" in every_page
    assert all(page.suffix == ".md" for page in every_page)


# -- front matter ------------------------------------------------------------

PAGE = """---
kernel_ref: v6.12   # reference
arch: [x86_64, aarch64]
source:
  - src/pakunoda/init_task.py
tests:
---
# Title
"""


def test_front_matter_lists() -> None:
    assert front_matter_lists(PAGE) == {
        "kernel_ref": ["v6.12"],
        "arch": ["x86_64", "aarch64"],
        "source": ["src/pakunoda/init_task.py"],
        "tests": [],
    }


def test_front_matter_absent_or_unclosed() -> None:
    assert front_matter_block("# Title\n") == []
    assert front_matter_block("---\nkey: v\n") == []


# -- generators --------------------------------------------------------------


def test_write_or_check(tmp_path: Path) -> None:
    page = tmp_path / "out" / "page.md"
    assert write_or_check({page: "a\n"}, check=True) == 1
    assert write_or_check({page: "a\n"}, check=False) == 0
    assert is_fresh(page, "a\n")
    assert write_or_check({page: "a\n"}, check=True) == 0


def test_generated_banner_names_the_script() -> None:
    banner = generated_banner("/any/where/gen_example.py")
    assert banner.startswith("<!-- GENERATED by docs/_tools/gen_example.py.")
    assert banner.endswith("-->\n\n")


def test_cli_reference_names_every_command() -> None:
    text = gen_cli_reference.render_cli_reference()
    for command in ("extract", "probe", "register-donor", "donor add"):
        assert f"`pakunoda {command}`" in text


def test_help_text_drops_click_markers() -> None:
    assert gen_cli_reference._help_text("First.\n\n    \b\n    kept\n") == "First.\n\nkept"


def _label(struct: str, member: str) -> AccessorLabel:
    return AccessorLabel("rdi", struct, member, 0, 4, 4, "load", 0)


def test_member_function_counts() -> None:
    variant = AccessorVariant(("6.1",), (_label("task_struct", "comm"), _label("cred", "uid")))
    function = AccessorFunction((variant,), ())
    model = AccessorModel(
        {"x86_64": {"f": function, "g": function}, "aarch64": {"f": function}},
        (ModelSource("k", "x86_64", "6.1"),),
    )
    counts = gen_layout_tables.member_function_counts(model)
    assert counts[("task_struct", "comm")] == {"x86_64": 2, "aarch64": 1}
    page = gen_layout_tables.render_accessor_members(model)
    assert "| `cred.uid` | 1 | 2 |" in page
    assert "0 aarch64, 1 x86_64" in page


def test_anchor_rules_page_lists_every_rule() -> None:
    page = gen_layout_tables.render_anchor_rules()
    rows = [line for line in page.splitlines() if line.startswith("| `")]
    assert len(rows) == len(gen_layout_tables.ANCHOR_RULES)


# -- gen_symbol_index --------------------------------------------------------


def test_symbol_index_links_every_page() -> None:
    table = gen_symbol_index.render_table()
    rows = [line for line in table.splitlines() if line.startswith("| [`")]
    assert len(rows) == len(gen_symbol_index.expected_symbol_pages())
    assert "| [`init_mm`](init_mm.md) | `init_mm` | pointer chain, data scan |" in table


def test_symbol_row_takes_architectures_from_front_matter() -> None:
    row = gen_symbol_index.symbol_row("idt_table", {"idt_table"})
    assert (
        row == "| [`idt_table`](idt_table.md) | `idt_table` | pointer chain, fingerprint | x86_64 |"
    )


def test_page_architectures_requires_an_arch_list(tmp_path: Path) -> None:
    page = tmp_path / "x.md"
    page.write_text("---\narch: [x86_64, x86_32]\n---\n")
    assert gen_symbol_index.page_architectures(page) == "x86_64, x86_32"
    page.write_text("# no front matter\n")
    with pytest.raises(ValueError, match="arch"):
        gen_symbol_index.page_architectures(page)


def test_page_technique_requires_a_technique_list(tmp_path: Path) -> None:
    page = tmp_path / "x.md"
    page.write_text("---\narch: [x86_64]\ntechnique: [code-anchored, data scan]\n---\n")
    assert gen_symbol_index.page_technique(page) == "code-anchored, data scan"
    page.write_text("---\narch: [x86_64]\n---\n")
    with pytest.raises(ValueError, match="technique"):
        gen_symbol_index.page_technique(page)


def test_splice_replaces_only_the_marked_table() -> None:
    start, end = gen_symbol_index.TABLE_START, gen_symbol_index.TABLE_END
    text = f"head\n{start}\nold\n{end}\ntail\n"
    assert gen_symbol_index.splice(text, "new\n") == f"head\n{start}\nnew\n{end}\ntail\n"
