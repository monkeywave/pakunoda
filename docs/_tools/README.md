# Documentation tooling

Excluded from the site (`exclude_docs` in `mkdocs.yml`). Everything here runs from
the repository root.

## Toolchain (verified 2026-11-04)

- **Zensical 0.0.74** (PyPI `zensical`), the static-site generator from the Material
  for MkDocs team. It looks for `zensical.toml`, then `mkdocs.yml`, then
  `mkdocs.yaml`, so this repository's `mkdocs.yml` is read as is; `-f` selects
  another file.
- **mkdocstrings 1.0.8 + mkdocstrings-python 2.0.10** for `library/api/`. Zensical
  supports mkdocstrings natively: the `plugins.mkdocstrings` block in `mkdocs.yml` is
  mapped onto its Markdown extension. Zensical ignores mkdocstrings' `watch`, and
  sources outside the project are not watched in preview.
- Mermaid needs no plugin: the `pymdownx.superfences` custom fence named `mermaid`
  (class `mermaid`) renders it in both Zensical and Material.
- Search is built in to Zensical (enabled even if not listed); `search` stays in
  `plugins` for the MkDocs fallback.

All three are pinned in the `docs` extra of `pyproject.toml`.

## Build, serve, check

```sh
uv venv .docs-venv && uv pip install --python .docs-venv -e '.[docs]'
.docs-venv/bin/python docs/_tools/gen_cli_reference.py --check
.docs-venv/bin/python docs/_tools/gen_layout_tables.py --check
.docs-venv/bin/python docs/_tools/gen_thresholds.py --check
.docs-venv/bin/zensical build --strict --clean     # output in site/
.docs-venv/bin/zensical serve                      # http://localhost:8000
.docs-venv/bin/python docs/_tools/check_kernel_links.py   # needs network
```

`zensical build --strict` aborts on any warning (broken link, missing nav target).
`zensical serve --strict` is accepted but currently unsupported, so always confirm
with a strict build.

Fallback, proving the content does not depend on Zensical alone:

```sh
uv venv .mkdocs-venv
uv pip install --python .mkdocs-venv -e . 'mkdocs-material==9.7.*' 'mkdocs<2' 'mkdocstrings[python]'
.mkdocs-venv/bin/mkdocs build --strict
```

## Why no plugins besides mkdocstrings

Zensical implements a fixed list of MkDocs plugins itself and runs no arbitrary
plugin code, and MkDocs 2.0 drops the plugin system entirely. So the site uses only
`search` and `mkdocstrings`, which both toolchains support. Anything dynamic is a
standalone script whose output is committed and checked for freshness:

| Script | Writes | Source of truth |
|---|---|---|
| `gen_cli_reference.py` | `usage/cli-reference.md` | the click group `pakunoda.cli:main` |
| `gen_layout_tables.py` | `no-btf/reference/anchor-rules.md`, `no-btf/reference/accessor-members.md` | `recovery/layout/rules.py::ANCHOR_RULES`, the bundled accessor model |
| `gen_thresholds.py` | `reference/thresholds.md` | the registry in `thresholds.py`, which imports every constant's live value; `measurements.json` when present |
| `inventory.py` | nothing (imported) | the expected symbol and field pages |
| `check_kernel_links.py` | nothing | verifies every elixir link against the kernel source |

Every generator takes `--check` and exits 1 when the committed page is stale.
`tests/docs/` runs the same checks offline in the normal test suite.

## Writing per-item pages

Copy `templates/symbol_page.md` to `docs/no-kallsyms/symbols/<slug>.md` or
`templates/field_page.md` to `docs/no-btf/fields/<struct>.<member>.md`. The slug must
be one `inventory.py` lists (`python docs/_tools/inventory.py` prints them all), and
the front-matter `source:` and `tests:` paths must exist.

Kernel links use the reference version v6.12 and name the identifier in the link
text, so the checker can confirm the line:
``[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65)``.
Use `#L<a>-L<b>` for a range. For `struct foo` or `foo.bar` the last token is checked.
