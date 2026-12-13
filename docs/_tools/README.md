# Documentation tooling

Run all commands from the repository root. The `exclude_docs` setting in `mkdocs.yml` excludes
this directory from the site.

## Toolchain (verified 2026-11-04)

- **Zensical 0.0.74** (PyPI `zensical`) is the static site generator from the Material for
  MkDocs team. It looks for `zensical.toml`, `mkdocs.yml` and `mkdocs.yaml` in that order. This
  allows it to use the repository's `mkdocs.yml` without modification. Specify `-f` to select
  another file.
- **mkdocstrings 1.0.8 + mkdocstrings-python 2.0.10** generate the content under `library/api/`.
  Zensical maps the `plugins.mkdocstrings` block in `mkdocs.yml` to its built-in Markdown
  extension. It ignores the mkdocstrings `watch` option, so the preview does not monitor sources
  outside the project.
- The custom `pymdownx.superfences` fence named `mermaid` (class `mermaid`) renders Mermaid
  diagrams in both Zensical and Material without a separate plugin.
- Zensical enables search by default. Keep `search` in `plugins` for the MkDocs fallback.

The `docs` extra in `pyproject.toml` pins all three package versions.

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

`zensical build --strict` stops on any warning, including a broken link or a missing navigation
target. Although `zensical serve --strict` accepts the option, it does not currently enforce it.
Always verify the site with a strict build.

Use the following fallback build to verify that the content also works without Zensical.

```sh
uv venv .mkdocs-venv
uv pip install --python .mkdocs-venv -e . 'mkdocs-material==9.7.*' 'mkdocs<2' 'mkdocstrings[python]'
.mkdocs-venv/bin/mkdocs build --strict
```

## Why no plugins besides mkdocstrings

Zensical implements a fixed set of MkDocs plugins and cannot run arbitrary plugin code. MkDocs
2.0 removes the plugin system entirely. The site uses only `search` and `mkdocstrings`, which
both toolchains support. Standalone scripts generate the dynamic content. The repository
includes their output, and the tests check that it is up to date.

| Script | Writes | Source of truth |
|---|---|---|
| `gen_cli_reference.py` | `usage/cli-reference.md` | the Click group `pakunoda.cli:main` |
| `gen_layout_tables.py` | `no-btf/reference/anchor-rules.md`, `no-btf/reference/accessor-members.md` | `recovery/layout/rules.py::ANCHOR_RULES`, the bundled accessor model |
| `gen_thresholds.py` | `reference/thresholds.md` | the registry in `thresholds.py`, which imports the current value of each constant, and `measurements.json` when available |
| `inventory.py` | nothing (imported) | the expected symbol and field pages |
| `check_kernel_links.py` | nothing | checks each Elixir link against the kernel source |

Each generator accepts `--check` and exits with status 1 if the stored page is out of date. The
standard test suite runs the same checks offline in `tests/docs/`.

## Writing per-item pages

Copy `templates/symbol_page.md` to `docs/no-kallsyms/symbols/<slug>.md` or
`templates/field_page.md` to `docs/no-btf/fields/<struct>.<member>.md`. Run
`python docs/_tools/inventory.py` to list the valid slugs. Choose one from `inventory.py` and
verify that every path in the `source:` and `tests:` fields of the front matter exists.

Link each kernel identifier to its definition in v6.12. Include the identifier in the link text
so the checker can verify the line, as in
``[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65)``.
Use `#L<a>-L<b>` for a range. For `struct foo` or `foo.bar`, the checker verifies the last token.
