# Authoring rules for the Pakunoda docs

Every page author, human or agent, follows these rules.

## Voice
- Write for a forensic analyst who knows Linux but not Pakunoda's code.
- Short sentences, one idea each. Active voice. No contractions.
- Usage pages are minimal: say what to run, show the command, show what comes out.
- "How it works" pages explain why, not just what. Every page has at least one diagram.

## Facts
- Every claim comes from the code, its module docstrings or its tests. Read them before writing.
- Quote no measured numbers (timings, counts, percentages) unless a tracked file in the repo states them. Say where they come from.
- Name refusals as the code names them. Do not invent behaviour the code does not have.
- No local paths (`/Users/...`, `~/Downloads`), no machine names, no case or evidence names, no paper or venue talk.

## Kernel source links
- Format: ``[`identifier`](https://elixir.bootlin.com/linux/v6.12/source/<path>#L<n>)``.
- The link text must be the identifier that appears on line `<n>` (or inside `#L<a>-L<b>`). For `struct foo` or `foo.bar`, the last token is checked.
- Reference version is **v6.12**. When behaviour depends on the version, add a second link at the older version where it differs (e.g. v4.18, v3.10).
- Verify before finishing:
  `python docs/_tools/check_kernel_links.py --paths <your files>`
  (use the docs venv python; the cache lives in the scratchpad `kcache/` if given `--cache`).

## Pakunoda source links
- `https://github.com/monkeywave/pakunoda/blob/main/<repo-relative path>`; line anchors are optional.

## Diagrams
- Flows and decisions: Mermaid fenced blocks (```` ```mermaid ````). Keep each under ~15 nodes.
- Byte and memory layouts: SVG in `docs/assets/diagrams/`. Use `currentColor` for strokes and text
  and `fill="none"` or a semi-transparent `fill-opacity` so the SVG reads in light and dark mode.
  An SVG embedded as `<img>` cannot inherit the page colour, so draw dark-on-transparent: set the
  root colour to `#1f2328` (`svg { color: #1f2328; }` or `color="#1f2328"` on `<svg>`) and add no
  `prefers-color-scheme` rule, which would follow the OS rather than the site toggle. The site
  inverts diagrams in dark mode via `extra.css` (`[data-md-color-scheme="slate"] ... img[src*="diagrams/"]`).
  Embed with `![alt text](../assets/diagrams/<name>.svg)` (adjust the relative depth).
- Shared SVGs (reuse, do not duplicate): `address-frames.svg`, `btf-blob.svg`, `kallsyms-tables.svg`,
  `kaslr-slide.svg`, `page-walk.svg`, `task-ring.svg`, `init-task-words.svg`, `ksymtab-entry.svg`.

## Page mechanics
- Symbol pages: copy `templates/symbol_page.md` to `docs/no-kallsyms/symbols/<slug>.md`.
- Field pages: copy `templates/field_page.md` to `docs/no-btf/fields/<slug>.md`.
- Slugs come from `inventory.py`. Add the page to its section index table.
- Admonitions: `!!! note`, `!!! warning`, `!!! tip`. Remove the `Draft` admonition when a page is done.
- Never edit the generated pages by hand; rerun the generator.

## Done means
- `zensical build --strict --clean` passes (if it fails with a file-exists or race error, another
  author is building at the same moment; rerun).
- `check_kernel_links.py --paths <files>` passes.
- `pytest tests/docs -q` passes.
