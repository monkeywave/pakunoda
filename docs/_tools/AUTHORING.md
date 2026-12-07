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
- Flows and decisions: Mermaid fenced blocks (```` ```mermaid ````). A chart is an overview, not the
  explanation. `tests/docs/test_mermaid_budget.py` enforces the budget in `mermaid_budget.py`:
  - at most 8 nodes and at most 2 diamonds; a diamond label of at most 18 visible characters;
  - every flowchart opens with the shared header, verbatim:

    ```text
    ---
    config:
      flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
      themeVariables: {fontSize: 13px}
    ---
    ```
  - put the condition on the edge label, not in the diamond (`A{in window?} -->|yes| B`);
    draw a check that does not branch as a rounded node `B(read init_task.cred)`;
  - use `flowchart LR` for a straight chain, `TD` only when it branches;
  - draw every refusal into one shared terminal node, e.g. `X[declined]`.

  Zensical renders the chart in a closed shadow root, so CSS cannot shrink it; `extra.css` caps
  the outer box at 36rem. Wrap a fence in `<div class="mmd-wide" markdown>` only when a chart
  genuinely needs more width. Pages still over budget are listed in `mermaid_pending.txt`;
  remove a page from that list when you fix it.
- Byte and memory layouts: SVG in `docs/assets/diagrams/`. Use `currentColor` for strokes and text
  and `fill="none"` or a semi-transparent `fill-opacity` so the SVG reads in light and dark mode.
  An SVG embedded as `<img>` cannot inherit the page colour, so draw dark-on-transparent: set the
  root colour to `#1f2328` (`svg { color: #1f2328; }` or `color="#1f2328"` on `<svg>`) and add no
  `prefers-color-scheme` rule, which would follow the OS rather than the site toggle. The site
  inverts diagrams in dark mode via `extra.css` (`[data-md-color-scheme="slate"] ... img[src*="diagrams/"]`).
  Embed with `![alt text](../assets/diagrams/<name>.svg)` (adjust the relative depth).
- Shared SVGs (reuse, do not duplicate): `address-frames.svg`, `btf-blob.svg`, `kallsyms-tables.svg`,
  `kaslr-slide.svg`, `page-walk.svg`, `task-ring.svg`, `init-task-words.svg`, `ksymtab-entry.svg`,
  `btf-member-resolution.svg`, `kernel-image-window.svg`, `init-task-comm-pin.svg`.
- SVG house style (copy `init-task-words.svg`): monospace 12px (10.5px for `.small`), a
  `<title>` and a `<desc>` that describe the figure in words, `svg { color: #1f2328; }`, strokes
  and text in `currentColor`, boxes filled with `currentColor` at `fill-opacity` 0.06 (plain),
  0.1 (named) or 0.2 (the hit), the same arrow marker, width at most 800. Name new files
  `<topic>-<what>.svg`.

## The Details section
Every approach page (symbol pages, field pages, the no-BTF legs, the donor ladder and the
how-it-works topic pages) carries a `## Details` section. It sits after the overview chart
(`## How Pakunoda finds it` on symbol and field pages) and before `## Why the answer is unique`.
It answers the questions the chart leaves open. Give it one `###` subsection per step of the
chart, and cover these points in each one:

1. **What is read.** The bytes, the kernel struct and the member, each linked to elixir at
   v6.12. Add a second link at an older version where the layout differs.
2. **The check.** The exact predicate with every number in it. Link the code line
   (`.../blob/main/src/pakunoda/<file>#L<n>`).
3. **Why this value.** Link the constant's row in
   [`reference/thresholds.md`](../reference/thresholds.md) (`#<key>`), and say in one sentence
   where the value comes from. Use the first source that exists, in this order:
   - a kernel-source fact, with its link;
   - a corpus measurement from `docs/_tools/measurements.json`, stated with its basis (for
     example "the largest `task_struct` measured is 13.2 KiB, across N kernels");
   - neither: write "a heuristic bound, not calibrated", then say what goes wrong if it is
     smaller and what goes wrong if it is larger.
4. **An illustration.** At least one SVG per Details section, reused where one fits. The
   figure must show the bytes or addresses involved, not restate the chart.
5. **A worked example.** Label every address "illustrative" unless a tracked file states it.
6. **Pinned by.** The test that fixes the behaviour.

Link each term of art to the glossary the first time the page uses it: gap-only, de-shift,
kernel-image window, residency gate, image-placed, withheld and so on. Never use a term the
glossary does not define. Add the definition first.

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
