# Authoring rules for the Pakunoda docs

These rules apply to everyone who writes a page, including agents.

## Voice
- Write for forensic analysts who know Linux but are unfamiliar with Pakunoda's code.
- Use short, active sentences. Express one main idea per sentence and avoid contractions.
- Keep usage pages brief. State what to run, show the command and include its output.
- On each "How it works" page, explain what Pakunoda does and why. Include at least one diagram.

## Facts
- Read the relevant code, module docstrings and tests before writing. Base every claim on these
  sources.
- Report a measurement, such as a timing, count or percentage, only if a tracked file in the
  repository contains it. Cite that source.
- Use the same names for refusals as the code. Describe only behaviour the code implements.
- Omit local paths (`/Users/...`, `~/Downloads`), machine names, case and evidence names, and
  references to papers or venues.

## Kernel source links
- Write links in the form
  ``[`identifier`](https://elixir.bootlin.com/linux/v6.12/source/<path>#L<n>)``.
- Use the identifier on line `<n>` or within the range `#L<a>-L<b>` as the link text. For
  `struct foo` or `foo.bar`, the checker uses the last token.
- Use **v6.12** as the reference version. If the behaviour changed between versions, also link
  to the older version that shows the difference (e.g. v4.18 or v3.10).
- Before finishing, run `python docs/_tools/check_kernel_links.py --paths <your files>` with the
  Python interpreter from the documentation environment. To use the scratchpad cache, specify
  `kcache/` with `--cache`.

## Pakunoda source links
- Use `https://github.com/monkeywave/pakunoda/blob/main/<repo-relative path>`. Line anchors are
  optional.

## Diagrams
- Use fenced Mermaid blocks (```` ```mermaid ````) to illustrate flows and decisions.
  The diagram gives an overview. Explain the steps in the text. The test in
  `tests/docs/test_mermaid_budget.py` enforces the limits in `mermaid_budget.py`.
    - Use at most 8 nodes and 2 diamonds. Limit each diamond label to 18 visible characters.
    - Start every flowchart with the following header exactly as shown.

    ```text
    ---
    config:
      flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
      themeVariables: {fontSize: 13px}
    ---
    ```

    - Put the condition on the edge label and keep the question in the diamond
      (`A{in window?} -->|yes| B`). Use a rounded node for a check that does not branch, e.g.
      `B(read init_task.cred)`.
    - Use `flowchart LR` for a linear sequence. Reserve `TD` for branching flows.
    - Direct every refusal to the same terminal node, e.g. `X[declined]`.

    Zensical renders each chart in a closed shadow root, so CSS cannot shrink the chart itself.
    The rule in `extra.css` limits the outer box to 36rem. Wrap a fence in
    `<div class="mmd-wide" markdown>` only if the chart requires more space. The file
    `mermaid_pending.txt` lists pages that still exceed the limits. Remove a page from the list
    once you fix it.

- Store byte and memory layouts as SVGs in `docs/assets/diagrams/`. Use `currentColor` for
  strokes and text, with `fill="none"` or a semi-transparent `fill-opacity` to keep the figure
  legible in both modes. Since an SVG embedded as `<img>` cannot inherit the page colour, draw
  dark elements on a transparent background. Set the root colour to `#1f2328` using
  `svg { color: #1f2328; }` or `color="#1f2328"` on `<svg>`. Omit `prefers-color-scheme` because
  it follows the operating system's preference independently of the site toggle. In dark mode,
  `extra.css` inverts diagrams with `[data-md-color-scheme="slate"] ... img[src*="diagrams/"]`.
  Embed the diagram with `![alt text](../assets/diagrams/<name>.svg)` and adjust the relative
  path for the page.
- Reuse the following shared SVGs wherever they apply. `address-frames.svg`, `btf-blob.svg`,
  `kallsyms-tables.svg`, `kaslr-slide.svg`, `page-walk.svg`, `task-ring.svg`,
  `init-task-words.svg`, `ksymtab-entry.svg`, `btf-member-resolution.svg`,
  `kernel-image-window.svg`, `init-task-comm-pin.svg`.
- Follow the style of `init-task-words.svg`. Set monospace text to 12px and `.small` to 10.5px.
  Describe the figure in a `<title>` and a `<desc>`. Use `svg { color: #1f2328; }` and draw
  strokes and text in `currentColor`. Fill boxes with `currentColor` and set `fill-opacity` to
  0.06 for plain boxes, 0.1 for named boxes and 0.2 for the match. Reuse the arrow marker and
  limit the width to 800. Name new files `<topic>-<what>.svg`.

## The Details section
Include a `## Details` section on each symbol page, field page, no-BTF leg page, donor ladder
page and "How it works" topic page. Place it after the overview chart
(`## How Pakunoda finds it` on symbol and field pages) and before `## Why the answer is unique`.

Use the text to answer questions that the chart leaves open. Give each step its own `###`
subsection and cover the following points in order.

1. **What is read.** Identify the bytes, kernel structure and member. Link each to Elixir at
   v6.12. If the layout differs in an older version, include a second link.
2. **The check.** Give the exact predicate, including all numerical values. Link to the
   corresponding line of code (`.../blob/main/src/pakunoda/<file>#L<n>`).
3. **Why this value.** Link to the constant's row in
   [`reference/thresholds.md`](../reference/thresholds.md) using `#<key>`. Explain the origin of
   the value in one sentence. Use the first available source in the following order.
    - Cite the relevant fact in the kernel source and link to it.
    - Use a measurement from `docs/_tools/measurements.json` and state its basis. For example,
      "Across N kernels, the largest measured `task_struct` is 13.2 KiB."
    - If neither source is available, write "a heuristic bound, not calibrated". Explain what can
      fail if the bound is smaller or larger.
4. **An illustration.** Include at least one SVG in each Details section. Reuse an existing
   figure where possible. Show the bytes or addresses involved and leave the sequence of steps
   to the chart.
5. **A worked example.** Mark each address as "illustrative" unless a tracked file gives that
   address.
6. **Pinned by.** Identify the test that verifies the behaviour.

Link each technical term to the glossary on its first occurrence on a page. Examples include
gap-only, de-shift, kernel-image window, residency gate, image-placed and withheld. If the
glossary lacks a definition, add it before using the term.

## Page mechanics
- For symbols, copy `templates/symbol_page.md` to `docs/no-kallsyms/symbols/<slug>.md`.
- For fields, copy `templates/field_page.md` to `docs/no-btf/fields/<slug>.md`.
- Obtain the slug from `inventory.py` and add the page to the index table for its section.
- Use `!!! note`, `!!! warning` or `!!! tip` for admonitions. Remove the `Draft` admonition when
  you finish the page.
- Always use the generator to update a generated page. Never edit it by hand.

## Done means
- `zensical build --strict --clean` passes. If another author builds the site at the same time,
  a file-exists or race error can occur. Run the command again.
- `check_kernel_links.py --paths <files>` passes.
- `pytest tests/docs -q` passes.
