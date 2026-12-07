---
# Copy to docs/no-kallsyms/symbols/<slug>.md. <slug> must be a key of
# docs/_tools/inventory.py::expected_symbol_pages(); a family page covers every
# member name the inventory lists for it.
kernel_ref: v6.12            # the kernel version every elixir link on this page uses
regimes: [KALLSYMS_ALL=n]    # regimes this recovery runs in: BTF, KALLSYMS_ALL=n, KALLSYMS=n, no-BTF
arch: [x86_64, aarch64]      # architectures it supports; list only what the code supports
technique: [code-anchored]   # technique families (see the index's table); gen_symbol_index reads it
source:                      # repo-relative paths; tests/docs checks that each exists
  - src/pakunoda/recovery/<module>.py
tests:
  - tests/unit/<test_module>.py
---

# `<symbol>`

<!-- One sentence: what this kernel object is and which Volatility 3 plugins need it. -->

## At a glance

| | |
|---|---|
| Kernel object | `<type> <symbol>` declared in [`<symbol>`](https://elixir.bootlin.com/linux/v6.12/source/<path>#L<n>) |
| Used when | <!-- which regime leaves it unnamed, so this recovery runs --> |
| Architectures | <!-- e.g. x86_64 and aarch64; i386 declines because ... --> |
| Kernel versions | <!-- e.g. from 4.15 (`SYMBOL_RELEASE_RANGES`) --> |
| Pakunoda function | `<module>.<function>` |

## What it is in the kernel

<!-- What the object holds and who writes it. Every kernel identifier you name
links to its definition at the reference version. Link convention, which
docs/_tools/check_kernel_links.py verifies: the link text is the identifier
(backticks allowed; for `struct foo` or `foo.bar` the last token is checked) and
the URL is https://elixir.bootlin.com/linux/v6.12/source/<path>#L<n>, or
#L<a>-L<b> for a range that contains the identifier. When a rule differs across
versions, also link the older version (e.g. v4.18). Reuse a diagram from
docs/assets/diagrams/ for the struct or memory around it. -->

## How Pakunoda finds it

<!-- Step by step, as a Mermaid flow:

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    A(read the evidence) --> B{unique?}
    B -->|yes| C[symbol named]
    B -->|no| X[declined]
```

At most 8 nodes, 2 diamonds, diamond labels of 18 characters or fewer
(tests/docs/test_mermaid_budget.py). The chart is the overview; the numbers and
the reasons go into ## Details. Facts come from the code and module docstrings
only. Quote no measured numbers unless a source in the repository states them. -->

## Details

<!-- One ### subsection per step of the chart above, each covering, in order
(docs/_tools/AUTHORING.md, "The Details section"):
1. What is read: bytes, kernel struct and member, elixir v6.12 links.
2. The check: the exact predicate with every number, linked to the code line.
3. Why this value: link ../../reference/thresholds.md#<key> and say whether the
   value comes from kernel source, a measurement (docs/_tools/measurements.json)
   or is a heuristic bound (then: what breaks if smaller, what breaks if larger).
4. An SVG showing the bytes or addresses (reuse docs/assets/diagrams/ first):
   ![alt text](../../assets/diagrams/<name>.svg)
5. A worked example; addresses are "illustrative" unless a tracked file states them.
6. Pinned by: the test. -->

### <first step>

## Why the answer is unique

<!-- The invariant that rules out every other candidate address. -->

### When it declines

<!-- Each refusal the code can emit, quoted or paraphrased from the warning
constants, with the condition that triggers it. -->

## Source and tests

<!-- GitHub links to the source and test files listed in the front matter:
[`recovery/<module>.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/<module>.py) -->
