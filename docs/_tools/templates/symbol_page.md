---
# Copy to docs/no-kallsyms/symbols/<slug>.md. <slug> must be a key of
# docs/_tools/inventory.py::expected_symbol_pages(). A family page covers every
# member name the inventory lists for it.
kernel_ref: v6.12            # the kernel version every elixir link on this page uses
regimes: [KALLSYMS_ALL=n]    # regimes this recovery runs in: BTF, KALLSYMS_ALL=n, KALLSYMS=n, no-BTF
arch: [x86_64, aarch64]      # list only architectures supported by the code
technique: [code-anchored]   # technique families from the index table, read by gen_symbol_index
source:                      # repository-relative paths checked by tests/docs
  - src/pakunoda/recovery/<module>.py
tests:
  - tests/unit/<test_module>.py
---

# `<symbol>`

<!-- Describe the kernel object and the Volatility 3 plugins that require it in one sentence. -->

## At a glance

| | |
|---|---|
| Kernel object | `<type> <symbol>` declared in [`<symbol>`](https://elixir.bootlin.com/linux/v6.12/source/<path>#L<n>) |
| Used when | <!-- identify the regime in which the symbol is missing and recovery runs --> |
| Architectures | <!-- e.g. x86_64 and aarch64. On i386, recovery declines because ... --> |
| Kernel versions | <!-- e.g. from 4.15 (`SYMBOL_RELEASE_RANGES`) --> |
| Pakunoda function | `<module>.<function>` |

## What it is in the kernel

<!-- Describe what the object contains and which code writes it. Link every
kernel identifier to its definition in the reference version. Use the identifier
as the link text, with optional backticks. For `struct foo` or `foo.bar`,
docs/_tools/check_kernel_links.py checks the last token. Use
https://elixir.bootlin.com/linux/v6.12/source/<path>#L<n> or #L<a>-L<b> for a
range containing the identifier. If a rule changed, also link to the older
version (e.g. v4.18). Reuse a diagram from docs/assets/diagrams/ to show the
structure or the surrounding memory. -->

## How Pakunoda finds it

<!-- Show each step in a Mermaid flowchart.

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

Use at most 8 nodes and 2 diamonds. Limit each diamond label to 18 characters
(tests/docs/test_mermaid_budget.py). Summarise the steps in the diagram and
give the numbers and reasons in ## Details. Use only facts from the code and
module docstrings. Report measurements only if a source in the repository
provides them. -->

## Details

<!-- Add one ### subsection for each step in the diagram. Follow the order in
"The Details section" of docs/_tools/AUTHORING.md.
1. Identify the bytes, kernel structure and member. Link to Elixir at v6.12.
2. Give the exact predicate, including all numerical values. Link to the code line.
3. Explain the value and link to ../../reference/thresholds.md#<key>. Identify the
   kernel source or the measurement in docs/_tools/measurements.json. For a heuristic
   bound, explain what can fail when the value is smaller or larger.
4. Show the bytes or addresses in an SVG. Reuse a figure from docs/assets/diagrams/
   where possible.
   ![alt text](../../assets/diagrams/<name>.svg)
5. Give a worked example. Mark addresses as "illustrative" unless a tracked file
   provides them.
6. Name the test that verifies the behaviour under "Pinned by". -->

### <first step>

## Why the answer is unique

<!-- Explain which invariant excludes all other candidate addresses. -->

### When it declines

<!-- Quote or paraphrase each refusal from the warning constants. Give the
condition that triggers it. -->

## Source and tests

<!-- Link to the source and test files listed in the front matter on GitHub.
[`recovery/<module>.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/<module>.py) -->
