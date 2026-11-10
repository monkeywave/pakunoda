---
# Copy to docs/no-btf/fields/<struct>.<member>.md. The slug must be a key of
# docs/_tools/inventory.py::expected_field_pages().
kernel_ref: v6.12            # the kernel version every elixir link on this page uses
regimes: [no-BTF]            # regimes this recovery runs in
arch: [x86_64, aarch64, x86_32]  # architectures it supports; list only what the code supports
source:                      # repo-relative paths; tests/docs checks that each exists
  - src/pakunoda/recovery/layout/<module>.py
tests:
  - tests/unit/<test_module>.py
---

# `<struct>.<member>`

<!-- One sentence: what the member holds and which Volatility 3 plugins read it. -->

## At a glance

| | |
|---|---|
| Kernel object | [`<struct>.<member>`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/<header>.h#L<n>) |
| Used when | <!-- e.g. no BTF; leg A anchors on init_task --> |
| Architectures | <!-- e.g. all ports; width follows the pointer size --> |
| Kernel versions | <!-- e.g. from 4.19 (rule `since`), or every supported kernel --> |
| Tier | <!-- EXACT, ORDINAL, POPULATION, BOUND or CODE --> |
| Emitted to the ISF | <!-- yes, or "run metadata only" (inventory.FieldPage.emitted_to_isf) --> |
| Pakunoda function | `<module>.<function>` |

## What it is in the kernel

<!-- Where the member sits, what its static initialiser writes into init_task
(or init_mm, init_cred, ...), and who updates it at run time. Link every kernel
identifier with the convention: link text = identifier, URL
https://elixir.bootlin.com/linux/v6.12/source/<path>#L<n> (or #L<a>-L<b>).
Version-split members link the older layout too. Reuse a diagram from
docs/assets/diagrams/ instead of drawing a new one. -->

## How Pakunoda finds it

<!-- Step by step, as a Mermaid flow or a reused SVG layout. Name the rule from
docs/no-btf/reference/anchor-rules.md or the population invariant. Facts come
from the code and module docstrings only. -->

## Why the answer is unique

<!-- Why exactly one offset survives: the hit count the rule demands, the
ordinal declaration order, or the population invariant. -->

### When it declines

<!-- Each refusal the code can emit for this member, with its trigger. -->

## Source and tests

<!-- GitHub links to the files in the front matter. -->
