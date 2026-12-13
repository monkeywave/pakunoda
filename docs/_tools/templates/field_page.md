---
# Copy to docs/no-btf/fields/<struct>.<member>.md. The slug must be a key of
# docs/_tools/inventory.py::expected_field_pages().
kernel_ref: v6.12            # the kernel version every elixir link on this page uses
regimes: [no-BTF]            # regimes this recovery runs in
arch: [x86_64, aarch64, x86_32]  # list only architectures supported by the code
source:                      # repository-relative paths checked by tests/docs
  - src/pakunoda/recovery/layout/<module>.py
tests:
  - tests/unit/<test_module>.py
---

# `<struct>.<member>`

<!-- In one sentence, state what the member contains and which Volatility 3 plugins read it. -->

## At a glance

| | |
|---|---|
| Kernel object | [`<struct>.<member>`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/<header>.h#L<n>) |
| Used when | <!-- e.g. leg A uses init_task as an anchor when BTF is missing --> |
| Architectures | <!-- e.g. all ports, with the width determined by the pointer size --> |
| Kernel versions | <!-- e.g. from 4.19 (rule `since`), or every supported kernel --> |
| Tier | <!-- EXACT, ORDINAL, POPULATION, BOUND or CODE --> |
| Emitted to the ISF | <!-- yes, or "run metadata only" (inventory.FieldPage.emitted_to_isf) --> |
| Pakunoda function | `<module>.<function>` |

## What it is in the kernel

<!-- Describe the position of the member, the value assigned by the static
initialiser in init_task (or init_mm, init_cred, ...) and the code that updates
it at runtime. Use each kernel identifier as the link text. Link to
https://elixir.bootlin.com/linux/v6.12/source/<path>#L<n> (or #L<a>-L<b>).
If the layout changed, also link to the older version. Reuse an existing
diagram from docs/assets/diagrams/. -->

## How Pakunoda finds it

<!-- Summarise the steps in a diagram with at most 8 nodes, 2 diamonds and
18 characters per diamond label. Include the shared config: header from
AUTHORING.md. Name the rule in docs/no-btf/reference/anchor-rules.md or the
population invariant. Use only facts from the code and module docstrings. -->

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

<!-- Explain why only one offset remains. Refer to the required match count,
the ordinal declaration order or the population invariant, as applicable. -->

### When it declines

<!-- List each refusal for this member and the condition that triggers it. -->

## Source and tests

<!-- Link to each file listed in the front matter on GitHub. -->
