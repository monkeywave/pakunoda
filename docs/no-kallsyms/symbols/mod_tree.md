---
kernel_ref: v6.12
regimes: [KALLSYMS_ALL=n, KALLSYMS=n]
arch: [x86_64, aarch64]
technique: [code-anchored, list walk]
source:
  - src/pakunoda/symbol_synthesis/mod_tree.py
  - src/pakunoda/recovery/mod_tree.py
tests:
  - tests/unit/recovery/test_mod_tree.py
  - tests/unit/test_r242_wiring.py
---

# `mod_tree`

`mod_tree` is the kernel's latch tree of loaded-module memory regions, with the
address bounds that `__module_address` checks first. Volatility uses it, or the
older `module_addr_min`/`module_addr_max` pair, in `linux.hidden_modules`,
`linux.kthreads`, `linux.malware.modxview`, `linux.tracing.ftrace.CheckFtrace`
and several other plugins (`core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct mod_tree_root mod_tree` defined in [`mod_tree`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L83) |
| Used when | The symbol table does not name `mod_tree`: `KALLSYMS_ALL=n` or `KALLSYMS=n`, with BTF |
| Architectures | x86_64 and aarch64. The code route needs an instruction decoder; the structural route reads BTF offsets only. |
| Kernel versions | Kernels whose BTF defines `struct mod_tree_root` with a latch-tree `root` (`CONFIG_MODULES_TREE_LOOKUP=y`). Pakunoda's Volatility contract scopes the symbol from 4.15. |
| Pakunoda function | `recovery.mod_tree.recover_mod_tree`, run by `symbol_synthesis.mod_tree.ModTreeStep` |

## What it is in the kernel

[`mod_tree`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L83)
is a cacheline-aligned global initialised with `addr_min = -1UL`. Its type
[`struct mod_tree_root`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L287)
holds:

- [`root`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L289),
  a [`latch_tree_root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L44)
  with a [`seq`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L45)
  count and two rb-tree copies,
  [`tree`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L46);
  present only under
  [`MODULES_TREE_LOOKUP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/Kconfig#L400);
- [`addr_min`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L291) and
  [`addr_max`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L292),
  the bounds of all module memory.

Before 5.19 the same object was a static in `kernel/module.c`
([`mod_tree_root`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L152)).

[`mod_tree_insert`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/tree_lookup.c#L78)
adds each module region's
[`mtn`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L373)
node, a
[`mod_tree_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L325)
that carries the owning `mod` and a `latch_tree_node` with one `rb_node` per
tree copy. Since 6.4 the node sits in `module.mem[]`; before that it was in
`core_layout`. Pakunoda accepts both spellings from BTF.
[`__module_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3321)
tests `addr_min` and `addr_max` before it searches the tree. The exported
[`symbol_put_addr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L793)
reaches it through its callees.

## How Pakunoda finds it

`ModTreeStep` runs right after `modules`, only when BTF has the latch root and
the table does not already name `mod_tree`. Every offset comes from BTF.

1. **Code route.** Pakunoda decodes `__module_address` by name. Under
   `KALLSYMS=n`, where that name is not exported, it decodes `symbol_put_addr`
   and its callees to depth two. Any two load targets exactly
   `offsetof(addr_max) - offsetof(addr_min)` apart nominate
   `low - offsetof(addr_min)`. A nominee must have a readable seqcount, two
   tree pointers that are NULL or inside the module window, and either the
   never-loaded fingerprint `{addr_min = ~0UL, addr_max = 0}` or ordered bounds
   inside the module window. Exactly one nominee may pass.
2. **Structural route** (needs at least one loaded module, read from the
   `modules` ring). From a module's `mtn.node.node[0]` and `node[1]`, Pakunoda
   climbs `__rb_parent_color & ~3` to a black root in each latch copy and
   requires `R1 == R0 + sizeof(struct rb_node)`.
3. It then searches the image data window for the one aligned slot holding
   `R0` with `R1` one `rb_root` later. That slot is `tree[0]`, `tree[1]`.
4. **Validation.** The candidate needs an even seqcount, plausible bounds and
   tree pointers, `[addr_min, addr_max]` containing every module region, and
   an in-order walk of `tree[0]` whose every node's `mtn.mod` is a seed module,
   with at least one node per module.
5. **Reconciliation.** With modules loaded the structural route is primary,
   and the code route must agree when it answers. If the structural route
   fails, the code answer is accepted only when it passes the same validators.
   With no module loaded, the code route answers alone.

The module window is the architecture's module range, or
`[MODULES_VADDR, VMALLOC_END]` from the vmcoreinfo note.

```mermaid
flowchart TD
    A["BTF: struct mod_tree_root"] --> B["Code route: load pair<br/>addr_min/addr_max apart"]
    A --> C{"modules loaded?"}
    C -->|no| B2{"one plausible<br/>code nominee?"}
    C -->|yes| D["Climb each module's mtn nodes<br/>to roots R0 and R1"]
    D --> E["One slot in the data window<br/>holding R0, R1"]
    E --> F{"validators pass?"}
    F -->|yes| G{"code route agrees<br/>or is silent?"}
    G -->|yes| H["mod_tree named"]
    G -->|no| X["withheld: routes disagree"]
    F -->|no| X2["withheld: invalid"]
    B2 -->|yes| H
    B2 -->|no| X3["not recovered"]
```

## Why the answer is unique

The structural route ties the object to the modules that are really loaded.
Only the real `mod_tree` holds the roots of a tree whose nodes belong to those
modules, and both latch copies must lead to roots exactly one `rb_node` apart.
A smeared copy fails that test. The slot search is limited to the image data
window, and a second slot holding both roots is a refusal. The bounds must
cover every module region, because `addr_max` is a high-water mark and never
an exact end.

The code route rests on the kernel's own bounds check. Only `addr_min` and
`addr_max` are loaded at exactly their BTF distance. Immediates, such as
tracepoint static-key addresses built in the same body, are not loads and
never pair.

### When it declines

- `MOD_TREE_NOT_APPLICABLE_WARNING`: BTF defines no `struct mod_tree_root`
  (`CONFIG_MODULES=n` or no latch tree). The step is not run.
- `MOD_TREE_NO_LATCH_TREE_WARNING`: BTF lacks the latch-tree `root` or the
  bounds. The bounds-only layout is not searched.
- `MOD_TREE_NO_BODIES_WARNING`, `MOD_TREE_CODE_NOT_FOUND_WARNING`,
  `MOD_TREE_CODE_AMBIGUOUS_WARNING`: the code route had no body, no valid load
  pair, or more than one validated candidate.
- `MOD_TREE_NO_NODE_BTF_WARNING`, `MOD_TREE_NO_ROOT_WARNING`,
  `MOD_TREE_NO_DATA_WINDOW_WARNING`, `MOD_TREE_SLOT_NOT_FOUND_WARNING`,
  `MOD_TREE_SLOT_AMBIGUOUS_WARNING`: the structural route could not climb the
  tree, had no window to search, or found no slot or several.
- `MOD_TREE_INVALID_WARNING`: the located object fails a validator, named in
  the message (odd seqcount, bounds that miss a module, a node owned by an
  unseeded module, too few nodes).
- `MOD_TREE_ROUTES_DISAGREE_WARNING`: the two routes name different objects.

See [Kernel regimes](../../how-it-works/regimes.md) and the
[symbol index](index.md).

## Source and tests

- [`symbol_synthesis/mod_tree.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/mod_tree.py)
- [`recovery/mod_tree.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py)
- Tests: [`recovery/test_mod_tree.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
