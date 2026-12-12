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
| Architectures | x86_64 and aarch64. The code route needs an instruction decoder. The structural route needs no decoder: it takes its offsets from BTF and reads the `modules` ring, module memory and the data window. |
| Kernel versions | Kernels whose BTF defines `struct mod_tree_root` with a latch-tree `root` (`CONFIG_MODULES_TREE_LOOKUP=y`). The kernel adds [`mod_tree`](https://elixir.bootlin.com/linux/v4.2/source/kernel/module.c#L177) in 4.2. Version 4.1 has only [`module_addr_min`](https://elixir.bootlin.com/linux/v4.1/source/kernel/module.c#L158) and `module_addr_max`, and builds without the tree keep that pair up to 5.18. Pakunoda's Volatility contract expects [`mod_tree`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L783-L787) from 4.15 and the pair before 4.15. |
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
`core_layout` and `init_layout`. Pakunoda accepts both spellings from BTF.
[`__module_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3321)
tests `addr_min` and `addr_max` before it searches the tree. The exported
[`symbol_put_addr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L793)
reaches it through its callees.

## How Pakunoda finds it

`ModTreeStep` runs right after `modules`. It searches only when BTF describes `struct mod_tree_root` and the
table does not already name `mod_tree` ([gap-only](../../reference/glossary.md#gap-only)), unless
`--force-recovery synthesis` is given. Every
offset comes from BTF.

The code route reads the bounds check in `__module_address`. The
structural route climbs the latch tree from the loaded modules to its roots and finds the one
data slot that holds them. With modules loaded the structural route is primary and the code
route must agree; with none loaded the code route answers alone. On a pipeline run the reader
refuses a root's colour word (1) as no kernel pointer, so no climb reaches a root and
[`_code_fallback`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L247)
answers.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    B(BTF layout, code route) -->|no latch-tree BTF| X[withheld or not recovered]
    B --> C{modules loaded?}
    C -->|no, code answers| F[mod_tree, de-shifted]
    C -->|no, code silent| X
    C -->|yes| D(climb mtn nodes to R0, R1)
    D --> E(one slot holding R0, R1)
    E --> G{validators pass?}
    G -->|yes, code agrees or silent| F
    G -->|no| H(validate the code answer)
    D -->|no roots, as on every pipeline run| H
    E -->|0 or 2+ slots| H
    H -->|passes| F
    H -->|fails, or none| X
    G -->|yes, code disagrees| X
```

## Details

The subsections follow the chart. Constants link to their rows in
[Thresholds](../../reference/thresholds.md).

### What BTF must describe

**What is read.** [`_root_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L269)
needs four members of [`struct mod_tree_root`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L287):
`root.tree`, `addr_min`, `addr_max` and a seqcount. The element size of the `root.tree` array is
the stride between `tree[0]` and `tree[1]`, and the size of `addr_min` is the word width. The seqcount path is the
first of `root.seq.seqcount.sequence`, `root.seq.sequence` or `root.seq` that BTF resolves
([`_SEQUENCE_PATHS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L89)).

**The layouts across versions.** These are the version differences the code handles:

- **The seqcount.** Since 5.10
  [`latch_tree_root.seq`](https://elixir.bootlin.com/linux/v5.10/source/include/linux/rbtree_latch.h#L45)
  is a `seqcount_latch_t`, which wraps a `seqcount_t`
  ([`seqcount_latch_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seqlock.h#L588))
  whose counter is
  [`sequence`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seqlock_types.h#L34).
  Before 5.10 the member is a plain
  [`seq`](https://elixir.bootlin.com/linux/v5.9/source/include/linux/rbtree_latch.h#L45)
  `seqcount_t`.
- **The latch tree itself.** Since the 5.19 split, `struct mod_tree_root` always exists but holds
  [`root`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L289) only under
  [`MODULES_TREE_LOOKUP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/Kconfig#L400),
  which is on whenever `PERF_EVENTS`, `TRACING` or `CFI_CLANG` is. Without it BTF has the struct but
  no `root`, and the step records `MOD_TREE_NO_LATCH_TREE_WARNING`; the bounds-only layout is not
  searched. From 4.2 to 5.18 the struct is a static that exists only with the tree
  ([`mod_tree_root`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L152)). Without
  the tree the kernel keeps two plain statics, such as
  [`module_addr_min`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L212); BTF then
  defines no `mod_tree_root`, and the step records `MOD_TREE_NOT_APPLICABLE_WARNING`.
- **Where a module keeps its nodes.** From 6.4 each
  [`module.mem`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L466) entry
  holds a
  [`mtn`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L373); before, the
  nodes sit in [`core_layout`](https://elixir.bootlin.com/linux/v6.1/source/include/linux/module.h#L422)
  and `init_layout`
  ([`mtn`](https://elixir.bootlin.com/linux/v6.1/source/include/linux/module.h#L336)).
  [`_mtn_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L324)
  returns every `mem[i].mtn` offset, or the two legacy ones.

**Pinned by.** [`test_pre_6_4_core_layout`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py#L241)
and [`test_modules_tree_lookup_n_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py#L430).

### The code route: one load pair

**What is read.** The whole-body sweep of
[`__module_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3321),
whose first test loads both bounds,
[`addr_min`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3325). Under
`KALLSYMS=n` the table names that function while the kernel exports it, up to 5.8
([`__module_address`](https://elixir.bootlin.com/linux/v5.8/source/kernel/module.c#L4476)).
From 5.9 such a run starts from the exported
[`symbol_put_addr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L793) and
follows its callees: it calls
[`__module_text_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L806),
which calls
[`__module_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3375)
([`_module_address_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L479)).
Before 5.19 the same check reads
[`module_addr_min`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L4521), which
the tree build defines as
[`module_addr_min`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L160)
`mod_tree.addr_min`.

**The check.** Among a body's load targets, every pair exactly
`offsetof(addr_max) - offsetof(addr_min)` apart [nominates](../../reference/glossary.md#nomination) `low - offsetof(addr_min)`
([`_pair_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L491)).
Only loads pair; an address built as an immediate never does. A nominee passes
[`_plausible_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L350)
when its seqcount reads and both tree pointers are NULL or inside the module window. Its bounds
must also be the never-loaded fingerprint `{addr_min = ~0UL, addr_max = 0}`, or satisfy
`addr_min <= addr_max` with both inside the module window. Exactly one nominee must pass
([`_code_route`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L459)).

**Why these values.** The fingerprint is the kernel's initialiser,
[`addr_min`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L84) `= -1UL`;
the initialiser leaves `addr_max` out, so it is zero.
[`__mod_update_bounds`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L97)
only ever lowers the one and raises the other. The module window is the architecture's
`module_va_range` (on x86_64
[`0xffffffffa0000000`](../../reference/thresholds.md#x86-64-modules-low) to
[`0xfffffffffeffffff`](../../reference/thresholds.md#x86-64-modules-high)), else
`[MODULES_VADDR, VMALLOC_END)` from the [vmcoreinfo](../../reference/glossary.md#vmcoreinfo) note
([`_module_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/mod_tree.py#L173)).

The callee walk goes [`_CALLEE_DEPTH`](../../reference/thresholds.md#mod-tree-callee-depth) (2)
calls deep and decodes at most [`_MAX_BODIES`](../../reference/thresholds.md#mod-tree-max-bodies)
(32) bodies besides `symbol_put_addr`. Two is the depth the kernel source above needs; both
bounds are heuristic. A depth of one misses `__module_address` when neither call is inlined; a
larger one only decodes more. The route needs the x86_64 or aarch64 decoder.

**Pinned by.** [`TestCodeRoute`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py#L309)
(the empty-tree fingerprint, immediates never pair, depth two reached and depth three not).

### Climbing to the latch roots

**What is read.** The seeds are the modules on the `modules` ring, the synthesis's own head or the
table's ([`_loaded_module_regions`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/mod_tree.py#L40)).
For each seed and each `mtn` offset, the node
[`mod_tree_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L325)`.node.node[0]`
and the next `rb_node`, `node[1]`, each with its
[`__rb_parent_color`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_types.h#L6).

**The check** ([`_first_roots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L527)).
An `mtn` whose colour word is 0 is in no tree and is skipped. Each climb follows
`parent = __rb_parent_color & ~3` until the parent is NULL, and that node's word must be exactly 1,
a black root ([`_climb`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L553)).
A climb fails on a cycle, on a bad read, or when the root is 64 or more links up. It reads at
most [`_MAX_CLIMB`](../../reference/thresholds.md#mod-tree-max-climb) (64) nodes. The first seed whose
two roots satisfy `R1 == R0 + sizeof(struct rb_node)` wins.

**Why these values.** The mask and the colour come from
[`__rb_parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_augmented.h#L174)
and [`RB_BLACK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_augmented.h#L172).
The root equation comes from the latch. A
[`latch_tree_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L40)
holds two adjacent `rb_node`s, and
[`latch_tree_insert`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L144)
inserts the same node into `tree[0]` and then `tree[1]` with the same ordering. The two copies
therefore have the same shape, and the root of copy 1 is the `node[1]` beside the root of copy 0.
A copy caught mid-update can break the equation.

64 is a heuristic bound, far above the height of a red-black tree over any module count. A
smaller bound stops a deep climb; a larger one only follows a long corrupt chain further. The
climb stops at the first node it sees twice, so a cycle ends early.

![A seed module's mtn nodes climbing to the roots R0 and R1 of the two latch copies, the one aligned slot in the data window holding R0 then R1, and a note that on a pipeline run no climb reaches a root](../../assets/diagrams/mod-tree-latch-roots.svg)

**Pinned by.** `test_smeared_copy_refuses` and `test_no_mtn_in_btf_refuses` in
[`TestStructuralRoute`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py#L237).

### The one slot holding both roots

**What is read.** The image [data window](../../reference/glossary.md#data-window). It is
`[_etext, _etext + 32 MiB)` when the table names `_etext`, cut at `_end` when it names that too
([`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span)). Otherwise it is
`[init_task - 8 MiB, init_task + 20 MiB)`
([`_INIT_MM_SCAN_RADIUS`](../../reference/thresholds.md#init-mm-scan-radius),
[`_SCAN_SPAN`](../../reference/thresholds.md#kobject-scan-span),
[`_data_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L37)).
Each window must be a [linear window](../../reference/glossary.md#linear-window). When the
`_etext` window is not, Pakunoda tries the `init_task` window. When neither is, the structural
route stops with
`MOD_TREE_NO_DATA_WINDOW_WARNING`.

**The check** ([`_slot_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L583)).
The search looks for R0's bytes in both byte orders. A hit counts when it is word-aligned, the pointer
there reads as R0, and the pointer one `rb_root` later reads as R1. Exactly one hit is allowed;
`mod_tree` is the hit minus `offsetof(root.tree)`
([`_unique_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L568)).
No hit gives `MOD_TREE_SLOT_NOT_FOUND_WARNING`, two or more give `MOD_TREE_SLOT_AMBIGUOUS_WARNING`.

**Why.** `tree[0].rb_node` and `tree[1].rb_node` are the only static words that point at both
roots one `rb_root` apart. A second slot holding both means a copy of the object, and the step does
not choose.

**Worked example** (illustrative). R0 = `0xffffffffc0a41158`, so R1 = `0xffffffffc0a41170` (24-byte
`rb_node`). The window holds R0 at `0xffffffff82b1c348` and R1 at `0xffffffff82b1c350`, 8 bytes
later. With `root.tree` at offset 8, `mod_tree` = `0xffffffff82b1c340`.

**Pinned by.** `test_slot_with_r0_but_not_r1_is_not_a_hit`, `test_two_slots_in_the_data_window_refuse`,
`test_image_window_hit_outside_data_window_is_ignored`.

### The validators

**The check** ([`_validate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L397))
runs four validators in order. The 32-bit seqcount must be even, and the object must pass
`_plausible_root`. Then `[addr_min, addr_max]` must contain every non-empty module region
([`_contains_modules`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L416)).
Last, an in-order walk of `tree[0]` must be finite within
[`_MAX_TREE_NODES`](../../reference/thresholds.md#mod-tree-max-nodes) (65536). In that walk every
node's `mtn.mod` must be a seed module, and the node count must reach the seed-module count
([`_closure_failure`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L430)).
`MOD_TREE_INVALID_WARNING` names the first failure.

**Why these values.** Each update calls `raw_write_seqcount_latch` before changing each copy,
and readers use the copy that
[`latch_tree_find`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L200)
selects with
[`seq & 1`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L208). An
even count means readers were using `tree[0]`, the copy the closure walk reads. The containment
test uses `<=` and `>=` because the bounds are high-water marks.

The node count is a total, not a per-module check. From 6.4 a module can contribute several
regions, so the walk normally finds more nodes than modules. Before 6.4 it finds one node per module, and one more for each module
that is still in its init. 65536 is a heuristic ceiling; too small refuses a large module set, too large only
walks a corrupt tree longer.

**Pinned by.** `test_odd_seqcount_refuses`, `test_bounds_must_contain_every_region`,
`test_node_owned_by_an_unseeded_module_refuses`, `test_fewer_nodes_than_modules_refuses`.

### Reconciling the routes

**The check** ([`recover_mod_tree`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L209)).
With no seed modules, the code route's answer or refusal is the result. With seeds, a validated
structural answer wins when the code route agrees or is silent, and `MOD_TREE_ROUTES_DISAGREE_WARNING`
refuses when it names another object. When the structural route fails at any step,
[`_code_fallback`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L247)
accepts the code answer only if it passes the same `_validate`.
The answer is [de-shifted](../../reference/glossary.md#de-shift) and published.

**Why.** The structural route ties the object to the modules actually loaded. The code route is
the only one that works on an empty tree, so it can answer alone there. With modules loaded it
never bypasses the structural validators.

**Pinned by.** [`TestSelection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py#L403)
and the step wiring in [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py).

## Why the answer is unique

The structural route ties the object to the modules that are really loaded.
Only the real `mod_tree` holds the roots of a tree whose nodes belong to those
modules. Both latch copies must lead to roots exactly one `rb_node` apart.
A copy caught mid-update can fail that test. The slot search covers only the
image data window, and a second slot holding both roots is a refusal. The bounds must
cover every module region, because `addr_max` is a high-water mark that can
lie past the end of the last loaded region.

The code route rests on the kernel's own bounds check. Only `addr_min` and
`addr_max` are loaded at exactly their BTF distance. Immediates, such as
tracepoint static-key addresses built in the same body, are not loads and
never pair.

### When it declines

- `MOD_TREE_NOT_APPLICABLE_WARNING`: BTF defines no `struct mod_tree_root`
  (`CONFIG_MODULES=n`, or no latch tree before 5.19). The step records it
  without a search.
- `MOD_TREE_NO_LATCH_TREE_WARNING`: BTF lacks the latch-tree `root`, its
  seqcount, the `tree` array or the bounds. The bounds-only layout is not
  searched.
- `MOD_TREE_NO_BODIES_WARNING`, `MOD_TREE_CODE_NOT_FOUND_WARNING`,
  `MOD_TREE_CODE_AMBIGUOUS_WARNING`: the code route had no body, no valid load
  pair, or more than one validated candidate.
- `MOD_TREE_NO_NODE_BTF_WARNING`, `MOD_TREE_NO_ROOT_WARNING`,
  `MOD_TREE_NO_DATA_WINDOW_WARNING`, `MOD_TREE_SLOT_NOT_FOUND_WARNING`,
  `MOD_TREE_SLOT_AMBIGUOUS_WARNING`: the structural route could not climb the
  tree, had no window to search, or found no slot or several.
- `MOD_TREE_INVALID_WARNING`: the located object fails a validator, and the
  message names it. The validators catch an odd seqcount, implausible bounds or
  tree pointers, and bounds that miss a module. They also catch a `tree[0]` that
  is not finite, a node owned by an unseeded module, and too few nodes.
- `MOD_TREE_ROUTES_DISAGREE_WARNING`: the two routes name different objects.

See [Kernel regimes](../../how-it-works/regimes.md) and the
[symbol index](index.md).

## Source and tests

- [`symbol_synthesis/mod_tree.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/mod_tree.py)
- [`recovery/mod_tree.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py)
- Tests: [`recovery/test_mod_tree.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
