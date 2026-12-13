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

To determine whether an address belongs to a loaded module, `__module_address` first checks the
address bounds in `mod_tree`. This object also contains a latch tree of the module memory
regions. Volatility uses `mod_tree` or the older pair `module_addr_min` and `module_addr_max` in
`linux.hidden_modules`, `linux.kthreads`, `linux.malware.modxview`,
`linux.tracing.ftrace.CheckFtrace` and several other plugins (see `core/vol3_contract.py`).

## At a glance

| | |
|---|---|
| Kernel object | `struct mod_tree_root mod_tree` defined in [`mod_tree`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L83) |
| Used when | BTF is available and the symbol table omits `mod_tree`, as with `KALLSYMS_ALL=n` or `KALLSYMS=n`. |
| Architectures | x86_64 and aarch64 have the instruction decoder needed for the code analysis. The structural method requires no decoder. It uses BTF offsets to examine the `modules` ring, module memory and the data window. |
| Kernel versions | BTF must describe `struct mod_tree_root` with a latch-tree `root` (`CONFIG_MODULES_TREE_LOOKUP=y`). Kernel v4.2 introduced [`mod_tree`](https://elixir.bootlin.com/linux/v4.2/source/kernel/module.c#L177). In v4.1, the kernel used only [`module_addr_min`](https://elixir.bootlin.com/linux/v4.1/source/kernel/module.c#L158) and `module_addr_max`. Builds without the tree retained this pair through v5.18. Pakunoda's Volatility contract expects [`mod_tree`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L783-L787) from v4.15 onwards and the pair on earlier releases. |
| Pakunoda function | `symbol_synthesis.mod_tree.ModTreeStep` calls `recovery.mod_tree.recover_mod_tree`. |

## What it is in the kernel

The global variable
[`mod_tree`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L83) starts on a
cache-line boundary. Its initialiser sets `addr_min = -1UL`. Two parts of
[`struct mod_tree_root`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L287)
are relevant for recovery.

- With
  [`MODULES_TREE_LOOKUP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/Kconfig#L400),
  the member
  [`root`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L289) is a
  [`latch_tree_root`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L44).
  It contains the sequence counter
  [`seq`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L45) and an
  array [`tree`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L46)
  of two `rb_root` structures, one per copy of the red-black tree.
- The fields
  [`addr_min`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L291) and
  [`addr_max`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L292) give
  the address bounds for module memory.

Before v5.19, the kernel declared the object as `static` in `kernel/module.c` (see
[`mod_tree_root`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L152)).

For each module region,
[`mod_tree_insert`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/tree_lookup.c#L78)
inserts its [`mtn`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L373)
node. Each
[`mod_tree_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L325)
contains a pointer to the owning module (`mod`) and a `latch_tree_node` with one `rb_node` per
copy of the tree. From v6.4 onwards, the nodes are part of `module.mem[]`. In the earlier layout
that Pakunoda supports, the nodes are in `core_layout` and `init_layout`. Pakunoda uses BTF to
distinguish these two layouts. The v4.2 kernel used `mtn_core` and `mtn_init` directly, which
this method does not handle.

Before searching the tree,
[`__module_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3321)
compares the address with `addr_min` and `addr_max`. For kernels with
`CONFIG_ARCH_WANTS_MODULES_DATA_IN_VMALLOC`, the kernel checks a separate pair of bounds for
core data. Pakunoda uses the first pair. The exported function
[`symbol_put_addr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L793)
reaches the check through its callees.

## How Pakunoda finds it

The step `ModTreeStep` follows the recovery of `modules`. It requires a BTF definition of
`struct mod_tree_root`. Normally, the step searches only if the table lacks `mod_tree`
([gap-only](../../reference/glossary.md#gap-only)). The option `--force-recovery synthesis` also
requests a search for a known symbol. BTF supplies the offsets in both cases.

We can use two properties of `mod_tree` to locate it. First, the code of `__module_address`
reads the two bounds. Second, starting from a loaded module, we can follow the parent links in
both trees and search the data window for the pair of root pointers.

When modules are available as starting points, the structural result takes precedence and any
result from the code must agree. If the list is empty or Pakunoda cannot read it, only the code
can supply an address. In the current pipeline, the pointer reader rejects the value 1 in the
root's parent and colour word. Thus, the structural walk cannot reach a root, and
[`_code_fallback`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L247)
checks the candidate from the code when modules are available.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    B(BTF layout, code route) -->|no latch-tree BTF| X[withheld or not recovered]
    B --> C{module seeds?}
    C -->|no, code answers| F[mod_tree, de-shifted]
    C -->|no, code silent| X
    C -->|yes| D(climb mtn nodes to R0, R1)
    D --> E(one slot holding R0, R1)
    E --> G{validators pass?}
    G -->|yes, code agrees or silent| F
    G -->|no| H(validate the code answer)
    D -->|no roots in the current pipeline| H
    E -->|0 or 2+ slots| H
    H -->|passes| F
    H -->|fails, or none| X
    G -->|yes, code disagrees| X
```

## Details

In the following, we describe the layout, the two methods and the checks that determine whether
Pakunoda accepts an address. The constants link to their entries in
[Thresholds](../../reference/thresholds.md).

### What BTF must describe

**What is read.** The function
[`_root_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L269)
needs the offsets of `root.tree`, `addr_min`, `addr_max` and the sequence counter in
[`struct mod_tree_root`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L287).
The distance between `tree[0]` and `tree[1]` equals the size of one array element. For the word
width, Pakunoda uses the size of `addr_min`.

To locate the counter, Pakunoda tries `root.seq.seqcount.sequence`, `root.seq.sequence` and
`root.seq` in this order. It uses the first path that BTF resolves
([`_SEQUENCE_PATHS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L89)).

**The layouts across versions.** Three changes affect these offsets and the availability of the
tree.

- **The seqcount.** In v5.10, the type of
  [`latch_tree_root.seq`](https://elixir.bootlin.com/linux/v5.10/source/include/linux/rbtree_latch.h#L45)
  changed to `seqcount_latch_t`. This type wraps a `seqcount_t` (see
  [`seqcount_latch_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seqlock.h#L588)),
  whose counter is
  [`sequence`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/seqlock_types.h#L34).
  Before v5.10, the type of
  [`seq`](https://elixir.bootlin.com/linux/v5.9/source/include/linux/rbtree_latch.h#L45) was
  `seqcount_t`.
- **The latch tree.** Since the split in v5.19, kernels with module support define
  `struct mod_tree_root` even when they store only the bounds. The
  [`root`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/internal.h#L289) member
  requires
  [`MODULES_TREE_LOOKUP`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/Kconfig#L400).
  In v6.12, any of `PERF_EVENTS`, `TRACING` or `CFI_CLANG` enables it. If BTF describes the type
  without `root`, Pakunoda reports `MOD_TREE_NO_LATCH_TREE_WARNING` and skips the search. From
  v4.2 to v5.18, the kernel defined
  [`mod_tree_root`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L152) only for
  builds with the tree. Other builds used two static variables, e.g.
  [`module_addr_min`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L212). In
  this case, BTF has no `mod_tree_root` and the step reports `MOD_TREE_NOT_APPLICABLE_WARNING`.
- **The nodes in each module.** From v6.4 onwards, each entry in
  [`module.mem`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L466)
  contains an [`mtn`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L373)
  member. The older supported layout uses
  [`core_layout`](https://elixir.bootlin.com/linux/v6.1/source/include/linux/module.h#L422) and
  `init_layout` (see
  [`mtn`](https://elixir.bootlin.com/linux/v6.1/source/include/linux/module.h#L336)). The
  function
  [`_mtn_offsets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L324)
  obtains the offsets of all `mem[i].mtn` members or the available offsets in the older layout.

**Pinned by.** [`test_pre_6_4_core_layout`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py#L241)
and [`test_modules_tree_lookup_n_refuses`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py#L430).

### The code route: one load pair

**What is read.** The function
[`_module_address_bodies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L479)
first tries to read the entire body of
[`__module_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3321).
Its initial bounds check loads
[`addr_min`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3325) and
`addr_max`. With `KALLSYMS=n`, the export table can supply the address through v5.8, when the
kernel still exported
[`__module_address`](https://elixir.bootlin.com/linux/v5.8/source/kernel/module.c#L4476).

From v5.9 onwards, a run without kallsyms can start at the exported
[`symbol_put_addr`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L793),
which calls
[`__module_text_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L806).
This function in turn calls
[`__module_address`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L3375).
Before v5.19, the check used
[`module_addr_min`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L4521). On a
build with the tree, the macro
[`module_addr_min`](https://elixir.bootlin.com/linux/v5.10/source/kernel/module.c#L160) expanded
to `mod_tree.addr_min`.

**The check.** Within each body,
[`_pair_candidates`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L491)
looks for pairs of load targets at a distance of `offsetof(addr_max) - offsetof(addr_min)`. Each
pair [nominates](../../reference/glossary.md#nomination) the address `low - offsetof(addr_min)`,
where `low` is the target corresponding to `addr_min`. The order of the loads is irrelevant. An
immediate address does not qualify as a load.

For
[`_plausible_root`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L350),
the sequence counter and both tree pointers must be readable. Each pointer must be NULL or lie
in the module window if one is known. The bounds must either match the initial values
`{addr_min = ~0UL, addr_max = 0}` or satisfy `addr_min <= addr_max`. In the latter case, both
must lie in the module window if one is available. Across all bodies,
[`_code_route`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L459)
requires one distinct candidate that passes these checks.

**Why these values.** The initialiser sets
[`addr_min`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L84) to `-1UL`
and leaves `addr_max` at zero. The function
[`__mod_update_bounds`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/main.c#L97)
can only decrease the lower bound and increase the upper bound.

To obtain the module window,
[`_module_range`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/mod_tree.py#L173)
first calls the architecture's `module_va_range`. On x86_64, the inclusive range extends from
[`0xffffffffa0000000`](../../reference/thresholds.md#x86-64-modules-low) to
[`0xfffffffffeffffff`](../../reference/thresholds.md#x86-64-modules-high). If the architecture
supplies no range, Pakunoda can use `[MODULES_VADDR, VMALLOC_END)` from the
[vmcoreinfo](../../reference/glossary.md#vmcoreinfo) note. If neither source supplies a range,
it skips the window checks.

Starting at `symbol_put_addr`, Pakunoda follows direct calls to a depth of two
([`_CALLEE_DEPTH`](../../reference/thresholds.md#mod-tree-callee-depth)) and examines at most 32
additional bodies ([`_MAX_BODIES`](../../reference/thresholds.md#mod-tree-max-bodies)). Both
limits are heuristics. If the compiler inlines neither call, a depth of one misses
`__module_address`. Going deeper adds more bodies to decode. This method requires the x86_64 or
aarch64 decoder.

**Pinned by.** The cases in
[`TestCodeRoute`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py#L309)
cover the initial values, the exclusion of immediate addresses and the depth limit. The walk
reaches a function at depth two and stops before depth three.

### Climbing to the latch roots

**What is read.** The function
[`_loaded_module_regions`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/mod_tree.py#L40)
obtains the loaded modules from the `modules` ring. It uses the head recovered during synthesis
or, if that failed, the one in the table. These modules serve as starting points (seeds) for the
walk.

At each `mtn` offset, Pakunoda examines
[`mod_tree_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/module.h#L325)`.node.node[0]`
and the adjacent `rb_node` at `node[1]`. Both nodes contain a
[`__rb_parent_color`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_types.h#L6)
word.

**The check.** The function
[`_first_roots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L527)
skips an unused `mtn` with a zero parent and colour word. For each of the two nodes,
[`_climb`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L553)
computes `parent = __rb_parent_color & ~3` and follows the parent links. A NULL parent
identifies a root only if the complete word is 1, i.e. the root is black.

A cycle or an unreadable word ends the attempt. Each walk examines at most 64 nodes
([`_MAX_CLIMB`](../../reference/thresholds.md#mod-tree-max-climb)), so a root 64 or more links
away is out of reach. Let R0 and R1 denote the addresses of the root nodes of `tree[0]` and
`tree[1]`, respectively. Pakunoda uses the first pair for which
`R1 == R0 + sizeof(struct rb_node)`.

**Why these values.** The kernel defines the mask and colour in
[`__rb_parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_augmented.h#L174)
and
[`RB_BLACK`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_augmented.h#L172).
Within a
[`latch_tree_node`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L40),
the two `rb_node` members are adjacent. The function
[`latch_tree_insert`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L144)
inserts each node into `tree[0]` and then into `tree[1]`, preserving the insertion order in both
trees. Once the update completes, both trees have the same shape. Thus, the root of the second
tree is the `node[1]` adjacent to the first root. A capture during an update can violate this
relation.

The limit of 64 nodes is a heuristic. It exceeds the expected height of a red-black tree for the
number of loaded modules. A lower limit could stop a deep walk. A higher one would allow a
longer walk through corrupt data. The first repeated node terminates a cycle.

![A seed module's mtn nodes climbing to the roots R0 and R1 of the two latch copies, the one aligned slot in the data window holding R0 then R1, and a note that on a pipeline run no climb reaches a root](../../assets/diagrams/mod-tree-latch-roots.svg)

**Pinned by.** `test_smeared_copy_refuses` and `test_no_mtn_in_btf_refuses` in
[`TestStructuralRoute`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py#L237).

### The one slot holding both roots

**What is read.** Pakunoda searches the [data window](../../reference/glossary.md#data-window)
of the kernel image. When `_etext` is available, the window covers `[_etext, _etext + 32 MiB)`
and ends earlier if `_end` imposes a lower limit
([`TABLE_SEARCH_SPAN`](../../reference/thresholds.md#table-search-span)). The range must form a
[linear window](../../reference/glossary.md#linear-window).

If `_etext` is missing or the range fails this check,
[`_data_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/windows.py#L37)
tries `[init_task - 8 MiB, init_task + 20 MiB)` (see
[`_INIT_MM_SCAN_RADIUS`](../../reference/thresholds.md#init-mm-scan-radius) and
[`_SCAN_SPAN`](../../reference/thresholds.md#kobject-scan-span)). If neither range is linear,
the structural method reports `MOD_TREE_NO_DATA_WINDOW_WARNING`.

**The check.** The function
[`_slot_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L583)
searches for the bytes of R0 in both byte orders. A match must start on a word boundary. Reading
a pointer at this position must give R0, and a second read one `rb_root` later must give R1.

For a single match,
[`_unique_slot`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L568)
subtracts `offsetof(root.tree)` from the slot address to obtain `mod_tree`. No match gives
`MOD_TREE_SLOT_NOT_FOUND_WARNING`. Multiple matches give `MOD_TREE_SLOT_AMBIGUOUS_WARNING`.

**Why.** The static fields `tree[0].rb_node` and `tree[1].rb_node` hold the two root addresses
one `rb_root` apart. A second pair can indicate a copy of the object. The structural search
cannot distinguish the two.

**Worked example.** Suppose R0 is `0xffffffffc0a41158` and an `rb_node` occupies 24 bytes. This
gives R1 = `0xffffffffc0a41170`. In the data window, R0 occurs at `0xffffffff82b1c348` and R1 at
`0xffffffff82b1c350`, 8 bytes later. The offset of `root.tree` is 8. Subtracting it from the
first slot address gives `0xffffffff82b1c340` for `mod_tree`.

**Pinned by.** See `test_slot_with_r0_but_not_r1_is_not_a_hit`,
`test_two_slots_in_the_data_window_refuse` and
`test_image_window_hit_outside_data_window_is_ignored`.

### The validators

**The check.** The function
[`_validate`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L397)
applies four checks in order. First, the 32-bit sequence counter must be readable and even.
Second, the object must pass `_plausible_root`. Third,
[`_contains_modules`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L416)
requires at least one non-empty module region. For each such region, the interval
`[addr_min, addr_max]` must satisfy `addr_min <= base` and `addr_max >= base + size`.

Finally, an in-order walk of `tree[0]` must terminate within 65536 nodes
([`_MAX_TREE_NODES`](../../reference/thresholds.md#mod-tree-max-nodes)). For every node,
`mtn.mod` must point to a seed module. The total number of nodes must at least equal the number
of seed modules
([`_closure_failure`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L430)).
The message `MOD_TREE_INVALID_WARNING` identifies the first check that failed.

**Why these values.** An update calls `raw_write_seqcount_latch` before modifying each copy.
Readers use
[`latch_tree_find`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L200)
to select a copy according to
[`seq & 1`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/rbtree_latch.h#L208). An
even count selects `tree[0]`, which Pakunoda walks.

The bounds retain the lowest and highest addresses reached. Thus, the containment check uses
`<=` and `>=`. The upper bound can exceed the end of the last region that is still in use.

The comparison uses the total node count. It does not require a separate node for each seed.
From v6.4 onwards, a module can contribute several regions, so the number of nodes usually
exceeds the number of modules. Earlier kernels normally had one node per module and an
additional one for each module still in initialisation.

The maximum of 65536 nodes is a heuristic. A smaller value could exclude a large set of modules.
A larger one would extend the walk through corrupt data.

**Pinned by.** See `test_odd_seqcount_refuses`, `test_bounds_must_contain_every_region`,
`test_node_owned_by_an_unseeded_module_refuses` and `test_fewer_nodes_than_modules_refuses`.

### Reconciling the routes

**The check.** Without seed modules,
[`recover_mod_tree`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L209)
returns the result or refusal from the code. With seeds, it accepts a validated structural
result if the code yields the same address or no address. A different address gives
`MOD_TREE_ROUTES_DISAGREE_WARNING`.

If any part of the structural search fails,
[`_code_fallback`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py#L247)
can still accept an address from the code. It requires the BTF node layout and applies the same
`_validate` checks. Pakunoda publishes the [de-shifted](../../reference/glossary.md#de-shift)
address.

**Why.** The structural checks relate the candidate to the modules on the ring. An empty tree
has no starting node, so only the code can identify the object in this case. When seeds are
available, even a candidate found solely through the code must pass the structural checks.

**Pinned by.** See
[`TestSelection`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py#L403)
and the tests for the integration of the step in
[`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py).

## Why the answer is unique

In a consistent capture, the two latch copies lead to roots one `rb_node` apart. A capture
during an update can violate this condition. The structural search requires a single pair of
pointers to these roots in the image data window. It then checks the owners of the nodes and the
bounds of all module regions. As `addr_max` records a high-water mark, it can lie beyond the
last region of the currently loaded modules.

The code provides another way to locate the object. The bounds check in `__module_address` loads
`addr_min` and `addr_max` from addresses separated by the distance that BTF specifies. Immediate
addresses in the same function, e.g. those of tracepoint static keys, cannot form a load pair.
Exactly one distinct candidate must pass the plausibility checks.

### When it declines

- `MOD_TREE_NOT_APPLICABLE_WARNING` indicates that BTF defines no `struct mod_tree_root`. This
  occurs with `CONFIG_MODULES=n` or without a latch tree before v5.19. Pakunoda records the
  reason without starting a search.
- If BTF lacks the latch-tree `root`, the sequence counter, the `tree` array or the bounds, the
  step reports `MOD_TREE_NO_LATCH_TREE_WARNING`. It skips layouts that contain only the bounds.
- The code analysis reports `MOD_TREE_NO_BODIES_WARNING` if it cannot examine any function body.
  If no candidate passes, the reason is `MOD_TREE_CODE_NOT_FOUND_WARNING`. More than one valid
  candidate gives `MOD_TREE_CODE_AMBIGUOUS_WARNING`.
- The structural search requires a BTF node layout (`MOD_TREE_NO_NODE_BTF_WARNING`), a pair of
  roots (`MOD_TREE_NO_ROOT_WARNING`) and a data window (`MOD_TREE_NO_DATA_WINDOW_WARNING`). An
  unsuccessful slot search gives `MOD_TREE_SLOT_NOT_FOUND_WARNING` or
  `MOD_TREE_SLOT_AMBIGUOUS_WARNING`, depending on the number of matches.
- `MOD_TREE_INVALID_WARNING` identifies a failed check. Possible causes include an odd or
  unreadable sequence counter, implausible bounds or tree pointers, or a range that excludes a
  module region. The walk of `tree[0]` can also fail to terminate within the limit, encounter an
  owner outside the seed set or find too few nodes.
- `MOD_TREE_ROUTES_DISAGREE_WARNING` indicates that the two methods identified different
  objects.

See [Kernel regimes](../../how-it-works/regimes.md) and the
[symbol index](index.md).

## Source and tests

- [`symbol_synthesis/mod_tree.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/mod_tree.py)
- [`recovery/mod_tree.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/mod_tree.py)
- Tests: [`recovery/test_mod_tree.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/test_mod_tree.py),
  [`test_r242_wiring.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_r242_wiring.py)
