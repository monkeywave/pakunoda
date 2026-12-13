# Leg A: static anchors

The values in a static kernel object can reveal the offsets of its members.

The compiler initialises several static objects in the kernel image from designated
initialisers. Many of their members point to other static objects with known symbol addresses.
For example, [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65)
sets [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125) to `&init_fs`,
and [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) sets
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) to `swapper_pg_dir`.

To identify `task_struct.fs`, Pakunoda reads `init_task` one pointer-sized word at a time and
compares each word with the address of `init_fs`. If exactly one word matches, its offset gives
the position of the member in this build. The function `recover_static_anchors` in
[`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
implements the search. The individual rules are defined in
[`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py).

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../assets/diagrams/init-task-words.svg)

The [init_task](../how-it-works/init-task.md) guide explains how Pakunoda locates the idle task
and uses it as an anchor. The [anchor rules](reference/anchor-rules.md) table lists all rules
directly from the implementation.

## The scan at a glance

The solver reads each instance once. For each rule, it compares the number of matches with the
expected count. Some members require additional checks. To distinguish them, Pakunoda follows a
link to `kthreadd` or examines pointers within `init_files`. The diagram summarises the
procedure. The [Details](#details) section gives the checks, numerical limits and tests for each
step.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    I(instance address) -->|named or derived| W(read the window)
    I -->|unnamed| X[refused]
    W --> K(match words by rule kind)
    K --> C{hits == expect?}
    C -->|one| E[EXACT]
    C -->|expected set| O[ORDINAL by offset]
    C -->|other count| X
    W --> H(kthreadd hop, init_files resolver)
    H -->|one survivor| E
    H -->|by position| O
    H -->|none or several| X
```

## The instances

The table `INSTANCE_STRUCTS` associates six static objects with their structure types.

| Instance | Struct | Initialised in |
|---|---|---|
| `init_task` | `task_struct` | [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) |
| `init_mm` | `mm_struct` | [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32), boundaries by [`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) |
| `init_nsproxy` | `nsproxy` | [`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) |
| `init_cred` | `cred` | [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) |
| `init_struct_pid` | `pid` | [`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49) |
| `init_files` | `files_struct` | [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) |

If an instance has no address in the symbol table, the solver reports *"`<instance>`: not in
kallsyms"*. With a text-only table (`CONFIG_KALLSYMS_ALL=n`), the layout leg first tries to
derive the missing addresses
([`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)).
It can locate `init_cred`, `init_files` and the task of `kthreadd` from `init_task`, and
`init_mm` from a data word that contains the page-table root.

Existing entries in kallsyms take precedence. For each `symbol` or `boundary` match against a
derived address, the solver adds `(derived)` to the evidence. See
[`init_cred`](../no-kallsyms/symbols/init_cred.md),
[`init_files`](../no-kallsyms/symbols/init_files.md) and
[`init_mm`](../no-kallsyms/symbols/init_mm.md) for the derivations.

## Reading one instance

The read starts at the address of the instance and ends at the next higher kernel symbol or
after 16 KiB (`WINDOW_CAP`), whichever comes first. Stopping at the next symbol prevents a word
in the neighbouring object from satisfying the rule.

If the next symbol lies within this limit, its distance from the base also gives a `BOUND` claim
for the size, e.g. *"init_task+0x… == &… (next kallsyms symbol)"*. Padding or an object that
kallsyms omits can occupy part of the interval. The distance is therefore an upper bound.

At each pointer-aligned offset, the solver applies the architecture's `mask_pointer` function to
the word before comparing it. On aarch64, `KASAN_SW_TAGS` and MTE can store an allocation tag in
the top byte. The mask removes the tag and restores the kernel sign extension, which allows the
pointer to match the symbol address. The solver preserves NULL as zero because some rules
compare this value explicitly.

The index contains only kernel virtual addresses. Otherwise, a small per-CPU offset such as
`0x4000` could match a word containing flags.

When the page-table walk passes its self-test, the solver uses Tier B. Otherwise, it uses Tier
A, which can read only the kernel image (see [two tiers of reads](index.md#two-tiers-of-reads)).
Most anchor rules need only Tier A because the static objects reside in the image. Checking live
lists and the three parent and leader pointers in the tasks of kthreadd and PID 1 requires Tier
B to follow pointers into the slab.

## Rule kinds

Each `AnchorRule` specifies the structure, the member, the instance to examine and the kind of
match.

| Kind | Condition for a match | Example |
|---|---|---|
| `symbol` | The word contains a target address or the address of an alias supplied by the architecture. | `task_struct.files == &init_files` |
| `boundary` | The value matches a label that the architecture associates with the boundary (`start_code` or `brk`). | `mm_struct.start_code == _text` |
| `self` | The word contains the address of the instance itself. | `real_parent`, `parent` and `group_leader` all contain `&init_task`. |
| `self_list` | A `list_head` points to itself or a node in a live list links back to it. | `mm_struct.mmlist` |
| `string` | The bytes match a target string including its terminating NUL. | `task_struct.comm` contains `swapper/0` or `swapper`. |
| `interior` | The pointer refers to a location inside the instance. The `init_files` resolver checks the destination. | `files_struct.fdt == &init_files.fdtab` |
| `deref_hop` | The solver follows a link to `kthreadd` as described below. The table includes these rules for completeness. | `children`, `sibling`, `tasks`, `ptraced` and `ptrace_entry` |

A rule specifies its targets by name. The solver resolves these names and compares each word
with the resulting set of addresses. Several names can refer to the same address. For example,
the targets of `task_struct.stack` include both `init_stack` and `init_thread_union`.

The architecture supplies additional spellings separately. For a `symbol` rule,
`required_symbol_aliases` adds names such as `init_top_pgt` and `init_level4_pgt` for
`mm_struct.pgd` on x86_64. On this architecture, `swapper_pg_dir` is a preprocessor alias and
has no separate kallsyms entry.

For a `boundary` rule, `init_mm_boundary_aliases` maps each role to possible labels. The generic
labels are `_text` and `_stext` for `start_code` and `_end` for `brk`. On x86_64, the lists also
include `startup_64` and `__brk_base`, respectively. On x86_32, only `__brk_base` is added. Both
x86 variants pass the value of `_brk_end` to
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843).

Each `string` pattern includes a terminating NUL. Consequently, `swapper` cannot match the
prefix of `swapper/0`. If the window contains both names at different offsets, the rule counts
two matches and declines the assignment.

## Hit counts and tiers

The value of `expect` determines exactly how many matches a rule requires.

- If the rule expects one match and finds one, it produces an `EXACT` claim.
- If the count matches a larger expected set, the solver orders the offsets and assigns the
  names in the `ordinal` tuple in declaration order. Each named position gives an `ORDINAL`
  claim. For example, the two words equal to `&init_cred` identify
  [`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) and then
  [`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122). A `None` entry
  requires a match without assigning a name, as for the semaphore wait list that precedes
  `mmlist` in `init_mm`.
- For any other count, the refusal identifies the rule and every match, *"`<rule>`: expected
  `<n> <kind>` hit(s) in `<instance>`, found `<m> (<offsets>)`"*.

Before counting, the solver checks whether the table identifies any target of a `symbol` or
`boundary` rule. If none is available, it reports *"`<rule>`: target(s) `<names>` not in
kallsyms"*. This distinguishes an absent symbol from a window that contains no matching value.

A match can occur inside a member. The parameter `inner_words` gives the distance back to its
start in pointer-sized words. Before v4.19, `init_task` contained the
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) array. The
`pid` pointer lies two words into each entry. The rule therefore expects three matches for
`init_struct_pid` and subtracts two words from the first offset. For `pid.numbers`, the match
for `init_pid_ns` occurs one word into the member at
[`ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59).

## Versioned rules

A rule that depends on the kernel release specifies `since`, `until` or both as `(major, minor)`
pairs. The lower limit is inclusive and the upper limit is exclusive.

| Rule | Range | Why |
|---|---|---|
| `task_struct.thread_pid` | from 4.19 | replaced the `pids` array |
| `task_struct.pids` | before 4.19 | Three matches for `init_struct_pid` are necessary. The first identifies the array. |
| `nsproxy.pid_ns` | before 3.11 | renamed to [`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39) |
| `nsproxy.pid_ns_for_children` | from 3.11 | the same word under its new name |
| `nsproxy.cgroup_ns` | from 4.6 | cgroup namespaces |
| `nsproxy.{time_ns,time_ns_for_children}` | from 5.6 | The two time namespace members form an ordinal pair. |
| `mm_struct.user_ns` | from 4.10 | |
| `mm_struct.owner` | before 3.16 | The member remains present. From v3.16 onwards, `start_kernel` no longer writes `&init_task` to it ([`dc6f6c97f1d3`](https://github.com/torvalds/linux/commit/dc6f6c97f1d3d58fef81f0f9db0c7d068b2cf392)). |

Without a known kernel release, the solver declines each version-dependent rule with *"`<rule>`:
kernel version unknown"*.

## Resolving the list members

The two words of a list head initialised with
[`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23)
contain its own address. Several members in a static task have this pattern, so it cannot
distinguish [`children`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L118),
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L119) and
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114). The solver
uses the task of kthreadd as an additional reference. It obtains the address from
[`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L36) or, if
that symbol is missing, from the layout derivation. Without a usable address, it declines all
five list members together (*"…: kthreadd_task unreadable or not in kallsyms"*).

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

**`children` and `sibling`.** After boot, PID 1 and kthreadd are children of `init_task`. Their
`sibling` nodes link them into the list. The last pointer, `init_task.children.prev`, therefore
refers to the `sibling` node in kthreadd. Subtracting the base of kthreadd's task gives the
offset of `sibling`.

At this offset in `init_task`, the list head must point to itself. Exactly one word must satisfy
the check. It identifies `sibling` and places the start of `children` one word before
`children.prev`. Both offsets are `EXACT`.

**`ptraced` and `ptrace_entry`.** In declaration order, `group_leader` follows `sibling` by two
words. This position must contain a self-pointer. The list heads at three and five words after
the start of `sibling` must each point to themselves. If both checks pass, the solver assigns
`ptraced` and `ptrace_entry` as `ORDINAL`. On failure, it lists the offsets that it checked.

**`tasks`.** Apart from `children`, the solver expects one live list head for
[`tasks`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L96). Both pointers
must lead outside the span of the named kernel objects, and at least one node must link back. A
single such head gives an `EXACT` offset. If kthreadd also lies two steps along this ring, the
solver records an additional witness.

With a text-only symbol table, the window can extend into neighbouring objects and contain
several live lists. PID 1 lies between `init_task` and kthreadd on the task ring. Thus, at the
candidate offset, the `prev` pointer in kthreadd must equal the `next` pointer in `init_task`.
Exactly one list must pass this additional check. Otherwise, the refusal names both the
surviving lists and all live candidates.

**The parent triple.** The members
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L116),
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) and
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) all
contain `&init_task`. Once the solver locates `children` and `sibling`, it checks the two words
before `children` for `real_parent` and `parent`. It checks the word two positions after
`sibling` for `group_leader`. All three must point to `init_task`.

The solver checks kthreadd and, if it has located `tasks`, the task identified by `tasks.next`
(PID 1). In each child, the leader slot must contain the child's own address and both parent
slots must contain `&init_task`. The leader then receives the `EXACT` tier and the two parents
receive `ORDINAL`.

The evidence lists and excludes other self-pointers. On arm64, for example, the saved `current`
in the thread context points to `init_task` and likewise points to each child in its own
context. If the solver could not place `children` and `sibling`, the `self` rule counts
self-pointers in the entire window. It requires exactly three and assigns all three names in
declaration order as `ORDINAL`.

## Resolving `init_files`

The first file table lies inside
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454). The member
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) points to the embedded
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L457), whose
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) points further into the
object at `fd_array`. To locate these members, the solver collects pointers into the interior of
the instance and excludes the words of list heads that point to themselves.

Each candidate points to a possible `fdtab`. This structure begins with the 32-bit `max_fds`, so
the first pointer, `fd`, lies one pointer-sized word into the structure. Exactly one candidate
must have another interior pointer at this position. It identifies `files_struct.fdt` and
`files_struct.fdtab` as `EXACT` and `fdtable.fd` and `files_struct.fd_array` as `ORDINAL`.

## Details

The following sections describe how Pakunoda obtains each address, limits the scan, evaluates
the individual rules and assigns the `EXACT` and `ORDINAL` tiers. The last steps cover the two
resolvers and the values that can produce additional matches. Each rule has its own section so
that field pages can link to it directly. Numerical limits link to their entries in
[Thresholds](../reference/thresholds.md).

### Instance addresses {#instance-addresses}

**What is read.** Before reading memory, the solver looks up each name in `INSTANCE_STRUCTS`
([`rules.py#L113`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L113)).
It uses the runtime addresses from kallsyms and the names that earlier steps supplied, e.g. from
the vmcoreinfo note or the [`__ksymtab` carve](../no-kallsyms/index.md#ksymtab-carve).

**The check.** The layout leg first combines the derived names with the symbol table. In
`effective = {**derived.names, **symbols}`, existing entries take precedence
([`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)).
The function `recover_static_anchors`
([`anchors.py#L207-L212`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L207-L212))
uses the resulting address or reports *"`<instance>`: not in kallsyms"* if the name is absent.

A `symbol` or `boundary` match against a derived name carries the marker `(derived)` in its
evidence. A `BOUND` claim for the size omits this marker.

| Instance | Where its address comes from | Page |
|---|---|---|
| `init_task` | The table must supply this address. For a text-only table, the `__ksymtab` carve can recover it because the kernel exports `init_task`. | [`init_task`](../no-kallsyms/symbols/init_task.md) |
| `init_mm` | Use the table or apply rule F to a data word equal to the page-table root and followed by `_etext` within the search window. | [`init_mm`](../no-kallsyms/symbols/init_mm.md) |
| `init_cred` | Use the table or apply rule C to the unique pointer pair below `comm` whose target starts with a counter. | [`init_cred`](../no-kallsyms/symbols/init_cred.md) |
| `init_files` | Use the table or apply rule E′ to the unique word in `init_task` whose target has the `fdt` pattern. | [`init_files`](../no-kallsyms/symbols/init_files.md) |
| `init_nsproxy` | The table must supply this address. The symbol page describes a separate derivation using BTF. | [`init_nsproxy`](../no-kallsyms/symbols/init_nsproxy.md) |
| `init_struct_pid` | The table must supply this address. | none |
| kthreadd's task for the list checks | Read `*kthreadd_task` or use rule D to locate the task named `kthreadd` two steps along a live list. | [`kthreadd`](../no-kallsyms/symbols/kthreadd.md) |

**Why these sources.** Each of the six static objects has a name in the kernel source. A
[`CONFIG_KALLSYMS_ALL=n`](../reference/glossary.md#kallsyms-all) table omits these objects,
although it contains text symbols and, since v6.10, the section markers
[`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and
`__stop_`. For each missing address that the solver can derive, one structural rule must leave a
unique candidate. The corresponding symbol pages describe these rules.

**Illustration.** The figure from the overview shows how the words of an instance correspond to
named addresses.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../assets/diagrams/init-task-words.svg)

**Worked example** (illustrative). The export carve adds `init_task` to a text-only table. The
name `init_cred` is still missing. Rule C derives `init_cred = 0xffffffff82a5d260`, so the
`cred` rule records `init_task+0x7a0 == &init_cred (derived)` and
`init_task+0x7a8 == &init_cred (derived)`.

**Pinned by.** [`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333),
[`test_a_derived_name_is_marked_in_the_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L822)
and [`test_solver_kwargs_mark_only_names_kallsyms_lacks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L1042).

### How far the scan reads {#anchor-window}

**What is read.** Starting at the base of the instance,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
issues a `raw` read for the string rules and reads a pointer-sized word at each pointer-aligned
offset. The function `canonical_pointer` applies the architecture's tag mask to each pointer and
preserves NULL as 0.

**The check.** The distance to the next higher kernel virtual address in the index determines
the length of the window, up to 16 KiB
([`WINDOW_CAP`](../reference/thresholds.md#layout-window-cap),
[`window_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L74)).
The function
[`KallsymsIndex.build`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L46)
indexes only kernel virtual addresses. Small per-CPU offsets can therefore neither limit the
window nor match a target.

The word scan stops at the first unreadable word. It excludes all words beyond that gap. If the
next symbol lies within the cap,
[`size_bound_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L82)
also records the distance as a `BOUND` claim.

**Why this value.** The kernel specifies no single maximum size for these objects. The window
must accommodate an entire `task_struct`. Across 27 measured kernels, the largest occupied
14,016 bytes (`task_struct_size` in `docs/_tools/measurements.json`). The maximum for the 5
arm64 kernels was 9,280 bytes.

A smaller window could omit the last members of a large structure. A larger one could include
matching words from subsequent objects. Where available, the next symbol limits this risk. With
a text-only table, the window usually reaches the cap unless a section marker or a name supplied
by an earlier step falls within it.

![With a full table, the next kallsyms symbol limits the window and gives a BOUND claim. With a text-only table, the window can extend beyond the structure to the 16 KiB limit.](../assets/diagrams/anchor-window-bound.svg)

**Worked example** (illustrative). Suppose `init_task` starts at `0xffffffff82a0c140`. With the
next symbol 0x2a40 bytes above this address, the window contains 1,352 words on x86_64. The
solver records 0x2a40 as a `BOUND` for `sizeof(task_struct)` with the evidence
*"init_task+0x2a40 == &… (next kallsyms symbol)"*.

**Pinned by.** [`test_next_after_and_window_length`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_sizes.py#L38),
[`test_size_bound_claim_from_the_next_symbol`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_sizes.py#L54),
[`test_a_word_past_an_unreadable_gap_is_outside_the_window`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L690)
and [`test_tiny_per_cpu_addresses_never_match`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L594).

### `symbol` rules {#kind-symbol}

**What is read.** The solver compares each word in the window with the addresses of the named
targets.

**The check.** The function
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)
extends the target list with `required_symbol_aliases` for the architecture. If none of these
names resolves to an address,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports *"`<rule>`: target(s) `<names>` not in kallsyms"* before counting. Otherwise, each word
equal to any address in the set gives one match
([`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)).
The solver records evidence such as `init_task+0x7d0 == &init_fs`. The matches are then
[counted](#counting).

**Why it works.** The initialiser assigns `&init_fs` to
[`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125), `&init_files` to
[`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126) and
`&init_struct_pid` to
[`thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L143). The
compiler stores each value at the offset of the corresponding member in this build. Since the
solver compares addresses, a word that matches both `init_stack` and `init_thread_union` at the
same address still counts only once.

**Illustration.** In [`init-task-words.svg`](#instance-addresses) above, each highlighted
matching row represents one `symbol` match.

**Worked example** (illustrative). In a window of 0x2a40 bytes at `init_task`, only the word at
+0x7e8 equals `&init_nsproxy`. The rule expects one match. It assigns `task_struct.nsproxy` the
`EXACT` tier at +0x7e8 with a width of one pointer.

**Pinned by.** [`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111),
[`test_alias_sets_match_by_address_and_name_every_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L170),
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
and [`test_x86_64_resolves_the_alias_sets_the_table_used_to_spell`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L635).

### `boundary` rules {#kind-boundary}

**What is read.** For each boundary, the solver compares words in `init_mm` with the
corresponding labels for the architecture.

**The check.** A `boundary` rule specifies a role, `start_code` or `brk`, without listing
explicit targets. The function `rule_targets` obtains the target names from
`init_mm_boundary_aliases`
([`anchors.py#L243-L244`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L243-L244)).
The solver then applies the same matching and counting rules as for `symbol`.

All architectures use `_text` and `_stext` for `start_code` and `_end` for `brk`
([`base.py#L42`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L42)).
On x86_64, `startup_64` is also a possible start of code. Both x86_64 and x86_32 include
`__brk_base` for `brk`.

**Why these labels.** During boot,
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) sets
four boundaries. The x86 implementation passes `_text`, `_etext`, `_edata` and the value of
`_brk_end`
([`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843)).
On arm64, the arguments are `_stext`, `_etext`, `_edata` and `_end`
([`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280)).

The symbol `startup_64` shares the address of `_text`. Unless early boot reserved brk pages,
`_brk_end` equals `__brk_base`. After such a reservation, the stored value can differ from every
listed label and the count check fails. The labels for `end_code` and `end_data` have the same
spelling on all architectures, so these members use ordinary `symbol` rules.

![init_mm's words: pgd matched to init_top_pgt through the x86_64 alias, two self-pointing list heads of which the second is mmlist, start_code and brk matched through the boundary roles, end_code, end_data and user_ns matched by symbol](../assets/diagrams/anchor-init-mm-words.svg)

**Worked example** (illustrative). On x86_64, `start_code` has the candidate names `_text`,
`_stext` and `startup_64`. Both `_text` and `startup_64` refer to `0xffffffff81000000`. One word
in `init_mm` contains this address at +0x100. The solver thus identifies `mm_struct.start_code`
as `EXACT` at +0x100.

**Pinned by.** [`test_boundary_rules_carry_a_role_and_no_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L135),
[`test_a_boundary_rule_without_a_role_resolves_nothing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L662)
and [`test_aarch64_resolves_only_the_generic_names`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L640).

### `string` rules {#kind-string}

**What is read.** The solver examines the raw bytes at every offset in the window, including
unaligned offsets.

**The check.** The function
[`_string_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L366)
searches for each target string and its terminating NUL. The only `string` rule applies to
`task_struct.comm`. It requires exactly one match for `swapper/0` or `swapper`
([`IDLE_TASK_COMMS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L40)).
The width is 16 bytes (`TASK_COMM_LEN`).

**Why these strings.** The initialiser sets `comm` to
[`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38)
(`"swapper"`). On modern SMP kernels, the scheduler uses
[`"%s/%d", INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742)
to rename the idle task of the boot CPU to `swapper/0`. Kernels built without SMP and older
versions such as 2.6.26 retain the bare name.

Including the NUL prevents `swapper` from matching the prefix of `swapper/0`. At any given
offset, only one spelling can match (see [comm pinning](../reference/glossary.md#comm-pinning)).

![The window contains swapper/0 and a NUL at +0x7b8. The eighth byte is a slash, so only the longer NUL-terminated pattern matches.](../assets/diagrams/anchor-string-needles.svg)

**Worked example** (illustrative). The only idle name in the window is `swapper/0\0` at +0x7b8.
This single match identifies `task_struct.comm` as `EXACT` at +0x7b8 with a width of 16 bytes.
If the window also contained `swapper\0` at +0x1f40, the two matches would cause a refusal.

**Pinned by.** [`test_bare_swapper_comm_pins_comm_on_a_pre_per_cpu_kernel`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L292),
[`test_swapper_slash_0_comm_yields_exactly_one_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L302)
and [`test_both_comm_spellings_in_one_window_refuse_with_two_hits`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L311).

### `self_list` rules {#kind-self-list}

**What is read.** The solver treats each pair of adjacent words as a possible
[`list_head`](../reference/glossary.md#list-head). For a candidate live list, it also reads the
links in the two nodes that the pair references.

**The check.** If both `next` and `prev` contain the address of the head,
[`_list_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L380)
counts one match with two witnesses (a
[detached list head](../reference/glossary.md#detached-list-head)). If both words contain kernel
addresses outside the span of the indexed symbols, the pair is a candidate
[live list head](../reference/glossary.md#live-list-head)
([`_live_list_hit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L394)).

At least one of `next->prev` and `prev->next` must point back to the head. Each verified link
adds one witness. Tier A cannot follow these pointers into the slab, so a live list requires
Tier B. The only `self_list` rule, `mm_struct.mmlist`, expects 2 matches. It leaves the first
unnamed and assigns the second a claim that spans two pointers.

**Why it works.** The macro
[`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23) sets
both pointers to the address of the list head. In `init_mm`, this applies to
[`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L41) and the wait list of
[`mmap_lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L876),
which precedes it in declaration order. Once the system swaps, `mmlist` can link `mm_struct`
objects in the slab. The links back to the head then identify the live list.

**Illustration.** The diagram `anchor-init-mm-words.svg` [above](#kind-boundary) shows both list
heads pointing to themselves.

**Worked example** (illustrative, 64-bit). At +0x78, two words in `init_mm` contain its base
address plus 0x78. At +0xd0, the corresponding pair contains the base plus 0xd0. The expected
count of 2 is satisfied. The solver leaves +0x78 unnamed and assigns `mm_struct.mmlist` the
`ORDINAL` tier at +0xd0 with a width of 16 bytes.

**Pinned by.** [`test_live_mmlist_is_pinned_with_both_back_links`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L603)
and [`test_a_list_head_with_no_back_link_is_not_live`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L748).

### Counting hits: `expect`, `inner words` and the claim {#counting}

**What is read.** The solver orders the matches of a single rule by offset.

**The check.** The function
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
applies three rules.

1. The count must equal `expect`. Otherwise, the rule reports *"`<rule>`: expected `<n> <kind>`
   hit(s) in `<instance>`, found `<m> (<offsets>)`"* and assigns none of its members.
2. Without an `ordinal` tuple, `expect` is 1. The single match gives an `EXACT` claim.
3. With an `ordinal` tuple, the solver assigns the names to the matches in order of increasing
   offset. Each named position gives an `ORDINAL` claim. A `None` position requires a match but
   produces no claim.

To obtain the member offset,
[`_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L451)
subtracts `inner_words` pointer-sized words from the matching offset. The width is the explicit
width in the rule (16 for `comm`), two pointers for a `self_list`, unknown when `inner_words` is
set and one pointer otherwise
([`_claim_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L468)).
The solver skips rules for members that a resolver has already identified or refused
([`_already_settled`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L315)).

**Why these counts.** The initialiser determines `expect`. It assigns `.fs = &init_fs` once and
uses two
[`RCU_POINTER_INITIALIZER`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121)
lines for the credentials. Before v4.19, it also initialised one entry for each PID type. More
matches indicate an additional occurrence of the value. Fewer matches leave part of the expected
set missing. In either case, the solver cannot assign the names reliably.

The member layout determines `inner_words`. A
[`pid_link`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/pid.h#L70) starts with
a two-word `hlist_node` followed by the `pid` pointer. In a
[`upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50), the field
`int nr` occupies a word including any padding before
[`ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L52).

**Illustration.** In [`init-task-words.svg`](#instance-addresses), a single match gives an
`EXACT` claim. The two `init_cred` matches give `ORDINAL` claims 1/2 and 2/2.

**Worked example** (illustrative). The value `&init_pid_ns` occurs once at +0x60 in
`init_struct_pid`. For `pid.numbers`, `inner_words` equals 1. Subtracting one word on x86_64
gives +0x58 for `pid.numbers`. The width remains unknown.

**Pinned by.** [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241),
[`test_pid_numbers_is_one_word_before_its_namespace_pointer`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L231),
[`test_symbol_rules_are_exact_pointer_width`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L612)
and [`test_ordinal_rules_name_exactly_expect_positions`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L31).

### `since` and `until` {#version-bounds}

**What is read.** The function
[`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)
extracts the `(major, minor)` pair from the kernel version.

**The check.** The function
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
tests `since <= release < until` for the limits that the rule specifies. Outside this interval,
the solver skips the rule without recording a refusal. On that release, the member can be
absent, have a different name or receive a different value.

If the release is unknown, the solver reports *"`<rule>`: kernel version unknown"* for every
bounded rule. The remaining rules still apply
([`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)).
See [Versioned rules](#versioned-rules) for the intervals.

**Why these releases.** Each limit corresponds to a change in the initialiser. In v4.19,
`thread_pid` replaced the
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) array. In
v3.11,
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39)
replaced `pid_ns`. The kernel added
[`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L44) in v4.6,
[`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L47) in v5.6 and
[`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L45) in `init_mm` in
v4.10. From v3.16 onwards, the boot code no longer assigned `&init_task` to `init_mm.owner`.
Applying a rule on the wrong side of a version boundary could identify a nonexistent member or
omit a valid one.

**Worked example.** For v4.18, the solver applies the `task_struct.pids` rule and skips
`thread_pid`. Without a release, it skips both rules and records *"… kernel version unknown"*
for each.

**Pinned by.** [`test_pid_rules_split_at_4_19`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L57),
[`test_nsproxy_pid_ns_rename_at_3_11`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L66),
[`test_mm_owner_rule_stops_at_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L72)
and [`test_unknown_kernel_version_withholds_bounded_rules_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L324).

### Ordinal sets {#ordinal-sets}

An *ordinal set* consists of members whose positions the evidence identifies as a group. To
distinguish them, the solver assigns names in upstream declaration order. Each member identified
by order receives the [`ORDINAL`](../reference/glossary.md#layout-tier) tier. If the `EXACT`
offsets contradict that order, the [order witness](index.md#the-randstruct-check) withholds all
such claims. The following table lists the sets in the implementation.

| Set | Rule or resolver | Count | Assignment |
|---|---|---|---|
| `task_struct.{real_cred,cred}` | `symbol` on `init_cred` ([`rules.py#L184-L186`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L184-L186)) | expect 2 | lower offset `real_cred`, higher `cred` |
| `task_struct.pids` (before 4.19) | `symbol` on `init_struct_pid`, `inner_words` 2 ([`rules.py#L173-L183`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L173-L183)) | expect 3 | The first match identifies `pids`. The other two matches must exist and remain unnamed. |
| `nsproxy.{time_ns,time_ns_for_children}` (from 5.6) | `symbol` on `init_time_ns` ([`rules.py#L221-L230`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L221-L230)) | expect 2 | lower `time_ns`, higher `time_ns_for_children` |
| `mm_struct.mmlist` | `self_list` on `init_mm` ([`rules.py#L204`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L204)) | expect 2 | The first match, the `mmap_lock` wait list, remains unnamed. The second identifies `mmlist`. |
| `task_struct.{real_parent,parent,group_leader}` | the link to kthreadd ([`anchors.py#L709-L711`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L709-L711)) | by position | `group_leader` is `EXACT`. Both `real_parent` and `parent` are `ORDINAL`. |
| the same triple, without the hop | `self` on `init_task` ([`rules.py#L187`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L187)) | expect 3 | all three `ORDINAL`, in declaration order |
| `task_struct.{ptraced,ptrace_entry}` | the hop, by position after `sibling` ([`anchors.py#L538-L539`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L538-L539)) | 2 self-lists | `sibling` + 3 words, then + 5 words |
| `fdtable.fd`, `files_struct.fd_array` | the `init_files` resolver ([`anchors.py#L815-L818`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L815-L818)) | by position | `fd` lies one pointer-sized word into `fdtab`. It points to `fd_array`. |
| `cred.{suid,sgid,euid,egid,fsuid,fsgid}` | the eight ID fields in the population stage ([`population.py#L880`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L880)) | 6 slots after `gid` | Order from `CRED_ID_MEMBERS` (see [Leg A: population](leg-a-population.md)) |

**Why ordinal and not exact.** Several members can contain the same value. Both `real_cred` and
`cred` contain `&init_cred`. The two parent pointers, `real_parent` and `parent`, refer to
`init_task` in the idle task, kthreadd and PID 1. In each child, only `group_leader` points to
the task itself. This gives the member the `EXACT` tier when the child checks succeed.

Similarly, `ptraced` and `ptrace_entry` are both empty lists, and the six IDs after `gid` are
all 0 for root. In these cases, only the declaration order, e.g.
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1032)
before [`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1035),
distinguishes the names. Once the task ring confirms the result, the population stage records
`group_leader` as `EXACT` and both parent pointers as `ORDINAL`
([`_promote_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L925)).
For a triple identified by position, this adds witnesses without changing the tiers. After the
counting fallback, the same check can promote `group_leader` from `ORDINAL` to `EXACT`.

**Pinned by.** [`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178),
[`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188),
[`test_ordinal_conventions_are_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L48)
and [`test_every_id_of_the_verified_octet_is_claimed_in_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L364).

### `deref_hop` rules: the kthreadd hop {#kind-deref-hop}

**What is read.** The solver examines the words of `init_task` and the base address of
kthreadd's task. To identify `tasks`, it also reads the `prev` pointer in kthreadd's list node
at each candidate offset.

**The check.** The function
[`_resolve_task_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L481)
resolves the five `deref_hop` members (`children`, `sibling`, `tasks`, `ptraced` and
`ptrace_entry`) separately from the counted rules.

1. **Locate kthreadd**
   ([`_kthreadd_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L491)).
   Use the task address derived by rule D when available. Otherwise, read the pointer in
   `kthreadd_task`. The address must be a non-NULL kernel virtual address. Without one, the
   solver declines all five members together.
2. **Locate `children` and `sibling`**
   ([`_resolve_children`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L501)).
   At each offset of at least one pointer, calculate `word − kthreadd`. Exactly one result must
   equal the offset of a self-pointing list head in `init_task`. This result identifies
   `sibling`. The matching word is `children.prev`, so `children` starts one word earlier. Both
   members are `EXACT` and two pointers wide.
3. **Check `ptraced` and `ptrace_entry`**
   ([`_resolve_ptrace_pair`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L523)).
   Two words after the start of `sibling`, the value must equal `&init_task`. The list heads at
   `sibling` + 3 words and `sibling` + 5 words must point to themselves. Both claims are then
   `ORDINAL`.
4. **Identify `tasks`**
   ([`_resolve_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L544)).
   Exclude `children` from the live heads. One remaining head gives an `EXACT` claim. If the
   node in kthreadd satisfies `prev == init_task.tasks.next`, it adds a witness
   ([`_kthreadd_on_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L570)).
   With several live heads, exactly one must pass this test. If none is live, the solver
   declines `tasks`. Tier A alone cannot verify a live list.

**Why it works.** The function `rest_init` starts PID 1 as
[`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) and then starts
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725). Each call to
`copy_process` that links a child appends its `sibling` node to the parent's `children` list
with [`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2571). Idle
tasks have PID 0 and skip this step
([`p->pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2549)). Consequently,
`init_task` has these two children and `children.prev` points to the
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041) node of
kthreadd. In `init_task` itself, `sibling` remains empty and points to itself.

The same `copy_process` code links the processes into `init_task.tasks`
([`tasks`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572)), placing kthreadd
two steps from the head. In declaration order,
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042),
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1050) and
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051)
immediately follow `sibling`.

![In init_task, children.prev contains kthreadd's base plus 0x5c0. A self-pointing list at this offset identifies sibling at +0x5c0 and children at +0x5b0. Starting at +0x5a0, real_parent and parent precede children by two words and one word. Two words after sibling, group_leader precedes the self-pointing ptraced and ptrace_entry lists. The task of kthreadd confirms the parent and leader slots.](../assets/diagrams/anchor-children-hop.svg)

The following figure shows the corresponding `tasks` ring.

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

**Worked example** (illustrative). The base address of kthreadd's task is `0xffff8880041a8000`.
Subtracting it from `0xffff8880041a85c0`, the value at `init_task+0x5b8`, gives 0x5c0. The head
at `init_task+0x5c0` points to itself. This places `sibling` at +0x5c0 and `children` at +0x5b0.

At +0x5d0, the word contains `&init_task`. The next two heads point to themselves, identifying
`ptraced` at +0x5d8 and `ptrace_entry` at +0x5e8.

**Pinned by.** [`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351),
[`test_two_words_reaching_a_self_list_in_kthreadd_refuse_children_and_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L709),
[`test_ptrace_pair_refuses_when_the_lists_after_group_leader_are_not_self_lists`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L728),
[`test_a_second_live_list_off_kthreadds_ring_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L439),
[`test_torn_tasks_ring_is_accepted_with_one_witness`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L364)
and [`test_kthreadd_task_absent_from_kallsyms_refuses_the_hop`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L740).

### `self` rules: the parent triple {#kind-self}

**What is read.** The solver examines words that contain the address of `init_task` itself
([self-pointers](../reference/glossary.md#self-pointer)). It also checks the corresponding
positions in the tasks of kthreadd and PID 1 when the links identify them.

**The check.** Once `children` and `sibling` have known offsets,
[`_resolve_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L613)
uses the positions of the three members
([`_triple_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L628)).
The offset of `real_parent` is two words before `children`. The next word is `parent`. Two words
after the start of `sibling` lies `group_leader`. All three must point back to `init_task`.

For kthreadd and, once `tasks` is known, the task identified by `tasks.next`,
[`_triple_failures`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L654)
checks both parent slots for `&init_task` and the leader slot for the child's own base. On any
failure, the solver declines all three members and lists every failed check. It cannot then use
the counting rule. The evidence identifies any self-pointers outside these positions as
excluded.

If the solver could not place the two list members, the `self` rule applies to the whole window
([`_self_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L358)).
It requires exactly three self-pointers. All three claims are then `ORDINAL`.

The child tasks reside in the slab. Even with a named `kthreadd_task`, Tier A alone cannot
verify the children. Once the list positions are known, a missing page-table walk therefore
causes the solver to decline the triple.

**Why it works.** The initialiser assigns `&init_task` to
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L116),
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) and
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120). PID 1 and
kthreadd both have `init_task` as their parent and lead their own thread groups. The child
checks use these relationships to distinguish the leader from the parents. Checking specific
positions also prevents an additional self-pointer elsewhere from affecting the result.

**Illustration.** The diagram `anchor-children-hop.svg` [above](#kind-deref-hop) shows the three
positions around `children` and `sibling`, the confirming reads in a child and an excluded
self-pointer.

**Worked example** (illustrative). If `children` starts at +0x5b0 and `sibling` at +0x5c0, the
three slots lie at +0x5a0, +0x5a8 and +0x5d0. In both kthreadd and PID 1, the first two slots
contain `&init_task` and the third contains the base of the respective task.

The solver assigns `group_leader` the `EXACT` tier at +0x5d0. The offsets +0x5a0 for
`real_parent` and +0x5a8 for `parent` are `ORDINAL`. Each claim has three witnesses. The
evidence lists a self-pointer at +0x1a48 as excluded.

**Pinned by.** [`test_a_self_pointer_away_from_children_and_sibling_is_excluded`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L499),
[`test_a_child_contradicting_the_triple_refuses_without_the_ordinal_fallback`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L520),
[`test_unreadable_kthreadd_refuses_the_hop_and_keeps_the_triple_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L374)
and [`test_without_the_hop_a_fourth_self_pointer_refuses_the_counted_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L533).

### `interior` rules: the `init_files` resolver {#kind-interior}

**What is read.** The solver examines words in the `init_files` window that point strictly
inside it.

**The check.** The function
[`_interior_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L796)
associates each such word with the offset of its target. It excludes both words of each
self-pointing list head. For every remaining pointer,
[`_resolve_files_interiors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L782)
examines the word one pointer width after the target. This word must also point into the window.

Exactly one candidate must satisfy this condition. Otherwise, the resolver declines all four
members with *"files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an
interior pointer, found `<n>` (…)"*. The matching word identifies `fdt` and its target
identifies `fdtab`. Both are `EXACT`. At an offset of one pointer within `fdtab`, `fdtable.fd`
points to `fd_array`. These two members are `ORDINAL`
([`_files_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L805)).

**Why it works.** In
[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454),
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) points to the embedded
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47). The first
member of `fdtable` is the 32-bit
[`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27). At the
next pointer boundary,
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28) points to
[`fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56). The
other interior pointers, `close_on_exec`, `open_fds` and `full_fds_bits`, refer to one-word
bitmaps. Each bitmap is followed by another bitmap or a slot of `fd_array`.

The solver uses the declaration order in `fdtable` to locate `fd` and follows this pointer to
`files_struct.fd_array`. Both assignments depend on that order and receive the `ORDINAL` tier.
The diagram shows the v6.12 layout. Only kernels from v5.1 onwards initialise the excluded
`resize_wait` head to point to itself. Before v4.4, `full_fds_bits` was absent, so earlier
layouts contain fewer interior pointers (see
[`files_struct.fdt`](fields/files_struct.fdt.md#details)).

![Of the five interior pointers in init_files, only fdt points to a location followed by another interior pointer. The resolver excludes the wait-queue list head.](../assets/diagrams/anchor-init-files-interiors.svg)

**Worked example** (illustrative, x86_64). The words at +0x20 and +0x30 point to +0x28 and
+0xa0, respectively. Three more words at +0x38, +0x40 and +0x48 point to +0x88, +0x90 and +0x98.
Only the first target has an interior pointer one word later, at +0x28 + 8 = +0x30. Thus, `fdt`
lies at +0x20, `fdtab` at +0x28 and `fd_array` at +0xa0. Within the embedded table, `fdtable.fd`
has offset +0x8.

**Pinned by.** [`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549),
[`test_files_refuses_without_an_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L759)
and [`test_files_refuses_two_interior_chains`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L767).

### Decoys {#decoys}

The following cases show when a value can resemble an anchor and how the solver excludes it or
declines the assignment.

| Decoy | Where | What the code does |
|---|---|---|
| Words of the next object | A window that reaches the 16 KiB limit with a text-only table | Additional matches cause a count failure. For `tasks`, the solver uses the kthreadd check to distinguish several live lists. |
| Small per-CPU offsets such as `0x4000` | Every instance | The index excludes these offsets. They cannot limit a window or match a target. |
| Tagged pointers (arm64 MTE, `KASAN_SW_TAGS`) | Every word | The mask removes the tag before comparison. |
| Aliases at the same address | `symbol`, `boundary` | A word that matches this address counts once. |
| Both idle names or a second copy of one name | `comm` | Two matches cause a refusal. |
| The saved `current` in the arm64 thread context, which contains `&init_task` | `self` | The position check lists this pointer as excluded. With the counting rule, a fourth self-pointer causes a refusal. |
| The x86 `INIT_MM_CONTEXT` initialiser, where the `context.lock` mutex has a self-pointing [`wait_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mutex.h#L82) ([`INIT_MM_CONTEXT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/mmu.h#L72)) | `mmlist` | A third self-pointing head in `init_mm` exceeds the expected count of 2. The solver declines `mmlist`. |
| `_brk_end` above `__brk_base` | `brk` | If no listed label matches, the rule declines. |
| A second word that gives a self-list offset after subtraction of kthreadd's base | `children`/`sibling` | The solver declines both members. |
| Other live list heads | `tasks` | With several candidates, exactly one must reach kthreadd in two steps. |
| `close_on_exec`, `open_fds`, `full_fds_bits` | `init_files` | The word after each target contains no interior pointer. |

The `mmlist` case follows from the v6.12 source and the current rule. No test in the repository
exercises this case on an x86 image.

## Why the answers are unique

An `ORDINAL` assignment requires the exact set of candidates. A different count causes a
refusal, and each list resolver must identify a unique result. The
[order witness](index.md#the-randstruct-check) then compares the `EXACT` offsets in
`task_struct` with the declaration order. If they contradict this order, the solver withholds
every `ORDINAL` claim.

If the population stage or leg B assigns a different offset to the same member, the
[merge](index.md#the-merge-rule) discards the conflicting claims. As the anchor module states,
*"Nothing here guesses or prefers."*

## When it declines

| Refusal | Meaning |
|---|---|
| `<instance>: not in kallsyms` | Neither a symbol nor a derivation supplied an address for the instance. |
| `<rule>: target(s) … not in kallsyms` | The symbol table identifies none of the targets. |
| `<rule>: expected <n> <kind> hit(s) in <instance>, found <m> (…)` | The observed count differs from the expected count. |
| `<rule>: kernel version unknown` | A `since` or `until` rule requires a release. |
| `task_struct.{children,sibling,tasks,ptraced,ptrace_entry}: kthreadd_task unreadable or not in kallsyms` | The resolver has no usable address for the task of kthreadd. |
| `task_struct.{children,sibling}: expected 1 word == *kthreadd_task + a self-list offset, …` | The link to kthreadd does not identify a unique pair of offsets. |
| `task_struct.{ptraced,ptrace_entry}: …` | The slots after `sibling` differ from the expected layout. |
| `task_struct.tasks: expected 1 live list_head besides children in …` | No unique live list remains after the applicable checks. |
| `task_struct.{real_parent,parent,group_leader}: declared around children/sibling at …` | A slot lacks the expected self-pointer or a child fails a check. |
| `files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior pointer, …` | The interior pointers fail to identify a unique `fdt`. |

Each refusal affects only the members of the corresponding rule. The run records all refusals
under `layout_types.refusals`.

## Related pages

- [Layouts without BTF](index.md)
- [Leg A: population](leg-a-population.md) uses the offsets of `tasks`, `comm` and the parent
  pointers from this stage.
- [Anchor rules](reference/anchor-rules.md) lists the rules generated from the code.
- [Recovered fields](fields/index.md)
- [init_task](../how-it-works/init-task.md) and [Kernel regimes](../how-it-works/regimes.md)
