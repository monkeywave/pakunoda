# Leg A: static anchors

Fields pinned by the values the kernel's own static initialisers write.

A handful of kernel objects are not allocated at run time. They are static variables, filled in
by the compiler from a designated initialiser, and they point at other statics whose addresses
kallsyms names. [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65)
sets [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125) to `&init_fs`;
[`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32) sets
[`pgd`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L34) to `swapper_pg_dir`. Read
the instance's bytes one pointer-sized word at a time, compare each word with the addresses kallsyms
knows, and the word that equals `&init_fs` sits at the offset of `task_struct.fs`. The code is
`recover_static_anchors` in
[`recovery/layout/anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py);
the rules it applies are data, in
[`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py).

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../assets/diagrams/init-task-words.svg)

For how `init_task` itself is found, and why it is the anchor of everything else, see
[init_task](../how-it-works/init-task.md). The full rule table is generated from the code:
[anchor rules](reference/anchor-rules.md).

## The scan at a glance

Each instance is read once. Its words are matched rule by rule, and each rule's hits are counted
against the number it expects. The `kthreadd` hop and the `init_files` resolver settle the members
that matching alone cannot tell apart. The chart is the overview; [Details](#details) walks each
step with its exact check, its numbers and the tests that pin it.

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

`INSTANCE_STRUCTS` names six instances and the struct each one is:

| Instance | Struct | Initialised in |
|---|---|---|
| `init_task` | `task_struct` | [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) |
| `init_mm` | `mm_struct` | [`init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L32), boundaries by [`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50) |
| `init_nsproxy` | `nsproxy` | [`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) |
| `init_cred` | `cred` | [`init_cred`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cred.c#L44) |
| `init_struct_pid` | `pid` | [`init_struct_pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L49) |
| `init_files` | `files_struct` | [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) |

An instance that the symbol table does not name is refused as *"<instance>: not in kallsyms"*.
On a text-only table (`CONFIG_KALLSYMS_ALL=n`), the layout leg first derives the names the table
lacks
([`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)).
It reads `init_cred`, `init_files` and the `kthreadd` task from `init_task`'s own words, and
`init_mm` from the data word equal to the page-table root.
Kallsyms wins any clash, and a derived name is marked `(derived)` in the evidence of every
`symbol` or `boundary` hit on it. The symbol pages for [`init_cred`](../no-kallsyms/symbols/init_cred.md),
[`init_files`](../no-kallsyms/symbols/init_files.md) and
[`init_mm`](../no-kallsyms/symbols/init_mm.md) describe those derivations.

## Reading one instance

The window an instance can occupy runs from its base to the next symbol at a higher address in
the run's symbol table, capped at `WINDOW_CAP` (16 KiB) when there is no closer neighbour. Clipping at the next
symbol keeps words of the neighbouring object from counting as hits. The same distance is an upper
bound on the struct's size, so each instance with a following symbol inside the cap also yields a
`BOUND` size claim (*"init_task+0x… == &… (next kallsyms symbol)"*). It is never an exact size:
the next symbol may sit after padding, or after an object kallsyms does not name.

Every word is read at a pointer-aligned offset and passed through the architecture's
`mask_pointer` before it is compared. On aarch64 the mask clears the top byte, where
`KASAN_SW_TAGS` and MTE store an allocation tag, and re-asserts the kernel sign extension, so a
tagged pointer still equals the kallsyms address it points at. NULL is kept as zero, because a
NULL word is a value the rules compare on. Only kernel virtual addresses are indexed: per-CPU
symbols sit at small offsets such as `0x4000` and could otherwise collide with a flags word.

The anchors read through Tier B when the page-table walk proved itself, and through Tier A, the
image-only reader, otherwise (see [two tiers of reads](index.md#two-tiers-of-reads)). The static
instances live in the image, so most rules need only Tier A. The live list checks below, and the
parent-triple checks in kthreadd's task and PID 1's, follow pointers into slab and need Tier B.

## Rule kinds

Each `AnchorRule` names a struct, a member, the instance it scans and a kind:

| Kind | A word hits when | Example |
|---|---|---|
| `symbol` | it equals the address of one of the rule's target names, or of an alias the architecture declares for one | `task_struct.files == &init_files` |
| `boundary` | it equals one of the labels the architecture lists for a role (`start_code`, `brk`) | `mm_struct.start_code == _text` |
| `self` | it equals the instance's own address | `real_parent`, `parent`, `group_leader` all read `&init_task` |
| `self_list` | it is a `list_head` that points at itself, or a live one whose pointee links back | `mm_struct.mmlist` |
| `string` | the bytes there read one of the target strings plus its NUL | `task_struct.comm` reads `swapper/0` or `swapper` |
| `interior` | it points inside the instance (resolved by the `init_files` resolver) | `files_struct.fdt == &init_files.fdtab` |
| `deref_hop` | resolved by the `kthreadd` hop below; listed so the table is the complete inventory | `children`, `sibling`, `tasks`, `ptraced`, `ptrace_entry` |

Targets are names, not addresses, and a rule matches the union of the addresses those names
resolve to. Aliases at one address are common: `task_struct.stack` targets both `init_stack` and
`init_thread_union`. Spellings that only one port has are never written into the table. A `symbol`
rule's targets are widened by the architecture's `required_symbol_aliases`, which is how
`mm_struct.pgd` matches x86_64's
`init_top_pgt` or `init_level4_pgt` (`swapper_pg_dir` is a preprocessor alias there and has no
kallsyms entry). A `boundary` rule names a role and takes its labels from
`init_mm_boundary_aliases`: the generic `_text`/`_stext` for `start_code` and `_end` for `brk`, to
which x86_64 adds `startup_64` and `__brk_base` and x86_32 adds `__brk_base`, because
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843)
stores `_brk_end` there.

A `string` needle carries its own NUL, so `swapper` never matches as the prefix of `swapper/0`.
A window that holds both spellings at different offsets counts two hits and refuses.

## Hit counts and tiers

`expect` is the exact number of hits a rule needs. The outcome is mechanical:

- One expected, one found: an `EXACT` claim.
- Several expected, the same number found, and the rule's `ordinal` tuple names the members in
  declaration order: one `ORDINAL` claim per named member, assigned by ascending offset. The two
  words equal to `&init_cred` become
  [`real_cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121) then
  [`cred`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L122). A `None` in the
  tuple is a hit that must exist but names nothing, such as the semaphore wait list ahead of
  `mmlist` in `init_mm`.
- Any other count: a refusal naming the rule and every hit, *"<rule>: expected <n> <kind> hit(s)
  in <instance>, found <m> (<offsets>)"*.

A `symbol` or `boundary` rule whose targets the table does not name at all is refused before any
counting, as *"<rule>: target(s) <names> not in kallsyms"*. That keeps a text-only table from
reading as a window that holds the wrong words.

`inner_words` handles a match that sits inside the member rather than at its start. Before 4.19,
`init_task` held an array of
[`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778) whose `pid`
pointer is two words into each entry, so the rule expects three hits on `init_struct_pid` and
moves the first back by two words. `pid.numbers` matches `init_pid_ns` one word in, at
[`ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/pid.c#L59).

## Versioned rules

A member that exists only on some kernels carries `since` (inclusive) or `until` (exclusive) as a
`(major, minor)` release:

| Rule | Range | Why |
|---|---|---|
| `task_struct.thread_pid` | from 4.19 | replaced the `pids` array |
| `task_struct.pids` | before 4.19 | three `init_struct_pid` hits, the first named |
| `nsproxy.pid_ns` | before 3.11 | renamed to [`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39) |
| `nsproxy.pid_ns_for_children` | from 3.11 | the same word under its new name |
| `nsproxy.cgroup_ns` | from 4.6 | cgroup namespaces |
| `nsproxy.{time_ns,time_ns_for_children}` | from 5.6 | time namespaces, an ordinal pair |
| `mm_struct.user_ns` | from 4.10 | |
| `mm_struct.owner` | before 3.16 | the member stays, but v3.16 stopped `start_kernel` writing `&init_task` into it ([`dc6f6c97f1d3`](https://github.com/torvalds/linux/commit/dc6f6c97f1d3d58fef81f0f9db0c7d068b2cf392)) |

A bounded rule needs a kernel version. Without one it is not guessed: every bounded rule is
refused as *"<rule>: kernel version unknown"*.

## Resolving the list members

Self-pointing list heads are everywhere in a static task: every
[`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23)
member reads its own address twice. Matching alone cannot tell
[`children`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L118) from
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L119) or
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L114). One hop to
kthreadd's task does. The hop starts from the task that
[`kthreadd_task`](https://elixir.bootlin.com/linux/v6.12/source/kernel/kthread.c#L36) points at,
or from the kthreadd task the layout leg derived when the table does not name the pointer. If
neither is readable, all five list members are refused together (*"…: kthreadd_task unreadable or
not in kallsyms"*).

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

**`children` and `sibling`.** After boot, `init_task`'s children are PID 1 and kthreadd, linked
through their `sibling` nodes. So `init_task.children.prev` points at kthreadd's `sibling` node:
the word minus kthreadd's base is the offset of `sibling`, and `sibling` is itself a self-pointing
list in `init_task`. Exactly one word may land on a self-list offset that way. It fixes `children`
(one word before it) and `sibling` together, both `EXACT`.

**`ptraced` and `ptrace_entry`.** Declaration order puts `group_leader` two words after
`sibling`, then `ptraced` and `ptrace_entry`. The resolver requires the word at `sibling` + 2
words to be a self-pointer and the list heads at `sibling` + 3 and + 5 words to be self-lists,
then claims the two as `ORDINAL`. Otherwise it refuses with the offsets it checked.

**`tasks`.** [`tasks`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L96) is
the one live list head left besides `children`: both words point at slab, and the pointees link
back. When exactly one is live, it is pinned `EXACT`, and kthreadd sitting on its ring adds a
witness. When several are live, which happens when a text-only table bounds no window and list
heads of unrelated objects fall inside it, only the list that kthreadd sits two hops along
survives: the `prev` of kthreadd's node at that offset must equal `init_task`'s `next` there,
because PID 1 sits between them. Exactly one must survive, otherwise the refusal names the
survivors and every live candidate.

**The parent triple.**
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L116),
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) and
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) all read
`&init_task`. Once the hop has placed `children` and `sibling`, they are not counted over the
window. They are read off the members they are declared around: `real_parent` and `parent` are
the two words before `children`, `group_leader` the word two past `sibling`. Each must be a self-pointer in `init_task`. Each child the hop
reaches, kthreadd and the task `tasks.next` names (PID 1), must read itself in the leader slot and
`&init_task` in the two parent slots. `group_leader` is then `EXACT`, `real_parent` and `parent`
`ORDINAL`. A self-pointer anywhere else is named in the evidence and excluded, never counted: on
arm64 the saved `current` in the thread context reads `&init_task`, and reads itself in every
child too. Without `children` and `sibling`, the `self` rule counts the window instead: exactly
three self-pointers, named in declaration order, all three `ORDINAL`.

## Resolving `init_files`

[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) embeds its first
file table:
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) points at the embedded
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L457), whose
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) points further in, at
`fd_array`. The resolver collects every word that points strictly inside the instance (self-list
words aside) and keeps the one whose pointee, one pointer-sized word further on, holds an interior
pointer too: `fdtab` opens with the 32-bit `max_fds`, so `fd` sits one word in. Exactly one
must survive. It gives `files_struct.fdt` and `files_struct.fdtab` (`EXACT`), and `fdtable.fd`
and `files_struct.fd_array` (`ORDINAL`).

## Details

The subsections follow the chart: where each instance's address comes from, how far its window
runs, each rule kind in turn, how hits become `EXACT` or `ORDINAL` claims, the two resolvers, and
the decoys every step has to survive. Each rule kind has its own subsection, so a field page can
link the mechanism it rests on. Constants link to their rows in
[Thresholds](../reference/thresholds.md).

### Instance addresses {#instance-addresses}

**What is read.** Nothing yet: the solver looks each name of `INSTANCE_STRUCTS`
([`rules.py#L113`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L113))
up in the run's symbol table, in the runtime frame. That table is kallsyms plus the names that
earlier steps added, such as those from the vmcoreinfo note and the
[`__ksymtab` carve](../no-kallsyms/index.md#ksymtab-carve).

**The check.** `recover_static_anchors`
([`anchors.py#L207-L212`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L207-L212))
takes the address the table holds and refuses an instance it lacks as *"<instance>: not in
kallsyms"*. Before that, the leg merges the names it derived under the table, so kallsyms wins
every clash (`effective = {**derived.names, **symbols}`,
[`leg.py#L375`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/leg.py#L375)).
A derived name is marked `(derived)` in the evidence of every `symbol` or `boundary` hit on it.
The evidence of a `BOUND` size claim does not mark it.

| Instance | Where its address comes from | Page |
|---|---|---|
| `init_task` | the table; the gate declines without it. On a text-only table the `__ksymtab` carve names it, because `init_task` is exported | [`init_task`](../no-kallsyms/symbols/init_task.md) |
| `init_mm` | the table, else rule F: the data word equal to the page-table root with `_etext` after it | [`init_mm`](../no-kallsyms/symbols/init_mm.md) |
| `init_cred` | the table, else rule C: the one counter-headed pointer pair below `comm` | [`init_cred`](../no-kallsyms/symbols/init_cred.md) |
| `init_files` | the table, else rule E′: the one `init_task` word whose pointee carries the `fdt` signature | [`init_files`](../no-kallsyms/symbols/init_files.md) |
| `init_nsproxy` | the table only; the leg derives no `init_nsproxy` (its symbol page describes a BTF route) | [`init_nsproxy`](../no-kallsyms/symbols/init_nsproxy.md) |
| `init_struct_pid` | the table only | none |
| kthreadd's task (for the hop) | `*kthreadd_task`, else rule D: the task two hops along a live list that reads `kthreadd` | [`kthreadd`](../no-kallsyms/symbols/kthreadd.md) |

**Why these sources.** Each instance is a static the kernel defines by name, so its address is a
symbol-table fact. The derivations exist because a
[`CONFIG_KALLSYMS_ALL=n`](../reference/glossary.md#kallsyms-all) table holds text symbols and, from
v6.10, the [`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) and
`__stop_` section markers, but not these statics. Each is the unique survivor of one structural
rule, and the symbol pages give the rule.

**Illustration.** The same figure as at the top of the page: the instance's own words, matched
against named addresses.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../assets/diagrams/init-task-words.svg)

**Worked example** (illustrative). A text-only table names `init_task` (from the carve) but not
`init_cred`. Rule C derives `init_cred = 0xffffffff82a5d260`. The `cred` rule then reports its two
hits as `init_task+0x7a0 == &init_cred (derived)` and `init_task+0x7a8 == &init_cred (derived)`.

**Pinned by.** [`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333),
[`test_a_derived_name_is_marked_in_the_evidence`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L822)
and [`test_solver_kwargs_mark_only_names_kallsyms_lacks`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_leg.py#L1042).

### How far the scan reads {#anchor-window}

**What is read.** The instance's bytes from its base, one `raw` read for the string rules, and its
pointer-sized words at every pointer-aligned offset
([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
Each word passes through `canonical_pointer`: the architecture's tag mask, with NULL kept as 0.

**The check.** The window length is the distance to the next kernel-VA symbol in the table, capped
at [`WINDOW_CAP`](../reference/thresholds.md#layout-window-cap), 16 KiB
([`window_length`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L74)).
Only kernel virtual addresses are indexed
([`KallsymsIndex.build`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L46)),
so a per-CPU offset neither bounds a window nor matches a word. The word loop stops at the first
word the reader cannot serve, so nothing past an unreadable gap is in the window. When the next
symbol lies within the cap, the distance is also a `BOUND` size claim
([`size_bound_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/sizes.py#L82)).

**Why this value.** No kernel constant bounds a static instance. The cap has to hold a whole
`task_struct`: the largest measured is 14,016 bytes, across 27 kernels (`task_struct_size` in
`docs/_tools/measurements.json`; 9,280 bytes is the arm64 maximum over 5 kernels). A smaller cap
cuts the last members of a large `task_struct` off. A larger cap takes in more of the statics that
follow the instance, whose words can then hit a rule. Clipping at the next symbol removes that
risk wherever the table names a neighbour. On a text-only table a window runs to the cap unless a
section marker or a name that an earlier step added lies inside it.

![Two address lines: with a full table the window stops at the next kallsyms symbol and that distance is a BOUND claim; with a text-only table the window runs to the 16 KiB cap past the struct](../assets/diagrams/anchor-window-bound.svg)

**Worked example** (illustrative). `init_task` sits at `0xffffffff82a0c140` and the next named
symbol 0x2a40 bytes on. The window is 0x2a40 bytes, 1,352 words on x86_64, and the leg records
`sizeof(task_struct)` as a `BOUND` with the evidence *"init_task+0x2a40 == &… (next kallsyms
symbol)"*.

**Pinned by.** [`test_next_after_and_window_length`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_sizes.py#L38),
[`test_size_bound_claim_from_the_next_symbol`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_sizes.py#L54),
[`test_a_word_past_an_unreadable_gap_is_outside_the_window`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L690)
and [`test_tiny_per_cpu_addresses_never_match`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L594).

### `symbol` rules {#kind-symbol}

**What is read.** Every word of the window, compared with the addresses the rule's target names
resolve to.

**The check.** [`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235)
widens the targets by the architecture's `required_symbol_aliases`. The names resolve to a set of
addresses; if the set is empty the rule is refused as *"<rule>: target(s) <names> not in
kallsyms"* before any counting
([`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)).
Otherwise every word equal to one of the addresses is a hit
([`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)),
with evidence such as `init_task+0x7d0 == &init_fs`. The hits are then [counted](#counting).

**Why it works.** A designated initialiser writes the address of one named static into one
member: [`fs`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L125) is `&init_fs`,
[`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126) is `&init_files`,
[`thread_pid`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L143) is
`&init_struct_pid`. The compiler places that value at the member's offset, whatever the offset is
on this build. Aliases at one address match as one address, so
`init_stack`/`init_thread_union` yield one hit, not two.

**Illustration.** [`init-task-words.svg`](#instance-addresses) above: each hit row is one `symbol`
match.

**Worked example** (illustrative). In a 0x2a40-byte `init_task` window exactly one word,
at +0x7e8, equals `&init_nsproxy`. The rule expects one hit, so `task_struct.nsproxy` is `EXACT` at
+0x7e8, pointer-wide.

**Pinned by.** [`test_tiers_follow_the_rule_kinds`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L111),
[`test_alias_sets_match_by_address_and_name_every_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L170),
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
and [`test_x86_64_resolves_the_alias_sets_the_table_used_to_spell`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L635).

### `boundary` rules {#kind-boundary}

**What is read.** The words of `init_mm`, compared with the labels the architecture lists for a
role.

**The check.** A `boundary` rule carries a role (`start_code` or `brk`) and no targets.
`rule_targets` takes the names from `init_mm_boundary_aliases`
([`anchors.py#L243-L244`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L243-L244)),
and from there the rule is matched and counted like a `symbol` rule. The lists are architecture
data: `_text`/`_stext` for `start_code` and `_end` for `brk` on every port
([`base.py#L42`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/arch/base.py#L42)),
plus `startup_64` and `__brk_base` on x86_64 and `__brk_base` on x86_32.

**Why these labels.** The kernel fills the four boundaries at boot through
[`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L50). x86
passes `_text`, `_etext`, `_edata` and the value of `_brk_end`
([`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L843));
arm64 passes `_stext`, `_etext`, `_edata` and `_end`
([`setup_initial_init_mm`](https://elixir.bootlin.com/linux/v6.12/source/arch/arm64/kernel/setup.c#L280)).
`startup_64` is a second name at `_text`. `_brk_end` equals `__brk_base` unless early boot
reserved brk pages; if it did, no listed label equals the word and the rule refuses on its count.
`end_code` and `end_data` have one spelling everywhere, so they are plain `symbol` rules.

![init_mm's words: pgd matched to init_top_pgt through the x86_64 alias, two self-pointing list heads of which the second is mmlist, start_code and brk matched through the boundary roles, end_code, end_data and user_ns matched by symbol](../assets/diagrams/anchor-init-mm-words.svg)

**Worked example** (illustrative). On x86_64 the role `start_code` resolves to `_text`,
`_stext` and `startup_64`. `_text` and `startup_64` share `0xffffffff81000000`, and one word of
`init_mm`, at +0x100, holds it: `mm_struct.start_code` is `EXACT` at +0x100.

**Pinned by.** [`test_boundary_rules_carry_a_role_and_no_targets`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L135),
[`test_a_boundary_rule_without_a_role_resolves_nothing`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L662)
and [`test_aarch64_resolves_only_the_generic_names`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L640).

### `string` rules {#kind-string}

**What is read.** The window's raw bytes, at every byte offset, not only at pointer-aligned
ones.

**The check.** [`_string_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L366)
searches for each target string followed by a NUL. The one `string` rule is `task_struct.comm`,
with the targets `swapper/0` and `swapper`
([`IDLE_TASK_COMMS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/layout_claims.py#L40))
and a width of `TASK_COMM_LEN`, 16 bytes. It expects one hit.

**Why these strings.** The initialiser names the task
[`INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/init_task.h#L38),
`"swapper"`, and the scheduler renames the boot CPU's idle task with
[`"%s/%d", INIT_TASK_COMM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/sched/core.c#L7742),
so a running modern kernel reads `swapper/0`; 2.6.26 keeps the bare name. The NUL is part of each
needle, so `swapper` cannot match as the prefix of `swapper/0`: at most one spelling hits at any
offset ([comm pinning](../reference/glossary.md#comm-pinning)).

![The window's bytes at +0x7b8 read swapper/0 and a NUL; the needle swapper/0 with its NUL matches, the needle swapper with its NUL does not because the eighth byte is a slash](../assets/diagrams/anchor-string-needles.svg)

**Worked example** (illustrative). The window holds `swapper/0\0` at +0x7b8 and no other idle
name: one hit, `task_struct.comm` is `EXACT` at +0x7b8, 16 bytes wide. A window that also held
`swapper\0` at +0x1f40 would count two hits and refuse.

**Pinned by.** [`test_bare_swapper_comm_pins_comm_on_a_pre_per_cpu_kernel`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L292),
[`test_swapper_slash_0_comm_yields_exactly_one_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L302)
and [`test_both_comm_spellings_in_one_window_refuse_with_two_hits`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L311).

### `self_list` rules {#kind-self-list}

**What is read.** Each pair of adjacent words as a [`list_head`](../reference/glossary.md#list-head)
and, for a live one, the words at the two nodes it points to.

**The check.** [`_list_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L380)
counts a head whose `next` and `prev` both equal its own address (a
[detached list head](../reference/glossary.md#detached-list-head)) as a hit with two witnesses. A
head whose two words are both kernel addresses outside the span kallsyms names is a
[live list head](../reference/glossary.md#live-list-head) candidate
([`_live_list_hit`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L394)).
It is a hit only when `next->prev` or `prev->next` points back at it, with one witness per
verified back-link. Those pointees are in slab, so through Tier A no live head is ever a hit. The
claim is two pointers wide. The one `self_list` rule is `mm_struct.mmlist`, expect 2, the first
hit unnamed.

**Why it works.** [`LIST_HEAD_INIT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/list.h#L23)
points both words at the head itself. In `init_mm` that holds for
[`mmlist`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L41) and for the wait list of
[`mmap_lock`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mm_types.h#L876), which
is declared first. Once the system swaps, `mmlist` links slab `mm_struct`s and turns live; the
back-link test still finds it.

**Illustration.** `anchor-init-mm-words.svg` [above](#kind-boundary) shows both self-pointing
heads.

**Worked example** (illustrative). `init_mm` reads its own address plus 0x78 twice at +0x78, and
its own address plus 0xd0 twice at +0xd0. Two hits, expect 2: +0x78 names nothing and
`mm_struct.mmlist` is `ORDINAL` at +0xd0, 16 bytes wide.

**Pinned by.** [`test_live_mmlist_is_pinned_with_both_back_links`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L603)
and [`test_a_list_head_with_no_back_link_is_not_live`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L748).

### Counting hits: `expect`, `inner words` and the claim {#counting}

**What is read.** The hits one rule found, sorted by offset.

**The check.** [`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422):

1. The number of hits must equal `expect` exactly. Otherwise the rule is refused as
   *"<rule>: expected <n> <kind> hit(s) in <instance>, found <m> (<offsets>)"*, and none of its
   members is claimed.
2. A rule with no `ordinal` tuple has `expect` 1, and its hit is an `EXACT` claim.
3. A rule with an `ordinal` tuple pairs the names with the hits in ascending offset. Each named
   position becomes an `ORDINAL` claim; a `None` position must be hit but claims nothing.

The claim's offset is the hit's offset minus `inner_words` pointer-sized words
([`_claim`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L451)).
Its width is the rule's own (16 for `comm`), two pointers for a `self_list`, unknown when
`inner_words` is set, and one pointer otherwise
([`_claim_width`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L468)).
A rule whose members a resolver already claimed or refused is skipped
([`_already_settled`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L315)).

**Why these counts.** No count is tuned. Each `expect` is the number of times the initialiser
writes the value: one `.fs = &init_fs`, two
[`RCU_POINTER_INITIALIZER`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L121)
lines for the credentials, one entry per pid type before 4.19. A count above `expect` means some
other word holds the value; a count below it means the window lost one. Either way the rule cannot
say which word is which, so it refuses. `inner_words` comes from a member's own layout: a
[`pid_link`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/pid.h#L70) is a two-word
`hlist_node` followed by the `pid` pointer, and a
[`upid`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L50) holds the `int nr`
(padded to a word) before [`ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/pid.h#L52).

**Illustration.** [`init-task-words.svg`](#instance-addresses): one hit becomes `EXACT`, the two
`init_cred` hits `ORDINAL` 1/2 and 2/2.

**Worked example** (illustrative). `pid.numbers` matches `&init_pid_ns` once, at +0x60 of
`init_struct_pid`. `inner_words` is 1, so on x86_64 the claim is `pid.numbers` at +0x58, width
unknown.

**Pinned by.** [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241),
[`test_pid_numbers_is_one_word_before_its_namespace_pointer`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L231),
[`test_symbol_rules_are_exact_pointer_width`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L612)
and [`test_ordinal_rules_name_exactly_expect_positions`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L31).

### `since` and `until` {#version-bounds}

**What is read.** The run's kernel version, parsed to a `(major, minor)` release
([`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)).

**The check.** [`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
keeps a rule when `since <= release < until`. A rule outside its range is not evaluated and leaves
no refusal. On that kernel the member does not exist under that name, or nothing writes the
target into it. With no release, every bounded rule is
refused as *"<rule>: kernel version unknown"* and the unbounded rules still run
([`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)).
The ranges are in [Versioned rules](#versioned-rules).

**Why these releases.** Each bound is the release where the initialiser changed: `thread_pid`
replaced the [`pids`](https://elixir.bootlin.com/linux/v4.18/source/include/linux/sched.h#L778)
array in 4.19, [`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L39)
replaced `pid_ns` in 3.11, [`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L44)
arrived in 4.6, [`time_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L47) in
5.6, `init_mm`'s [`user_ns`](https://elixir.bootlin.com/linux/v6.12/source/mm/init-mm.c#L45) in
4.10, and 3.16 stopped writing `init_mm.owner`. A rule is not guessed across a boundary because the
wrong rule would pin a member that does not exist, or miss one that does.

**Worked example.** A 4.18 kernel applies `task_struct.pids` and skips `thread_pid`. A run
without a version applies neither and records both as *"… kernel version unknown"*.

**Pinned by.** [`test_pid_rules_split_at_4_19`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L57),
[`test_nsproxy_pid_ns_rename_at_3_11`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L66),
[`test_mm_owner_rule_stops_at_3_16`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L72)
and [`test_unknown_kernel_version_withholds_bounded_rules_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L324).

### Ordinal sets {#ordinal-sets}

An *ordinal set* is a group of members that the evidence finds as a set but cannot tell apart;
names go to positions by upstream declaration order, and every named member is
[`ORDINAL`](../reference/glossary.md#layout-tier). The [order witness](index.md#the-randstruct-check)
withholds them all when the `EXACT` pins contradict that order. Every set in the code:

| Set | Rule or resolver | Count | Assignment |
|---|---|---|---|
| `task_struct.{real_cred,cred}` | `symbol` on `init_cred` ([`rules.py#L184-L186`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L184-L186)) | expect 2 | lower offset `real_cred`, higher `cred` |
| `task_struct.pids` (before 4.19) | `symbol` on `init_struct_pid`, `inner_words` 2 ([`rules.py#L173-L183`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L173-L183)) | expect 3 | the first hit names `pids`; the other two must exist and name nothing |
| `nsproxy.{time_ns,time_ns_for_children}` (from 5.6) | `symbol` on `init_time_ns` ([`rules.py#L221-L230`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L221-L230)) | expect 2 | lower `time_ns`, higher `time_ns_for_children` |
| `mm_struct.mmlist` | `self_list` on `init_mm` ([`rules.py#L204`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L204)) | expect 2 | the first (the `mmap_lock` wait list) names nothing, the second is `mmlist` |
| `task_struct.{real_parent,parent,group_leader}` | the hop places them ([`anchors.py#L709-L711`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L709-L711)) | by position | `group_leader` `EXACT`; `real_parent` and `parent` `ORDINAL` |
| the same triple, without the hop | `self` on `init_task` ([`rules.py#L187`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L187)) | expect 3 | all three `ORDINAL`, in declaration order |
| `task_struct.{ptraced,ptrace_entry}` | the hop, by position after `sibling` ([`anchors.py#L538-L539`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L538-L539)) | 2 self-lists | `sibling` + 3 words, then + 5 words |
| `fdtable.fd`, `files_struct.fd_array` | the `init_files` resolver ([`anchors.py#L815-L818`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L815-L818)) | by position | `fd` one pointer into `fdtab`; `fd_array` is that word's target |
| `cred.{suid,sgid,euid,egid,fsuid,fsgid}` | the population leg's id octet ([`population.py#L880`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L880)) | 6 slots after `gid` | `CRED_ID_MEMBERS` order; see [Leg A: population](leg-a-population.md) |

**Why ordinal and not exact.** Within each set the observed values are identical, so nothing in
memory separates the members. `real_cred` and `cred` both read `&init_cred`. `real_parent` and
`parent` read `&init_task` in `init_task`, in kthreadd and in PID 1, whose parent is `init_task`
on both counts; `group_leader` alone reads the task itself in each child, so it is `EXACT`.
`ptraced` and `ptrace_entry` are two empty lists. The six ids after `gid` are all 0 for root. Only
declaration order, for example
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1032) before
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1035), names them.
The population leg re-emits `group_leader` as `EXACT` and the parent pair as `ORDINAL` once the
whole ring agrees ([`_promote_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py#L925)),
which adds witnesses but not a tier.

**Pinned by.** [`test_ordinal_pairs_follow_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L178),
[`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188),
[`test_ordinal_conventions_are_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L48)
and [`test_every_id_of_the_verified_octet_is_claimed_in_declaration_order`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_population.py#L364).

### `deref_hop` rules: the kthreadd hop {#kind-deref-hop}

**What is read.** `init_task`'s words, kthreadd's task base and, for `tasks`, the `prev` word of
kthreadd's node at each live offset.

**The check.** The five `deref_hop` rules (`children`, `sibling`, `tasks`, `ptraced`,
`ptrace_entry`) are never counted; [`_resolve_task_links`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L481)
settles them.

1. **kthreadd's base** ([`_kthreadd_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L491)):
   the task rule D derived, else the pointer read from `kthreadd_task`. It must be a non-NULL
   kernel virtual address, or all five members are refused together.
2. **`children` and `sibling`** ([`_resolve_children`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L501)):
   a word at offset ≥ one pointer qualifies when `word − kthreadd` is the offset of a
   self-pointing list head in `init_task`. Exactly one word may qualify. That offset is
   `sibling`, and the word sits at `children.prev`, so `children` is one word lower. Both are
   `EXACT`, two pointers wide.
3. **`ptraced` and `ptrace_entry`** ([`_resolve_ptrace_pair`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L523)):
   the word at `sibling` + 2 words must equal `&init_task`, and the heads at `sibling` + 3 words
   and `sibling` + 5 words must be self-pointing. Both are then `ORDINAL`.
4. **`tasks`** ([`_resolve_tasks`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L544)):
   the live heads other than `children`. One live head is `EXACT`, with one more witness when
   kthreadd's node there has `prev == init_task.tasks.next`
   ([`_kthreadd_on_ring`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L570)).
   Several live heads are narrowed to those that pass that test, and exactly one must remain.
   With none live, `tasks` is refused; through Tier A no head is ever live.

**Why it works.** `rest_init` starts PID 1 as
[`kernel_init`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L712) and then
[`kthreadd`](https://elixir.bootlin.com/linux/v6.12/source/init/main.c#L725), and `copy_process`
appends each new child to its parent's `children` with
[`list_add_tail`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2571). Idle tasks have pid 0 and skip that
step ([`p->pid`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2549)), so
`init_task` has exactly these two children and `children.prev` points at kthreadd's
[`sibling`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1041). In
`init_task` itself `sibling` is empty and points at itself. The same `copy_process` appends every
task to `init_task.tasks`
([`tasks`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2572)), so kthreadd is two
hops along that ring. Declaration order puts
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1042),
[`ptraced`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1050) and
[`ptrace_entry`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1051) directly
after `sibling`.

![init_task's words from +0x5a0: children.prev holds kthreadd's base plus 0x5c0, a self-list offset, so sibling is +0x5c0 and children +0x5b0; real_parent and parent sit two and one words before children, group_leader two words after sibling, and ptraced and ptrace_entry are the self-lists after it; kthreadd's task confirms the parent and leader slots](../assets/diagrams/anchor-children-hop.svg)

The `tasks` ring itself is drawn in the shared figure:

![The task ring: init_task, PID 1, kthreadd and the last task linked through the tasks list_head, with next and prev pointing at embedded nodes](../assets/diagrams/task-ring.svg)

**Worked example** (illustrative). kthreadd's base is `0xffff8880041a8000`. The word at
`init_task+0x5b8` holds `0xffff8880041a85c0`; minus the base that is 0x5c0, and
`init_task+0x5c0` points at itself. So `sibling` is +0x5c0 and `children` +0x5b0. +0x5d0 holds
`&init_task`, and +0x5d8 and +0x5e8 point at themselves: `ptraced` +0x5d8, `ptrace_entry` +0x5e8.

**Pinned by.** [`test_hop_fixes_children_sibling_tasks_and_the_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L351),
[`test_two_words_reaching_a_self_list_in_kthreadd_refuse_children_and_sibling`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L709),
[`test_ptrace_pair_refuses_when_the_lists_after_group_leader_are_not_self_lists`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L728),
[`test_a_second_live_list_off_kthreadds_ring_is_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L439),
[`test_torn_tasks_ring_is_accepted_with_one_witness`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L364)
and [`test_kthreadd_task_absent_from_kallsyms_refuses_the_hop`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L740).

### `self` rules: the parent triple {#kind-self}

**What is read.** Words of `init_task` equal to `init_task`'s own address
([self-pointers](../reference/glossary.md#self-pointer)), and the same slots in kthreadd's task and
in PID 1's.

**The check.** When the hop placed `children` and `sibling`, the triple is placed by position,
not counted ([`_resolve_parent_triple`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L613)):
`real_parent` = `children` − 2 words, `parent` = `children` − 1 word, `group_leader` =
`sibling` + 2 words ([`_triple_slots`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L628)).
All three slots must be self-pointers in `init_task`. Each child the hop reaches, kthreadd and,
once `tasks` is pinned, the task `tasks.next` names, must read `&init_task` in both parent slots
and its own base in the leader slot
([`_triple_failures`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L654)).
Any failure refuses the triple with every failure named, and no fallback runs. Self-pointers
outside the three slots are listed in the evidence as excluded. Without the hop, the `self` rule
counts the window instead: exactly three self-pointers, all `ORDINAL`
([`_self_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L358)).

The child reads are in slab. Through Tier A they all fail, so with a named `kthreadd_task` but
no page-table walk the triple is refused rather than counted.

**Why it works.** The initialiser sets
[`real_parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L116),
[`parent`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L117) and
[`group_leader`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L120) to
`&init_task`. PID 1 and kthreadd are children of `init_task` and lead their own thread groups,
which is what the child test checks. Placing the triple by position rather than by count is what
makes a stray self-pointer harmless.

**Illustration.** `anchor-children-hop.svg` [above](#kind-deref-hop): the three slots around
`children` and `sibling`, the child's confirming reads, and a stray self-pointer that is excluded.

**Worked example** (illustrative). With `children` at +0x5b0 and `sibling` at +0x5c0 the slots are
+0x5a0, +0x5a8 and +0x5d0. kthreadd reads `&init_task` at +0x5a0 and +0x5a8 and its own base at
+0x5d0, and so does PID 1. `group_leader` is `EXACT` at +0x5d0; `real_parent` +0x5a0 and `parent`
+0x5a8 are `ORDINAL`, each with three witnesses. A self-pointer at +0x1a48 is named as excluded.

**Pinned by.** [`test_a_self_pointer_away_from_children_and_sibling_is_excluded`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L499),
[`test_a_child_contradicting_the_triple_refuses_without_the_ordinal_fallback`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L520),
[`test_unreadable_kthreadd_refuses_the_hop_and_keeps_the_triple_ordinal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L374)
and [`test_without_the_hop_a_fourth_self_pointer_refuses_the_counted_triple`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L533).

### `interior` rules: the `init_files` resolver {#kind-interior}

**What is read.** The words of the `init_files` window that point strictly inside it.

**The check.** [`_interior_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L796)
maps each such word to its target offset, leaving out both words of every self-pointing list
head. [`_resolve_files_interiors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L782)
keeps the words whose target plus one pointer is itself an interior word. Exactly one must remain,
or the four members are refused together as *"files_struct.{fdt,fdtab}: expected 1 interior
pointer whose pointee holds an interior pointer, found <n> (…)"*. The survivor is `fdt` and its
target `fdtab`, both `EXACT`. The word one pointer into `fdtab` is `fdtable.fd`, at offset one
pointer, and its target is `fd_array`; both are `ORDINAL`
([`_files_claims`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L805)).

**Why it works.** [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) sets
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) to its own embedded
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47). An
`fdtable` opens with the 32-bit
[`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27), so
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28) lands one
pointer-aligned word in, and the initialiser points it at
[`fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56). The other
interior pointers, `close_on_exec`, `open_fds` and `full_fds_bits`, point at one-word bitmaps, and
the word after each bitmap is another bitmap or an `fd_array` slot. `fd` and `fd_array` follow
from `fdtab` by declaration order, so they are `ORDINAL`. The figure is laid out as in v6.12: the
self-pointing `resize_wait` head it shows excluded is initialised only from v5.1, and before v4.4
there is no `full_fds_bits`, so older builds hold fewer interior words (see
[`files_struct.fdt`](fields/files_struct.fdt.md#details)).

![init_files' words: five interior pointers, of which only fdt's target is followed by another interior pointer; the wait-queue list head is excluded](../assets/diagrams/anchor-init-files-interiors.svg)

**Worked example** (illustrative, x86_64). Interior words sit at +0x20 (to +0x28), +0x30 (to
+0xa0), +0x38, +0x40 and +0x48 (to +0x88, +0x90, +0x98). Only +0x28 + 8 = +0x30 is interior, so
`fdt` is +0x20, `fdtab` +0x28, `fdtable.fd` +0x8 and `fd_array` +0xa0.

**Pinned by.** [`test_init_files_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L549),
[`test_files_refuses_without_an_interior_chain`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L759)
and [`test_files_refuses_two_interior_chains`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L767).

### Decoys {#decoys}

Every decoy below ends in a refusal or an exclusion, never in a choice:

| Decoy | Where | What the code does |
|---|---|---|
| words of the next object | any window a text-only table leaves at the 16 KiB cap | extra hits break the count and the rule refuses; `tasks` is narrowed by the kthreadd test instead |
| per-CPU symbols at small offsets such as `0x4000` | every instance | never indexed, so they bound no window and match no word |
| tagged pointers (arm64 MTE, `KASAN_SW_TAGS`) | every word | masked before comparison, so a tagged word still equals its target |
| aliases at one address | `symbol`, `boundary` | one address, one hit |
| both idle names, or a second copy of one | `comm` | two hits, refused |
| arm64's saved `current` in the thread context, which reads `&init_task` | `self` | excluded and named when the hop placed the triple; a fourth self-pointer refuses the counted fallback |
| x86 `INIT_MM_CONTEXT`, whose `context.lock` mutex keeps a self-pointing [`wait_list`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/mutex.h#L82) ([`INIT_MM_CONTEXT`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/mmu.h#L72)) | `mmlist` | a third self-pointing head in `init_mm`; the count is 3, not 2, and `mmlist` is refused |
| `_brk_end` above `__brk_base` | `brk` | no listed label matches and the rule refuses |
| a second word landing on a self-list offset in kthreadd | `children`/`sibling` | refused together |
| live list heads other than `tasks` | `tasks` | only the one kthreadd sits two hops along survives |
| `close_on_exec`, `open_fds`, `full_fds_bits` | `init_files` | their targets are not followed by an interior pointer |

The `mmlist` row is read from the v6.12 source and the rule as written; no tracked test runs it on
an x86 image.

## Why the answers are unique

No rule picks between candidates. A count other than the expected one is a refusal; an `ORDINAL`
assignment needs the exact candidate set first; every list resolver needs exactly one survivor.
The [order witness](index.md#the-randstruct-check) then checks the `EXACT` `task_struct` pins
against declaration order, and on a contradiction withholds every `ORDINAL` claim. The
[merge](index.md#the-merge-rule) drops any member the population leg or leg B places elsewhere.
The anchor module states it plainly: *"Nothing here guesses or prefers."*

## When it declines

| Refusal | Meaning |
|---|---|
| `<instance>: not in kallsyms` | the instance has no address, named or derived |
| `<rule>: target(s) … not in kallsyms` | the table names none of the rule's targets |
| `<rule>: expected <n> <kind> hit(s) in <instance>, found <m> (…)` | the hit count is wrong |
| `<rule>: kernel version unknown` | a `since`/`until` rule with no release to test |
| `task_struct.{children,sibling,tasks,ptraced,ptrace_entry}: kthreadd_task unreadable or not in kallsyms` | no kthreadd task to hop to |
| `task_struct.{children,sibling}: expected 1 word == *kthreadd_task + a self-list offset, …` | the hop does not land uniquely |
| `task_struct.{ptraced,ptrace_entry}: …` | the slots after `sibling` are not what declaration order puts there |
| `task_struct.tasks: expected 1 live list_head besides children in …` | no unique live list, with or without the kthreadd test |
| `task_struct.{real_parent,parent,group_leader}: declared around children/sibling at …` | a placed slot is not a self-pointer, or a child disagrees |
| `files_struct.{fdt,fdtab}: expected 1 interior pointer whose pointee holds an interior pointer, …` | no unique `fdt` |

Each refusal drops only its own members. Everything is recorded under `layout_types.refusals`.

## Related pages

- [Layouts without BTF](index.md)
- [Leg A: population](leg-a-population.md), which takes `tasks`, `comm` and the parent pointers
  from here
- [Anchor rules](reference/anchor-rules.md), the generated table
- [Recovered fields](fields/index.md)
- [init_task](../how-it-works/init-task.md) and [Kernel regimes](../how-it-works/regimes.md)
