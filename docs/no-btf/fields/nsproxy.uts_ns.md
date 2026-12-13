---
kernel_ref: v6.12
regimes: [no-BTF]
arch: [x86_64, aarch64, x86_32]
source:
  - src/pakunoda/recovery/layout/rules.py
  - src/pakunoda/recovery/layout/anchors.py
tests:
  - tests/unit/recovery/layout/test_anchors.py
  - tests/unit/recovery/layout/test_rules.py
---

# `nsproxy.uts_ns`

The pointer `uts_ns` identifies the UTS namespace. This object holds the host name, the domain
name and the release strings that `uname` returns. To find the offset of `uts_ns`, Pakunoda
searches `init_nsproxy` for the one word that points to `init_uts_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L34) |
| Used when | Without BTF, leg A needs the addresses of `init_nsproxy` and `init_uts_ns` in the symbol table. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | All releases supported by the layout leg. The rule specifies neither `since` nor `until`. An unknown release does not prevent the check. |
| Tier | EXACT |
| Emitted to the ISF | No. Pakunoda records the claim under `layout_types.claims`. When the emitter writes `task_struct.nsproxy`, it includes a size-0 `nsproxy` stub with no members in the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)). |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

The first pointer in
[`struct nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L32) is
`uts_ns`. It immediately follows the reference count. In every configuration, the static
initialiser of
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) sets
[`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L34) to
`&init_uts_ns`. The object
[`init_uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L10) also
contains the version strings of the build.

In the initial namespace, `sethostname` changes the host name inside `init_uts_ns`. The pointer
remains unchanged. When a task unshares its UTS namespace,
[`create_new_namespaces`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L67)
allocates a new `nsproxy` and sets
[`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L84) to point to the
copy. The initial `init_nsproxy` retains `&init_uts_ns`.

![init_nsproxy's words matched against the initial namespaces: init_uts_ns pins uts_ns at the second word](../../assets/diagrams/anchor-init-nsproxy-words.svg)

## How Pakunoda finds it

The entry in `rules.ANCHOR_RULES` is
`AnchorRule("nsproxy", "uts_ns", "init_nsproxy", "symbol", ("init_uts_ns",))`. This `symbol`
rule requires one match, uses the matching word itself (`inner_words = 0`) and has no release
limits. See [anchor rules](../reference/anchor-rules.md) and the
[leg A page](../leg-a-anchors.md) for the complete procedure.

1. Obtain the address of `init_nsproxy` from the symbol table. It is one of the six instances in
   `INSTANCE_STRUCTS`.
2. Use `_scan_window` to read the pointer-sized words in `init_nsproxy` and apply
   `arch.mask_pointer` to each non-NULL value. Stop at the next symbol in the table or after 16
   KiB, whichever comes first.
3. Use `rule_targets` to obtain the target name, `init_uts_ns`, and look up its address in the
   table.
4. Collect the words that contain this address with `_symbol_hits`.
5. If exactly one word matches, `_resolve_counted` returns an `EXACT` claim with the width of
   one pointer. The evidence reads `init_nsproxy+0x… == &init_uts_ns`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A(read the init_nsproxy window) --> B{init_uts_ns named?}
    B -->|yes| C(count words equal to init_uts_ns)
    C --> D{one hit?}
    D -->|yes| E[EXACT at that offset]
    B -->|no| X[refused]
    D -->|0 or 2+| X
```

The accessor model for [leg B](../leg-b-code-offsets.md) lists no function that reads
`nsproxy.uts_ns` (see [accessor members](../reference/accessor-members.md)). Thus, only the
anchor can supply this offset.

## Details

The leg A page explains
[where instance addresses come from](../leg-a-anchors.md#instance-addresses), how
[`symbol` rules](../leg-a-anchors.md#kind-symbol) work and how the solver distinguishes matches
from other words (see [counting hits](../leg-a-anchors.md#counting) and
[decoys](../leg-a-anchors.md#decoys)). Here we examine why `uts_ns` is present in every build
and when its address is available.

### Reading `init_nsproxy` and naming `init_uts_ns`

**What is read.** Starting at `init_nsproxy`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

The first pointer after the reference count is
[`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L34). We find
[`uts_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L27) in the
same position in v3.10. The initialiser assigns `&init_uts_ns` to
[`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L34) without an
`#ifdef`. As early as v2.6.26, the macro `INIT_NSPROXY` set
[`uts_ns`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L56) this
way.

In v6.12, `init/version-timestamp.c` defines
[`init_uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L10). The
corresponding definition of
[`init_uts_ns`](https://elixir.bootlin.com/linux/v2.6.26/source/init/version.c#L21) in v2.6.26
was in `init/version.c`.

**The check.** The rule
[`AnchorRule("nsproxy", "uts_ns", "init_nsproxy", "symbol", ("init_uts_ns",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L208)
specifies `init_uts_ns` as the target, with `expect` set to 1 and `inner_words` to 0. Without a
`since` or `until` limit, the rule also applies when the release is unknown.

If the address of `init_nsproxy` is missing,
[`recover_static_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L184)
reports *"init_nsproxy: not in kallsyms"* and skips all `nsproxy` rules. Otherwise,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
obtains the target name from
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235).
No port lists an alias for `init_uts_ns` in `required_symbol_aliases`. Only x86_64 overrides
this mapping, for `swapper_pg_dir`.

If the table lacks the target address, the solver reports *"nsproxy.uts_ns: target(s)
init_uts_ns not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62)).

The kernel's [vmcoreinfo](../../reference/glossary.md#vmcoreinfo) note lists
[`init_uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L142). If
Pakunoda accepts the note, it uses the symbols in the note to fill gaps in the symbol table. The
layout leg has no equivalent source for `init_nsproxy` (see
[instance addresses](../leg-a-anchors.md#instance-addresses)). Thus, with a text-only table, the
search usually stops at the missing instance.

**Why this value.** Since the kernel initialiser specifies the target, the solver can compare
addresses directly. No threshold applies. The window limit is common to all anchors.

**Pinned by.** The test
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
covers a missing instance (`init_cred`). For a missing target, see
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(`sched_class`).

### One word equals `&init_uts_ns`

**What is read.** The solver compares each word in the window with the address of `init_uts_ns`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words. If exactly one word matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns its offset to `uts_ns`. This `EXACT` claim spans one pointer (8 bytes on x86_64 and
aarch64 or 4 bytes on x86_32). The evidence reads `init_nsproxy+0x… == &init_uts_ns`.

For any other count, the solver lists the candidate offsets and reports *"nsproxy.uts_ns:
expected 1 symbol hit(s) in init_nsproxy, found N (…)"*. It makes no claim.

**Why this value.** The initialiser assigns `&init_uts_ns` to a single member, so `expect` is 1.
Only the address of the first byte of `init_uts_ns` matches.

The first word, `count`, holds the reference count. The other namespace pointers refer to
different static objects (`init_ipc_ns`, `init_pid_ns`, `init_net`, `init_time_ns`,
`init_cgroup_ns` and, in v2.6.26,
[`init_user_ns`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L60)).
If the build omits the corresponding subsystem, a pointer can be NULL. At boot,
`init_mount_tree` sets
[`mnt_ns`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5503) to point to an
object in slab memory.

None of these words contains `&init_uts_ns`. A pointer to a location inside `init_uts_ns`, e.g.
one of the `name` strings, also fails the comparison. For other possible matches, such as words
in the next object, tagged pointers and per-CPU offsets, see the list of
[decoys](../leg-a-anchors.md#decoys) on the leg A page.

**Illustration.** At `+0x08` in the figure, one word matches the named address. This gives one
`EXACT` claim.

**Worked example.** In the synthetic kernel
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`uts_ns` occupies word 1 of the nine words in `init_nsproxy`. On x86_64, only the word at `+0x8`
contains `&init_uts_ns`. The solver assigns `nsproxy.uts_ns` an offset of `+0x8`, a width of 8
bytes and tier `EXACT`. The evidence reads `init_nsproxy+0x8 == &init_uts_ns`. On x86_32, the
offset is `+0x4` and the width is 4 bytes.

**Pinned by.** The test
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
verifies the offsets of the `nsproxy` members without a refusal. For 4-byte pointers, see
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584).
In
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241),
an extra word invalidates the count for the `cred` pair.

## Why the answer is unique

The kernel initialises `uts_ns` in every build. No other member of `init_nsproxy` points to
`init_uts_ns`. The remaining namespace pointers refer to other static objects or to an object in
slab memory (`mnt_ns`), or they are NULL. If the window contains a second word equal to
`&init_uts_ns`, the solver rejects both candidates.

### When it declines

- *"init_nsproxy: not in kallsyms"* The solver skips all `nsproxy` rules. A text-only table
  (`CONFIG_KALLSYMS_ALL=n`) omits this name. The kernel does not export `init_nsproxy`, and the
  vmcoreinfo note does not list it. The layout leg can derive `init_cred`, `init_files`,
  `init_mm` and `swapper_pg_dir`, but it has no derivation for `init_nsproxy`. This refusal is
  therefore the usual outcome with a text-only table.
- *"nsproxy.uts_ns: target(s) init_uts_ns not in kallsyms"* The table supplies the address of
  `init_nsproxy` but lacks the target address.
- *"nsproxy.uts_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"* Either no word or
  several words contain `&init_uts_ns`. The diagnostic lists the candidate offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
