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

# `nsproxy.pid_ns`

Before v3.11, the PID namespace pointer in `struct nsproxy` was named `pid_ns`. Pakunoda
searches `init_nsproxy` for the one word that points to `init_pid_ns`. From v3.11 onwards, the
same member is called [`nsproxy.pid_ns_for_children`](nsproxy.pid_ns_for_children.md).

## At a glance

| | |
|---|---|
| Kernel object | The last release to declare [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30) in `struct nsproxy` was v3.10. This name is absent in v6.12. |
| Used when | Without BTF, leg A needs a known release and the addresses of `init_nsproxy` and `init_pid_ns` in the symbol table. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | Before v3.11. The upper limit `until=(3, 11)` is exclusive. |
| Tier | EXACT |
| Emitted to the ISF | No. Pakunoda records the claim under `layout_types.claims`. When the emitter writes `task_struct.nsproxy`, it includes a size-0 `nsproxy` stub with no members in the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)). |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

In v3.10,
[`struct nsproxy`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L25)
declares [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30)
between `mnt_ns` and `net_ns`. In all configurations, the initialiser of
[`init_nsproxy`](https://elixir.bootlin.com/linux/v3.10/source/kernel/nsproxy.c#L31) points
[`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/nsproxy.c#L38) to
[`init_pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/pid.c#L70).

The pointer identifies the namespace in which the kernel creates new children. This namespace
can differ from the caller's own PID namespace. To reflect this distinction, the kernel renamed
the member to
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v3.11/source/include/linux/nsproxy.h#L34)
in v3.11. The offset and initial value remained unchanged. In v6.12, only the new name appears
([`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L37)).

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`. The solver compares the words of `init_nsproxy` with symbol
addresses in the same way.

## How Pakunoda finds it

The `symbol` rule
`AnchorRule("nsproxy", "pid_ns", "init_nsproxy", "symbol", ("init_pid_ns",), until=(3, 11))`
requires one match and applies only before v3.11 (see
[anchor rules](../reference/anchor-rules.md) and [leg A](../leg-a-anchors.md)).

1. **Check the version.** The function `rules_for("init_nsproxy", release)` selects this rule if
   the parsed `(major, minor)` pair is less than `(3, 11)`. From v3.11 onwards, it selects
   `pid_ns_for_children`.
2. **Read the window.** Read the pointer-sized words in `init_nsproxy` and apply the pointer
   mask to each non-NULL value. Stop at the next symbol in the table or after 16 KiB, whichever
   comes first.
3. **Count hits.** Exactly one word must contain `&init_pid_ns`.
4. **Claim.** Assign the matching offset to `pid_ns`. The `EXACT` claim spans one pointer and
   carries the evidence `init_nsproxy+0x… == &init_pid_ns`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{before 3.11?} -->|yes| C("count init_nsproxy words equal to &init_pid_ns")
    A -->|"3.11 or later"| P[pid_ns_for_children rule instead]
    A -->|unknown| X[declined]
    C -->|not in kallsyms| X
    C --> E{one hit?}
    E -->|yes| R[pid_ns, EXACT at that offset]
    E -->|"0 or 2+"| X
```

In `test_rules.py`, `test_nsproxy_pid_ns_rename_at_3_11` checks which name the rule selects. For
v3.10, `test_anchors.py` verifies that only `pid_ns` receives a claim. The accessor model for
[leg B](../leg-b-code-offsets.md) lists no function that reads `nsproxy.pid_ns`. Thus, only the
anchor can supply an offset.

## Details

The leg A page covers [instance addresses](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol),
[counting hits](../leg-a-anchors.md#counting), the release limits
[`since` and `until`](../leg-a-anchors.md#version-bounds) and possible
[decoys](../leg-a-anchors.md#decoys). For details of the instance and its target, see
[`init_nsproxy`](../../no-kallsyms/symbols/init_nsproxy.md) and
[`init_pid_ns`](../../no-kallsyms/symbols/init_pid_ns.md). Here we examine why the release alone
determines which name the solver assigns to the matching word.

![The words of init_nsproxy on x86_64 before 3.11 and at v6.12: one word holds &init_pid_ns under two names, and two words hold &init_time_ns from 5.6](../../assets/diagrams/nsproxy-version-words.svg)

### The release picks the name {#pid-ns-release}

**What is read.** The function
[`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)
parses the kernel version as a `(major, minor)` pair. It reads no image data. If the string
contains no recognisable version, the release is unknown.

**The check.** For
[`AnchorRule("nsproxy", "pid_ns", "init_nsproxy", "symbol", ("init_pid_ns",), until=(3, 11))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L210),
the function
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
accepts releases below `(3, 11)`. Since `until` is exclusive, v3.11 already uses the
`pid_ns_for_children` rule.

An unknown release causes a refusal for every rule with a release limit
([`anchors.py#L213-L218`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L213-L218)).
For this pointer, the solver records both *"nsproxy.pid_ns: kernel version unknown"* and
*"nsproxy.pid_ns_for_children: kernel version unknown"*. The `nsproxy` rules without release
limits can still run.

**Why this value.** The kernel renamed the member in v3.11. In v3.10,
[`struct nsproxy`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L25)
declared [`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L30)
and the initialiser set
[`pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/nsproxy.c#L38) to
`&init_pid_ns`. In v3.11,
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v3.11/source/include/linux/nsproxy.h#L34)
occupied the same position. The declaration of
[`pid_ns_for_children`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L37)
in v6.12 still uses this name.

**The discriminator, and its limit.** The word, its offset and its target are identical under
both names. Only the release number distinguishes them. If a vendor backports the rename while
reporting a release before v3.11, the solver uses the old name. It cannot detect the backport
from this pointer.

**Worked example** (from the tests). The test
`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit` uses `3.10.0-1062.el7.x86_64` for the
synthetic kernel. Since `(3, 10)` is less than `(3, 11)`, the solver selects `pid_ns` and skips
`pid_ns_for_children`.

**Pinned by.** The test
[`test_nsproxy_pid_ns_rename_at_3_11`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L66)
checks the name change, and
[`test_applies_to_window`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L92)
checks the exclusive upper limit. For an unknown release, see
[`test_unknown_kernel_version_withholds_bounded_rules_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L324)
(`thread_pid` and `pids`).

### One word equals `&init_pid_ns` {#pid-ns-hit}

**What is read.** Starting at `init_nsproxy`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

The target [`init_pid_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/pid.c#L70) is
the root PID namespace. Every kernel includes it.

**The check.** If the table lacks the target address,
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
reports *"nsproxy.pid_ns: target(s) init_pid_ns not in kallsyms"*. Otherwise,
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects each word that contains `&init_pid_ns`.

The function
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
requires exactly one match. It returns an `EXACT` claim with the width of one pointer and the
evidence `init_nsproxy+0x… == &init_pid_ns`. For any other count, the solver refuses the
assignment and lists the candidate offsets.

**Why this value.** The initialiser writes `&init_pid_ns` to only one member, so the rule
specifies `expect = 1`. Other namespace pointers refer to different static objects or remain
NULL if the corresponding option is disabled. The pointer
[`mnt_ns`](https://elixir.bootlin.com/linux/v3.10/source/kernel/nsproxy.c#L37) starts as `NULL`.
At boot, `init_mount_tree` sets
[`mnt_ns`](https://elixir.bootlin.com/linux/v3.10/source/fs/namespace.c#L2700) to point to an
object in slab memory. The word `count` holds the reference count.

**Decoys.** The member `numbers[0].ns` of `init_struct_pid` also points to `init_pid_ns`. The
[`pid.numbers`](pid.numbers.md) rule reads that pointer in a separate window. If the window for
`init_nsproxy` extends into the next object and includes a second match, the solver rejects both
candidates (see [decoys](../leg-a-anchors.md#decoys)).

**Worked example** (illustrative). In the v3.10 x86_64 layout, `count` starts at `+0x00` and
occupies 8 bytes with padding. The pointers `uts_ns`, `ipc_ns` and `mnt_ns` follow at `+0x08`,
`+0x10` and `+0x18`, respectively.

Only the word at `+0x20` contains `&init_pid_ns`. This gives `nsproxy.pid_ns` an offset of
`+0x20`, a width of 8 bytes and tier `EXACT`. The evidence reads
`init_nsproxy+0x20 == &init_pid_ns`. On x86_32, the offset is `+0x10` and the width is 4 bytes.

**Pinned by.** The test
[`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188)
checks the v3.10 claim. For an incorrect count, see
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(the `cred` pair). The test
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
covers a missing target for `sched_class`.

## Why the answer is unique

Only one member of `init_nsproxy` points to `init_pid_ns`. The rule for `pid.numbers` uses the
same address in a different window, at `init_struct_pid`.

On any known release, the solver selects exactly one of the two names for the PID namespace
pointer. It relies entirely on the reported release and does not check the name in the build.
Thus, the same word never receives claims under both names.

### When it declines

- *"nsproxy.pid_ns: kernel version unknown"* The solver cannot parse the release. It also
  refuses `pid_ns_for_children` and all other rules with a release limit. The remaining
  `nsproxy` rules can still run.
- *"init_nsproxy: not in kallsyms"* The solver skips all `nsproxy` rules. This is the usual
  result with a text-only table (`CONFIG_KALLSYMS_ALL=n`), since the layout leg cannot derive
  `init_nsproxy`.
- *"nsproxy.pid_ns: target(s) init_pid_ns not in kallsyms"* The table lacks the address of
  `init_pid_ns`.
- *"nsproxy.pid_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"* Either no word or
  several words contain `&init_pid_ns`.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
