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

# `nsproxy.cgroup_ns`

The cgroup namespace determines which root a task sees in `/proc/<pid>/cgroup`. From v4.6
onwards, Pakunoda locates `cgroup_ns` by searching `init_nsproxy` for the one word that points
to `init_cgroup_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L41) |
| Used when | Without BTF, leg A needs the addresses of `init_nsproxy` and `init_cgroup_ns` in the symbol table. The kernel release must be known. |
| Architectures | x86_64, aarch64 and x86_32. The pointer occupies 8 bytes on x86_64 and aarch64 and 4 bytes on x86_32. |
| Kernel versions | From v4.6 (`since=(4, 6)`). The kernel sets this pointer only with `CONFIG_CGROUPS`. |
| Tier | EXACT |
| Emitted to the ISF | No. Pakunoda records the claim under `layout_types.claims`. When the emitter writes `task_struct.nsproxy`, it includes a size-0 `nsproxy` stub with no members in the ISF (see [what reaches the ISF](../index.md#what-reaches-the-isf)). |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

The kernel introduced cgroup namespaces in v4.6. It added
[`cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/include/linux/nsproxy.h#L37) as the
last member of `struct nsproxy` and initialised
[`cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/kernel/nsproxy.c#L44). In v4.5,
[`init_nsproxy`](https://elixir.bootlin.com/linux/v4.5/source/kernel/nsproxy.c#L31) had no such
member. The kernel inserted two time namespace pointers before
[`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L41) in
v5.6, so the cgroup namespace pointer remains last in v6.12.

Since v4.6, the declaration has been unconditional. The kernel initialises
[`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L44) to
`&init_cgroup_ns` only with
[`CONFIG_CGROUPS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L43). The
cgroup core defines
[`init_cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L213)
separately from `kernel/cgroup/namespace.c`. When a task unshares its namespace,
`create_new_namespaces` sets
[`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L103) to point to
the new cgroup namespace.

![init_nsproxy's words matched against the initial namespaces: init_cgroup_ns pins cgroup_ns at the last word](../../assets/diagrams/anchor-init-nsproxy-words.svg)

## How Pakunoda finds it

The rule
`AnchorRule("nsproxy", "cgroup_ns", "init_nsproxy", "symbol", ("init_cgroup_ns",), since=(4, 6))`
is a `symbol` rule that requires one match (see [anchor rules](../reference/anchor-rules.md) and
[leg A](../leg-a-anchors.md)).

1. **Check the version.** Apply the rule from v4.6 onwards. On earlier releases, the solver
   skips this rule without a refusal because the field does not exist.
2. **Read the window.** Read the pointer-sized words in `init_nsproxy` and apply the pointer
   mask to each non-NULL value. Stop at the next symbol in the table or after 16 KiB, whichever
   comes first.
3. **Count hits.** Exactly one word must contain `&init_cgroup_ns`.
4. **Claim.** Record an `EXACT` claim with the width of one pointer and the evidence
   `init_nsproxy+0x… == &init_cgroup_ns`.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{release 4.6+?} -->|yes| B(read the init_nsproxy window)
    A -->|older| S[not run: no member]
    B --> C(look up init_cgroup_ns, count equal words)
    C --> D{named, 1 hit?}
    D -->|yes| E[EXACT at that offset]
    A -->|unknown| X[refused]
    D -->|unnamed, 0 or 2+| X
```

For v3.10, `test_anchors.py` verifies that the solver produces neither a claim nor a refusal for
`cgroup_ns`. The accessor model for [leg B](../leg-b-code-offsets.md) lists no function that
reads `nsproxy.cgroup_ns` (see [accessor members](../reference/accessor-members.md)).

## Details

The leg A page explains
[where instance addresses come from](../leg-a-anchors.md#instance-addresses), the use of
[`symbol` rules](../leg-a-anchors.md#kind-symbol) and the release limits
[`since` and `until`](../leg-a-anchors.md#version-bounds). For details of the comparison, see
[counting hits](../leg-a-anchors.md#counting) and the list of
[decoys](../leg-a-anchors.md#decoys). Here we examine why the rule starts at v4.6 and which
addresses distinguish `cgroup_ns` from its neighbours.

### The 4.6 bound

**What is read.** The function
[`_release_of`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L251)
parses the kernel version and returns the release as a `(major, minor)` pair.

**The check.** The function
[`applies_to`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L90)
accepts releases from `(4, 6)` onwards. For an earlier release,
[`rules_for`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L256)
omits this rule without a refusal.

If the release is unknown,
[`unapplied_bounded_rules`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L263)
includes the rule and the solver reports *"nsproxy.cgroup_ns: kernel version unknown"*
([`VERSION_UNKNOWN_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L60)).
It records this refusal even if `init_nsproxy` has no address.

**Why this value.** In v4.6, the kernel added
[`cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/include/linux/nsproxy.h#L37) at the
end of `struct nsproxy` and set
[`cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/kernel/nsproxy.c#L44) to
`&init_cgroup_ns`. In v4.5, the initialiser of
[`init_nsproxy`](https://elixir.bootlin.com/linux/v4.5/source/kernel/nsproxy.c#L31) ended with
`net_ns`. The lower limit prevents a missing-target refusal for a field that does not exist on
these earlier releases.

**Pinned by.** In
[`test_pre_4_19_pids_array_is_ordinal_from_its_first_hit`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L188),
v3.10 gives neither a claim nor a refusal for `cgroup_ns`. The test
[`test_unknown_kernel_version_withholds_bounded_rules_only`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L324)
covers an unknown release for `thread_pid` and `pids`. For the release limits, see
[`test_applies_to_window`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py#L92).
No test checks this member immediately before and at v4.6.

### Reading `init_nsproxy` and naming `init_cgroup_ns`

**What is read.** Starting at `init_nsproxy`,
[`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)
reads the aligned, pointer-sized words in the
[instance window](../../reference/glossary.md#instance-window). The next symbol or
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB) limits the window. The
function stops at an unreadable word and applies `canonical_pointer` to each value it obtains.

Since v5.6,
[`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L41) has
followed the two time namespace pointers (see
[`cgroup_ns`](https://elixir.bootlin.com/linux/v5.6/source/include/linux/nsproxy.h#L40)). This
places it two words later than in v4.6. The rule compares addresses, so the change in position
has no effect.

Only with `CONFIG_CGROUPS` does the initialiser set
[`cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L44). The cgroup
core defines the target, as shown for
[`init_cgroup_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/cgroup/cgroup.c#L213) in
v6.12 and [`init_cgroup_ns`](https://elixir.bootlin.com/linux/v4.6/source/kernel/cgroup.c#L222)
in the single source file in v4.6. In both versions, compiling the respective file requires
`CONFIG_CGROUPS`.

**The check.** For the rule
[`AnchorRule("nsproxy", "cgroup_ns", "init_nsproxy", "symbol", ("init_cgroup_ns",), since=(4, 6))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L220),
the solver first needs the address of `init_nsproxy`. Without it,
[`recover_static_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L184)
reports *"init_nsproxy: not in kallsyms"*.

The function
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
obtains the target name from
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235).
No port defines an alias for `init_cgroup_ns`. If the table lacks the address, the solver
reports *"nsproxy.cgroup_ns: target(s) init_cgroup_ns not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62))
before counting matches. This occurs with `CONFIG_CGROUPS=n` because the pointer is NULL and the
target does not exist.

**Why this value.** The kernel initialiser specifies the target. The solver compares addresses
directly, so no threshold applies.

**Pinned by.** For a missing target, see
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(`sched_class`). The test
[`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
covers a missing instance (`init_cred`).

### One word equals `&init_cgroup_ns`

**What is read.** The solver compares each word in the window with the address of
`init_cgroup_ns`.

**The check.** The function
[`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
collects the matching words. If exactly one word matches,
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
assigns its offset to `cgroup_ns`. This `EXACT` claim spans one pointer. The evidence reads
`init_nsproxy+0x… == &init_cgroup_ns`.

For any other count, the solver lists the candidate offsets and reports *"nsproxy.cgroup_ns:
expected 1 symbol hit(s) in init_nsproxy, found N (…)"*. It makes no claim.

**Why this value.** The initialiser writes `&init_cgroup_ns` to one member, so `expect` is 1.
Only the address of the first byte matches. In v6.12, the two preceding pointers form the
`time_ns` ordinal pair. They point to `init_time_ns` only with `CONFIG_TIME_NS`. Otherwise, both
are NULL.

The member `root_cset` of `init_cgroup_ns` points to `init_css_set`. This pointer lies outside
the window. Its target identifies `task_struct.cgroups` in a separate rule. For other possible
matches, see the list of [decoys](../leg-a-anchors.md#decoys) on the leg A page.

**Illustration.** See the `+0x40` row in the figure.

**Worked example.** In the synthetic kernel for v5.10
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`cgroup_ns` occupies word 6 of `init_nsproxy`, before the two time namespace pointers. On
x86_64, only the word at `+0x30` contains `&init_cgroup_ns`. The solver assigns
`nsproxy.cgroup_ns` an offset of `+0x30`, a width of 8 bytes and tier `EXACT`. The evidence
reads `init_nsproxy+0x30 == &init_cgroup_ns`.

In the v6.12 x86_64 layout in the figure, `cgroup_ns` is at `+0x40`, after the two time
namespace pointers. The test uses a different order. Both layouts give a unique match because
the rule compares addresses.

**Pinned by.** The test
[`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
verifies the offsets of the `nsproxy` members without a refusal. For v4.18 on x86_32,
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
places `cgroup_ns` at `+0x18`. In
[`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241),
an extra word invalidates the count for the `cred` pair.

## Why the answer is unique

From v4.6 onwards, `init_nsproxy` contains a single pointer to `init_cgroup_ns` when cgroups are
enabled. Without cgroups, the member is present but the target symbol is missing. The solver
reports the missing target before comparing any words. On earlier releases, it skips the rule
entirely.

### When it declines

- *"nsproxy.cgroup_ns: kernel version unknown"* The solver cannot check the `since` limit
  without a release.
- *"init_nsproxy: not in kallsyms"* The solver skips all `nsproxy` rules. This is the usual
  result with a text-only table (`CONFIG_KALLSYMS_ALL=n`), since the layout leg cannot derive
  `init_nsproxy`.
- *"nsproxy.cgroup_ns: target(s) init_cgroup_ns not in kallsyms"* The table lacks the target.
  With a full table, this indicates a build without `CONFIG_CGROUPS`.
- *"nsproxy.cgroup_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"* Either no word or
  several words contain `&init_cgroup_ns`. The diagnostic lists the candidate offsets.

The run records each refusal under `layout_types.refusals`. See
[regimes](../../how-it-works/regimes.md) and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
