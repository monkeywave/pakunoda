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

A pointer to the UTS namespace, the object that holds the host name, the domain name and the
`uname` release strings. Pakunoda pins its offset from the one word of `init_nsproxy` that holds
the address of `init_uts_ns`.

## At a glance

| | |
|---|---|
| Kernel object | [`nsproxy.uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L34) |
| Used when | no BTF; leg A anchors on `init_nsproxy`, and kallsyms names both `init_nsproxy` and `init_uts_ns` |
| Architectures | x86_64, aarch64 and x86_32; the claim is one pointer: 8 bytes on x86_64 and aarch64, 4 on x86_32 |
| Kernel versions | every kernel the leg runs on; the rule has no `since` or `until`, so it needs no kernel version |
| Tier | EXACT |
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`. The ISF gets at most a name-only, size-0 `nsproxy` stub with no members, written when `task_struct.nsproxy` is emitted ([what reaches the ISF](../index.md#what-reaches-the-isf)) |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

`uts_ns` is the first pointer of [`struct nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L32),
right after the reference count. The static
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) sets
[`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L34) to `&init_uts_ns`
with no configuration guard. [`init_uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L10)
is the static that also carries the build's version strings. In the initial namespace,
`sethostname` rewrites the strings inside `init_uts_ns`, never the pointer. A task that unshares its UTS namespace gets a new
`nsproxy` from [`create_new_namespaces`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L67),
which writes the copy into [`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L84);
`init_nsproxy` itself keeps `&init_uts_ns`.

![init_nsproxy's words matched against the initial namespaces: init_uts_ns pins uts_ns at the second word](../../assets/diagrams/anchor-init-nsproxy-words.svg)

## How Pakunoda finds it

The rule is `AnchorRule("nsproxy", "uts_ns", "init_nsproxy", "symbol", ("init_uts_ns",))` in
`rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains
the solver in full.

1. `init_nsproxy` is one of the six instances in `INSTANCE_STRUCTS`. Its address comes from the
   symbol table.
2. `_scan_window` reads `init_nsproxy` up to the next symbol in the run's symbol table, capped at 16 KiB, and
   masks every pointer-sized word with `arch.mask_pointer`.
3. `rule_targets` resolves `init_uts_ns` to its kallsyms address.
4. `_symbol_hits` collects every word equal to that address.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width, with the
   evidence `init_nsproxy+0x… == &init_uts_ns`.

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

The accessor model of [leg B](../leg-b-code-offsets.md) names no function that reads
`nsproxy.uts_ns` ([accessor members](../reference/accessor-members.md)), so this anchor is the
only source.

## Details

The two steps below follow the chart. The mechanism every `symbol` rule shares is on the leg A
page: [where instance addresses come from](../leg-a-anchors.md#instance-addresses),
[`symbol` rules](../leg-a-anchors.md#kind-symbol), [counting hits](../leg-a-anchors.md#counting)
and the shared [decoys](../leg-a-anchors.md#decoys). This section covers what is specific to
`uts_ns`.

### Reading `init_nsproxy` and naming `init_uts_ns`

**What is read.** The [instance window](../../reference/glossary.md#instance-window) of
`init_nsproxy`: its pointer-aligned words from the base to the next named symbol, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) (16 KiB), each masked by
`canonical_pointer` ([`_scan_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L258)).
The member is [`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L34),
the first pointer after the reference count; 3.10 declares it in the same place
([`uts_ns`](https://elixir.bootlin.com/linux/v3.10/source/include/linux/nsproxy.h#L27)). The
initialiser writes [`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L34)
`= &init_uts_ns` with no `#ifdef`; in 2.6.26 the same line sits in the `INIT_NSPROXY` macro
([`uts_ns`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L56)). The
target is [`init_uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L10);
2.6.26 defines it in `init/version.c`
([`init_uts_ns`](https://elixir.bootlin.com/linux/v2.6.26/source/init/version.c#L21)).

**The check.** The rule is
[`AnchorRule("nsproxy", "uts_ns", "init_nsproxy", "symbol", ("init_uts_ns",))`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py#L208):
target `init_uts_ns`, `expect` 1, `inner_words` 0, no `since` or `until`, so it runs even when
the kernel version is unknown. Without an `init_nsproxy` address no `nsproxy` rule runs, and the
solver records *"init_nsproxy: not in kallsyms"*
([`recover_static_anchors`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L184)).
[`_resolve_rule`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L290)
resolves the target through
[`rule_targets`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L235);
no port lists `init_uts_ns` under `required_symbol_aliases` (only x86_64 overrides the mapping,
for `swapper_pg_dir`), so the rule matches that one name. An empty address set stops the rule with
*"nsproxy.uts_ns: target(s) init_uts_ns not in kallsyms"*
([`UNNAMED_TARGET_REFUSAL`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L62)).

The target is the easy half. The kernel's [vmcoreinfo](../../reference/glossary.md#vmcoreinfo)
note lists [`init_uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L142),
and Pakunoda adds the note's names to the run's symbol table when it finds the note.
`init_nsproxy` has no such second source in this leg ([instance addresses](../leg-a-anchors.md#instance-addresses)), so a text-only table usually
ends at the instance refusal.

**Why this value.** No threshold is tuned. The target is the name the kernel's own initialiser
writes into the member, and the window cap is the leg's shared bound.

**Pinned by.** [`test_missing_instance_is_a_named_refusal`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L333)
(shown on `init_cred`) and
[`test_missing_target_refuses_rather_than_pins`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L253)
(the unnamed refusal, shown on `sched_class`).

### One word equals `&init_uts_ns`

**What is read.** Every word of the window, compared with the address of `init_uts_ns`.

**The check.** [`_symbol_hits`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L341)
keeps each word equal to the address, and
[`_resolve_counted`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py#L422)
needs exactly one. One hit is an `EXACT` claim at the hit's offset, one pointer wide (8 bytes on
x86_64 and aarch64, 4 on x86_32), with the evidence `init_nsproxy+0x… == &init_uts_ns`. Zero hits
or two and more give *"nsproxy.uts_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*
with the candidate offsets, and nothing is claimed.

**Why this value.** `expect` is 1 because the initialiser writes `&init_uts_ns` into one member.
The discriminator is address equality with the first byte of `init_uts_ns`.

The `count` word of `init_nsproxy` holds a reference count, not an address. Each other word holds a different static
(`init_ipc_ns`, `init_pid_ns`, `init_net`, `init_time_ns`, `init_cgroup_ns`, and on 2.6.26
[`init_user_ns`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L60)),
or NULL for a configured-out namespace. The exception is `mnt_ns`, which holds a slab object that
`init_mount_tree` installs at boot
([`mnt_ns`](https://elixir.bootlin.com/linux/v6.12/source/fs/namespace.c#L5503)). None of them equals `&init_uts_ns`. An address inside `init_uts_ns`, such as
that of its `name` strings, is not a hit either. The decoys every window shares (words of the next
object, tagged pointers, per-CPU offsets) are on the leg A [decoys](../leg-a-anchors.md#decoys)
list.

**Illustration.** The `+0x08` row of the figure above: one word, one named address, one `EXACT`
pin.

**Worked example.** In the synthetic kernel of the unit tests
([`synthetic_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/synthetic_anchors.py)),
`init_nsproxy` is nine words long and `uts_ns` is word 1. On x86_64 the only word equal to
`&init_uts_ns` is at +0x8, so the claim is `nsproxy.uts_ns` at +0x8, 8 bytes, `EXACT`, evidence
`init_nsproxy+0x8 == &init_uts_ns`. The 32-bit variant of the same world places it at +0x4,
4 bytes wide.

**Pinned by.** [`test_every_laid_out_member_is_pinned_and_nothing_else`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L104)
(every `nsproxy` member at its laid-out offset, no refusal),
[`test_32_bit_pointers_scale_every_rule`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L584)
and [`test_wrong_hit_count_refuses_the_whole_set_naming_candidates`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py#L241)
(a stray word breaks the count, shown on `cred`).

## Why the answer is unique

`init_uts_ns` is referenced once in `init_nsproxy`, and the member is not behind any `#ifdef`, so
every build stores exactly one word equal to `&init_uts_ns` there. No other namespace pointer can
collide with it: each of the other members points at a different static, holds NULL, or (`mnt_ns`) holds a slab object. The rule takes no
tie-break; a second equal word would refuse it.

### When it declines

- *"init_nsproxy: not in kallsyms"*: the instance has no address, and no `nsproxy` rule runs. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) does not name `init_nsproxy`. The kernel does not
  export it, and the vmcoreinfo note does not list it. The layout leg derives `init_cred`,
  `init_files`, `init_mm` and `swapper_pg_dir`, but not `init_nsproxy`, so this is the usual
  outcome there.
- *"nsproxy.uts_ns: target(s) init_uts_ns not in kallsyms"*: the table names `init_nsproxy` but not
  the target.
- *"nsproxy.uts_ns: expected 1 symbol hit(s) in init_nsproxy, found N (…)"*: no word, or more than
  one, equals `&init_uts_ns`. The candidate offsets are listed.

Every refusal is recorded under `layout_types.refusals`. See [regimes](../../how-it-works/regimes.md)
and the [field index](index.md).

## Source and tests

- [`rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py)
- [`anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/anchors.py)
- [`test_anchors.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_anchors.py)
- [`test_rules.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_rules.py)
