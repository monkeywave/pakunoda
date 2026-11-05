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
| Emitted to the ISF | run metadata only: the claim is recorded under `layout_types.claims`, but no `nsproxy` type is written into the ISF |
| Pakunoda function | `recovery.layout.anchors.recover_static_anchors` |

## What it is in the kernel

`uts_ns` is the first pointer of [`struct nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/nsproxy.h#L32),
right after the reference count. The static
[`init_nsproxy`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L32) sets
[`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L34) to `&init_uts_ns`
with no configuration guard. [`init_uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L10)
is the static that also carries the build's version strings. `sethostname` rewrites the strings
inside `init_uts_ns`, never the pointer. A task that unshares its UTS namespace gets a new
`nsproxy` from [`create_new_namespaces`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L67),
which writes the copy into [`uts_ns`](https://elixir.bootlin.com/linux/v6.12/source/kernel/nsproxy.c#L84);
`init_nsproxy` itself keeps `&init_uts_ns`.

![The words of a static instance matched against named symbol addresses, each match pinning one member](../../assets/diagrams/init-task-words.svg)

The diagram shows `init_task`; the same word-equality test runs over `init_nsproxy`.

## How Pakunoda finds it

The rule is `AnchorRule("nsproxy", "uts_ns", "init_nsproxy", "symbol", ("init_uts_ns",))` in
`rules.ANCHOR_RULES`: kind `symbol`, expect 1, no inner words, no version window
([anchor rules](../reference/anchor-rules.md)). The [leg A page](../leg-a-anchors.md) explains
the solver in full.

1. `init_nsproxy` is one of the six instances in `INSTANCE_STRUCTS`. Its address comes from the
   symbol table.
2. `_scan_window` reads `init_nsproxy` up to the next kallsyms symbol, capped at 16 KiB, and
   masks every pointer-sized word with `arch.mask_pointer`.
3. `rule_targets` resolves `init_uts_ns` to its kallsyms address.
4. `_symbol_hits` collects every word equal to that address.
5. `_resolve_counted` turns exactly one hit into an `EXACT` claim of pointer width, with the
   evidence `init_nsproxy+0x… == &init_uts_ns`.

```mermaid
flowchart TD
    A{init_nsproxy in kallsyms?} -->|no| R1[refused: init_nsproxy not in kallsyms]
    A -->|yes| B[read init_nsproxy up to the next symbol]
    B --> C{kallsyms names init_uts_ns?}
    C -->|no| R2[refused: target not in kallsyms]
    C -->|yes| D[count words equal to init_uts_ns]
    D --> E{exactly 1?}
    E -->|no| R3[refused: expected 1, found n]
    E -->|yes| F[uts_ns at that offset, EXACT]
```

The accessor model of [leg B](../leg-b-code-offsets.md) names no function that reads
`nsproxy.uts_ns` ([accessor members](../reference/accessor-members.md)), so this anchor is the
only source.

## Why the answer is unique

`init_uts_ns` is referenced once in `init_nsproxy`, and the member is not behind any `#ifdef`, so
every build stores exactly one word equal to `&init_uts_ns` there. No other namespace pointer can
collide with it: each of the other members points at a different static. The rule takes no
tie-break; a second equal word would refuse it.

### When it declines

- *"init_nsproxy: not in kallsyms"*: the instance has no address, and no `nsproxy` rule runs. A
  text-only kallsyms (`CONFIG_KALLSYMS_ALL=n`) names no data symbols, and the layout leg derives
  `init_cred`, `init_files`, `init_mm` and kthreadd, but not `init_nsproxy`, so this is the usual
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
