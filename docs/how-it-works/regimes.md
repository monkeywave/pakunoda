# Kernel regimes

How much a kernel says about itself depends on how it was built. Two build
choices decide almost everything: whether the kernel carries BTF, and how much
of its symbol table kallsyms keeps. This page sorts kernels into four regimes
along those two axes. Each regime has a leg that takes over what is missing.

## The deciding options

| Option | Defined in | What it controls |
|---|---|---|
| [`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377) | `lib/Kconfig.debug` | Embeds the deduplicated type graph in `.BTF`. Needs `pahole` at build time. |
| [`KALLSYMS`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1810) | `init/Kconfig` | Builds the in-kernel symbol table at all. Default `y`, can only be turned off under `EXPERT`. |
| [`KALLSYMS_ALL`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1831) | `init/Kconfig` | Keeps data symbols as well as text symbols. Default off: "Say N unless you really need all symbols". |

`KALLSYMS_ALL` works through the build. `scripts/link-vmlinux.sh` tests
[`CONFIG_KALLSYMS_ALL`](https://elixir.bootlin.com/linux/v6.12/source/scripts/link-vmlinux.sh#L139)
and, when it is set, passes `--all-symbols` to `scripts/kallsyms`. Without that flag,
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204)
discards every symbol outside the text and init-text sections. So a
`KALLSYMS_ALL=n` table names functions but not `init_task`, `init_mm` or
`linux_banner`.

`KALLSYMS=n` also changes the vmcoreinfo note. The `SYMBOL()` lines for the
kallsyms tables are guarded by
[`CONFIG_KALLSYMS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L214)
in `kernel/vmcore_info.c`, while
[`_stext`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L148)
is published unconditionally.

## Deciding the regime

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    start(["Raw memory image"]) --> btf{"vmlinux BTF?"}
    btf -->|"no (any kallsyms state)"| r4["Regime 4: no BTF"]
    btf -->|"found and parsed"| ks{"kallsyms table?"}
    ks -->|"names data symbols"| r1["Regime 1: BTF + full kallsyms"]
    ks -->|"text only"| r2["Regime 2: KALLSYMS_ALL=n"]
    ks -->|"none decoded"| r3["Regime 3: KALLSYMS=n"]
```

The chart is a reading aid, not a step the run takes. No code computes a regime and no stage
switches on one. The run branches on whether a vmlinux BTF blob was found and parsed, and
after that each stage tests for the names it needs; the routing table on
[How it works](index.md#the-central-idea) lists what each finding leads to.

The kallsyms axis applies inside regime 4 too: a kernel without BTF can still
have a full, a text-only or no symbol table. The no-BTF legs read whichever
table is there. Only a decline classifies the table. When the layout leg finds no
`init_task`,
[`_kallsyms_regime`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L79)
reads two counts that the decode recorded: the symbols and their data-type letters. It
calls the table text-only when those letters make up less than
[1 %](../reference/thresholds.md#text-only-data-share) of it, and names that regime in the
decline message. See [kallsyms](kallsyms.md#measuring-the-regime).

## Regime 1: BTF and full kallsyms

Nothing essential is missing. Types come from BTF, symbols from kallsyms, and
the banner from `.rodata`. Most mainstream distribution kernels since about 5.2
fall here. The few gaps are structural: on x86-64, `swapper_pg_dir` is a
preprocessor alias of `init_top_pgt` and never appears in kallsyms, so an alias
step supplies it.

## Regime 2: `KALLSYMS_ALL=n`

The table names text only. The data symbols Volatility needs are absent:
`init_task`, `init_mm`, `init_files`, `linux_banner` and the page-table root.

Pakunoda finds `init_task` in memory by its idle-task signature, then follows
its pointers to the other data symbols. The banner's virtual address is
computed from its physical address and the kernel-image delta. The
`__ksymtab` export table and the vmcoreinfo note fill further gaps. See
[Symbols without kallsyms](../no-kallsyms/index.md) and
[init_task](init-task.md).

## Regime 3: `KALLSYMS=n`

There is no symbol table to decode, and the vmcoreinfo note has lost its
kallsyms lines. Exported symbols survive, because `EXPORT_SYMBOL` depends on
[`MODULES`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/Kconfig#L2),
not on kallsyms. `init_task` is one of them
([`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L223)).

Without kallsyms there is also no kallsyms slide. The only slide source left
is the vmcoreinfo note's `KERNELOFFSET`; without an accepted note that states
one, no slide is published. A hardware anchor (the x86-64 IDT or the AArch64
exception vectors) is not a slide source. The x86-64 IDT gives only an upper
bound on the slide, and Pakunoda uses its text base solely to bound where
`init_task` may sit; the AArch64 vectors locate text only physically. The same
synthesis as in regime 2 then recovers the data symbols. See
[KASLR](kaslr.md#measuring-the-slide) and [vmcoreinfo](vmcoreinfo.md).

## Regime 4: no BTF

The kernel predates BTF, was built without `DEBUG_INFO_BTF`, or the capture
lost the blob. Types must come from somewhere else. The legs run in one of two
orders, depending on whether any BTF blob was found, and stop at the first that
completes.

![Two rows of steps: with no BTF blob found, the kallsyms scan, hardware anchor, note and table carves, then vmcoreinfo types, layout types, donor and WS8; with blobs found but none parsed, Mode C under --research, then WS8, then the same preparation and the vmcoreinfo-types, layout-types and donor legs; in both rows a run that no step completes ends with an error](../assets/diagrams/regimes-no-btf-orders.svg)

**First order: no BTF blob found.** After the kallsyms scan, the hardware anchor, the
vmcoreinfo note and the table carves
([`_run_no_btf_legs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L37)),
the legs run in this order:

1. **vmcoreinfo types.** The note's `OFFSET()` and `SIZE()` lines give exact
   member offsets for this build, when they cover what Volatility reads.
2. **Layout recovery.** The image's own static instances and task ring pin the
   member offsets. The leg needs `init_task` named, by kallsyms or by the
   `__ksymtab` carve. It declines when an in-memory kernel config (IKCONFIG)
   states struct randomisation, for example
   [`RANDSTRUCT_FULL`](https://elixir.bootlin.com/linux/v6.12/source/security/Kconfig.hardening#L340),
   because the layout then differs per build
   ([`_randstruct_enabled`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L52)).
   The gate sees only a config that the
   [architecture escalation tier](architecture.md#the-escalation-tier) already read. A config
   that does not mention randomisation is not taken as evidence either way. When the leg
   runs, its order witness checks the pinned `task_struct` members. When they break
   declaration order, it withholds the claims that assume that order
   ([`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L1)).
3. **Donor.** A profile from a related build is borrowed, and kept only when a
   read of this image confirms it.
4. **Structural recovery** (`ws8_structural_recovery`), the last resort.

**Second order: BTF blobs found, none parsed.**
[`_types_without_parsed_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L651)
runs three steps:

1. **Mode C**, structural analysis from the research tier. It runs only with `--research`.
   When it finds types, the run goes back down the BTF path with that table.
2. **Structural recovery** (`ws8_structural_recovery`), with its own kallsyms scan, because
   this branch sits before the kallsyms stage.
3. **The no-BTF legs** of the first order, which skip structural recovery because it already
   ran ([`_no_btf_donor_or_ws8`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L208)).
   If none completes, the run ends with the error *"All BTF candidates failed to parse and
   recovery failed"*.

See [Layouts without BTF](../no-btf/index.md), the
[donor ladder](../no-btf/donor-ladder.md) and [Donors](../usage/donors.md).

## What Pakunoda uses in each regime

| Regime | Types from | Symbols from | KASLR slide from |
|---|---|---|---|
| 1. BTF + full kallsyms | BTF | kallsyms, aliases | kallsyms de-shift, else vmcoreinfo `KERNELOFFSET` |
| 2. `KALLSYMS_ALL=n` | BTF | text-only kallsyms, then vmcoreinfo `SYMBOL()`, `__ksymtab`, `init_task` synthesis, pointer-following | kallsyms de-shift (from `_stext`), else vmcoreinfo `KERNELOFFSET` |
| 3. `KALLSYMS=n` | BTF | vmcoreinfo `SYMBOL()`, `__ksymtab`, `init_task` synthesis, pointer-following | vmcoreinfo `KERNELOFFSET` only |
| 4. No BTF | vmcoreinfo `OFFSET()`/`SIZE()`, layout recovery, donor, structural recovery | whatever kallsyms state the kernel has, plus vmcoreinfo `SYMBOL()`, the carves and the symbols the type leg derives | as in the matching kallsyms regime; with none, the donor leg can measure one from two self-referencing statics, `init_files` and `init_mm` ([`_adopt_derivation_slide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1183)) |

In every regime the banner is carved from `.rodata`, and every recovered fact
is either checked against the image or declined.
