# Kernel regimes

How much a kernel says about itself depends on how it was built. Two build
choices decide almost everything: whether the kernel carries BTF, and how much
of its symbol table kallsyms keeps. Pakunoda sorts kernels into four regimes
along those two axes, and each regime has a leg that takes over what is
missing.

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

The kallsyms axis applies inside regime 4 too: a kernel without BTF can still
have a full, a text-only or no symbol table. The no-BTF legs read whichever
table is there. Pakunoda measures a text-only table by its census (the number
of symbols and the number of data-type letters) and names that regime in its
decline messages.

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
lost the blob. Types must come from somewhere else. The no-BTF legs run in
this order and stop at the first that completes:

1. **vmcoreinfo types.** The note's `OFFSET()` and `SIZE()` lines give exact
   member offsets for this build, when they cover what Volatility reads.
2. **Layout recovery.** The image's own static instances and task ring pin the
   member offsets. The leg needs `init_task` named, by kallsyms or by the
   `__ksymtab` carve. It declines when an in-memory kernel config (IKCONFIG)
   states struct randomisation, for example
   [`RANDSTRUCT_FULL`](https://elixir.bootlin.com/linux/v6.12/source/security/Kconfig.hardening#L340),
   because the layout then differs per build. A config that does not mention
   randomisation is not taken as evidence either way.
3. **Donor.** A profile from a related build is borrowed, and kept only when a
   read of this image confirms it.
4. **Structural recovery** (`ws8_structural_recovery`), the last resort.

See [Layouts without BTF](../no-btf/index.md), the
[donor ladder](../no-btf/donor-ladder.md) and [Donors](../usage/donors.md).

## What Pakunoda uses in each regime

| Regime | Types from | Symbols from | KASLR slide from |
|---|---|---|---|
| 1. BTF + full kallsyms | BTF | kallsyms, aliases | kallsyms de-shift, else vmcoreinfo `KERNELOFFSET` |
| 2. `KALLSYMS_ALL=n` | BTF | text-only kallsyms, then `init_task` synthesis, pointer-following, `__ksymtab`, vmcoreinfo `SYMBOL()` | kallsyms de-shift (from `_stext`), else vmcoreinfo `KERNELOFFSET` |
| 3. `KALLSYMS=n` | BTF | `__ksymtab`, vmcoreinfo `SYMBOL()`, `init_task` synthesis, pointer-following | vmcoreinfo `KERNELOFFSET` only |
| 4. No BTF | vmcoreinfo `OFFSET()`/`SIZE()`, layout recovery, donor, structural recovery | whatever kallsyms state the kernel has, plus the carves | as in the matching kallsyms regime |

In every regime the banner is carved from `.rodata`, and every recovered fact
is either checked against the image or declined.
