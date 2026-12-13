# Kernel regimes

The kernel configuration determines how much type and symbol information a memory image can
provide. Two choices are particularly relevant. Does the kernel contain
[BTF](../reference/glossary.md#btf), and which symbols does
[kallsyms](../reference/glossary.md#kallsyms) retain? We distinguish four
[regimes](../reference/glossary.md#regime) based on these choices and describe how Pakunoda
recovers the missing information in each case.

## The deciding options

| Option | Defined in | What it controls |
|---|---|---|
| [`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v6.12/source/lib/Kconfig.debug#L377) | `lib/Kconfig.debug` | Embed the deduplicated type graph in `.BTF`. This requires `pahole` at build time. |
| [`KALLSYMS`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1810) | `init/Kconfig` | Build the kernel's symbol table. The default is `y`. Only an `EXPERT` configuration can disable it. |
| [`KALLSYMS_ALL`](https://elixir.bootlin.com/linux/v6.12/source/init/Kconfig#L1831) | `init/Kconfig` | Include data symbols in addition to text symbols. This option is disabled by default. The kernel help states "Say N unless you really need all symbols, or kernel live patching." |

During the build, [`KALLSYMS_ALL`](../reference/glossary.md#kallsyms-all) controls which symbols
enter the table. If
[`CONFIG_KALLSYMS_ALL`](https://elixir.bootlin.com/linux/v6.12/source/scripts/link-vmlinux.sh#L139)
is set, `scripts/link-vmlinux.sh` passes `--all-symbols` to `scripts/kallsyms`. Without this
flag, [`symbol_valid`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L204)
excludes symbols outside the text and init-text sections.

As of v6.10, the filter makes an exception for section markers beginning with
[`__start_`](https://elixir.bootlin.com/linux/v6.12/source/scripts/kallsyms.c#L215) or
`__stop_`. Through v6.9, it also removed these markers (see
[`symbol_valid`](https://elixir.bootlin.com/linux/v6.9/source/scripts/kallsyms.c#L207)).
Consequently, a `KALLSYMS_ALL=n` table lists functions but omits
[`init_task`](../reference/glossary.md#init-task), `init_mm` and `linux_banner`.

Since v6.0, `KALLSYMS=n` also affects the [vmcoreinfo](../reference/glossary.md#vmcoreinfo)
note. In `kernel/vmcore_info.c`,
[`CONFIG_KALLSYMS`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L214)
controls whether the note contains `SYMBOL()` entries for the kallsyms tables. The note always
includes [`_stext`](https://elixir.bootlin.com/linux/v6.12/source/kernel/vmcore_info.c#L148).
Earlier kernels contained no kallsyms entries in the note. Version 6.0 introduced them in
`kernel/crash_core.c` (see
[`kallsyms_names`](https://elixir.bootlin.com/linux/v6.0/source/kernel/crash_core.c#L496)).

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

The diagram summarises the four cases. Pakunoda never computes an overall regime. It first
determines whether it can find and parse a vmlinux BTF blob. Each subsequent stage checks for
the names it needs. The table in [How it works](index.md#the-central-idea) links the findings to
the corresponding recovery steps.

Even in regime 4, the kernel can have a full kallsyms table, a text-only table or no usable
table. The no-BTF steps use whatever symbols the image provides. Pakunoda classifies the table
only to explain a [decline](../reference/glossary.md#decline-refusal).

If layout recovery cannot find `init_task`,
[`_kallsyms_regime`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L79)
determines what fraction of the decoded symbols have data-type letters. If the proportion is
below [1 %](../reference/thresholds.md#text-only-data-share), the refusal message describes the
table as text-only. See [kallsyms](kallsyms.md#measuring-the-regime).

## Regime 1: BTF and full kallsyms

In this case, BTF describes the types, kallsyms supplies the symbols and `.rodata` contains the
[banner](../reference/glossary.md#banner-linux-banner). The option
[`DEBUG_INFO_BTF`](https://elixir.bootlin.com/linux/v5.2/source/lib/Kconfig.debug#L223) first
appeared in v5.2. Earlier kernels can include BTF if the vendor backported the option. In our
ground-truth corpus, we found BTF in every x86-64 kernel from 5.4 onwards and in a RHEL 8 kernel
based on 4.18 (see `btf_section_size` in `docs/_tools/measurements.json`).

Even a full table omits some names. On x86-64, for example, the preprocessor replaces
`swapper_pg_dir` with
[`init_top_pgt`](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/include/asm/pgtable_64.h#L29)
(or
[`init_level4_pgt`](https://elixir.bootlin.com/linux/v4.12/source/arch/x86/include/asm/pgtable_64.h#L25)
before v4.13). Since kallsyms contains no separate entry for `swapper_pg_dir`, Pakunoda supplies
the alias.

## Regime 2: `KALLSYMS_ALL=n`

A text-only table omits several data symbols that Volatility requires, including `init_task`,
`init_mm`, `init_files`, `linux_banner` and the page-table root.

The vmcoreinfo note and the export table [`__ksymtab`](../reference/glossary.md#ksymtab) supply
some of these symbols. Next, Pakunoda can locate `init_task` by the signature of the idle task
and follow its pointers to other kernel objects. The physical address of the banner and the
[image delta](../reference/glossary.md#image-delta) determine its virtual address. See
[Symbols without kallsyms](../no-kallsyms/index.md) and [init_task](init-task.md).

## Regime 3: `KALLSYMS=n`

The kernel contains no kallsyms table, and the vmcoreinfo note has no entries for it. Exported
symbols can still be present because `EXPORT_SYMBOL` depends on
[`MODULES`](https://elixir.bootlin.com/linux/v6.12/source/kernel/module/Kconfig#L2). One example
is [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L223).

Without kallsyms, the only source of the [slide](../reference/glossary.md#slide) in this regime
is `KERNELOFFSET` in the vmcoreinfo note. If no accepted note supplies this field, Pakunoda
publishes no slide.

A [hardware anchor](../reference/glossary.md#hardware-anchor) can help locate kernel text. The
x86-64 IDT gives only an upper bound on the slide. Pakunoda uses its text base to restrict the
search for `init_task`. On AArch64, the exception vectors locate text in physical memory only.
Neither source measures the slide.

Pakunoda then recovers the missing data symbols as in regime 2. See
[KASLR](kaslr.md#measuring-the-slide) and [vmcoreinfo](vmcoreinfo.md).

## Regime 4: no BTF

The kernel may predate BTF, the build may omit `DEBUG_INFO_BTF` or the capture may have lost the
blob. Pakunoda must then recover the types from other sources. The order depends on whether the
scanner found any BTF candidates. In both cases, Pakunoda stops trying alternatives as soon as
one method succeeds.

![Without a BTF blob, Pakunoda scans kallsyms, checks the hardware anchor and note, carves the tables and tries vmcoreinfo types, layout recovery, a donor and WS8. If the scanner finds blobs but none parses, Mode C and WS8 precede the same preparation and the first three recovery steps. Mode C and WS8 require --research. Both sequences end in an error if no step succeeds.](../assets/diagrams/regimes-no-btf-orders.svg)

**If the scanner finds no BTF blob**, Pakunoda scans kallsyms, checks the hardware anchor and
the vmcoreinfo note and carves the kernel tables
([`_run_no_btf_legs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L37)).
It then tries the following methods in order.

1. **vmcoreinfo types.** If the note describes the members that Volatility reads, its `OFFSET()`
   and `SIZE()` entries supply the exact offsets and sizes for this build.
2. **Layout recovery.** Pakunoda uses static instances and the
   [task ring](../reference/glossary.md#task-ring) to identify member offsets. The merged table
   must already contain `init_task`, e.g. from kallsyms or the `__ksymtab` carve. If the kernel
   configuration in memory (IKCONFIG) indicates structure randomisation
   ([RANDSTRUCT](../reference/glossary.md#randstruct)), e.g.
   [`RANDSTRUCT_FULL`](https://elixir.bootlin.com/linux/v6.12/source/security/Kconfig.hardening#L340),
   this method declines because the layout can differ for each build
   ([`_randstruct_enabled`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L52)).

    This check can use only a configuration that the
    [architecture escalation tier](architecture.md#the-escalation-tier) has already read. If the
    configuration omits randomisation, its status remains unknown. During recovery, the
    [order witness](../reference/glossary.md#order-witness) compares the identified
    `task_struct` members with their declaration order. If the offsets violate this order,
    Pakunoda withholds every claim that depends on it
    ([`order.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/order.py#L1)).

3. **Donor.** Pakunoda can obtain the layouts from a [donor](../reference/glossary.md#donor),
   i.e. a profile for a related build. By default, it accepts the profile only after checking it
   against the dump.
4. **Structural recovery.** As a last step, `ws8_structural_recovery` attempts to reconstruct
   the types. It runs only with `--research`
   ([`_try_ws8_recovery`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/ws8_leg.py#L48)).

**If the scanner finds BTF blobs but none parses**,
[`_types_without_parsed_btf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline.py#L651)
uses a different sequence.

1. **Mode C.** With `--research`, Pakunoda first attempts structural analysis. If Mode C
   supplies a type table, the pipeline continues along the BTF path with this table.
2. **Structural recovery.** Since this branch precedes the kallsyms stage,
   `ws8_structural_recovery` performs its own kallsyms scan. This method also requires
   `--research`.
3. **The no-BTF steps.** Pakunoda follows the first sequence but skips the second attempt at
   structural recovery
   ([`_no_btf_donor_or_ws8`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L208)).
   If no method succeeds, the run ends with the error *"All BTF candidates failed to parse and
   recovery failed"*.

See [Layouts without BTF](../no-btf/index.md), the
[donor ladder](../no-btf/donor-ladder.md) and [Donors](../usage/donors.md).

## What Pakunoda uses in each regime

| Regime | Types from | Symbols from | KASLR slide from |
|---|---|---|---|
| 1. BTF + full kallsyms | BTF | kallsyms, aliases | kallsyms [de-shift](../reference/glossary.md#de-shift), else vmcoreinfo `KERNELOFFSET` |
| 2. `KALLSYMS_ALL=n` | BTF | text-only kallsyms, then vmcoreinfo `SYMBOL()`, `__ksymtab`, `init_task` synthesis, pointer-following | kallsyms de-shift (from `_stext`), else vmcoreinfo `KERNELOFFSET` |
| 3. `KALLSYMS=n` | BTF | vmcoreinfo `SYMBOL()`, `__ksymtab`, `init_task` synthesis, pointer-following | vmcoreinfo `KERNELOFFSET` only |
| 4. No BTF | vmcoreinfo `OFFSET()` and `SIZE()`, layout recovery, a donor or structural recovery (only with `--research`) | Available kallsyms entries, vmcoreinfo `SYMBOL()` values, carved tables and symbols derived during type recovery | The same sources as for the corresponding kallsyms regime. If no slide is available, the donor step can measure one using two self-referencing static objects, `init_files` and `init_mm` ([`_adopt_derivation_slide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_selector.py#L1183)). |

In all four regimes, Pakunoda locates the banner in `.rodata`. By default, each recovery method
verifies its result against the image or declines.
