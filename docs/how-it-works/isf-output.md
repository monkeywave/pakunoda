# ISF output

What the emitted Volatility 3 ISF contains, why each part is there, and how Volatility matches
it to a dump.

The [*Intermediate Symbol Format*](../reference/glossary.md#isf) (ISF) is the JSON profile Volatility 3 loads for a kernel. It
holds two things: the layout of the kernel's types, and the link-time address of its symbols.
Pakunoda emits ISF format `6.2.0`, and validates every profile against the JSON schema it vendors
at
[`src/pakunoda/vendor/isf_schema_6_2_0.json`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/vendor/isf_schema_6_2_0.json).

## The five sections

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    ISF[ISF JSON] --> M[metadata: format, producer, sources]
    ISF --> B[base_types: int, char, pointer, long ...]
    ISF --> U[user_types: structs and unions with field offsets]
    ISF --> E[enums: constants and their base type]
    ISF --> S[symbols: link-time address and type]
    S -->|type refers to| U
    U -->|fields refer to| B
    E -->|base refers to| B
```

The schema requires all five top-level keys, even when one is empty. `TypeStore.to_isf_dict`
writes them in a fixed order: `metadata`, `base_types`, `user_types`, `enums`, `symbols`.

A trimmed, illustrative profile for an x86_64 kernel looks like this:

```json
{
  "metadata": {
    "format": "6.2.0",
    "producer": {
      "name": "dwarf2json",
      "version": "0.9.0",
      "datetime": "2026-01-01T00:00:00Z",
      "pakunoda": {
        "name": "pakunoda",
        "version": "1.1.0",
        "profile_mode": "reconstructed",
        "kaslr_shift": "0x1e000000",
        "vol3_compat_tombstones": {"module_sect_attr": "no definition in this kernel's BTF; size-0 stand-in …"}
      }
    },
    "linux": {
      "symbols": [{"kind": "system-map", "name": "kallsyms"}],
      "types": [{"kind": "dwarf", "name": "vmlinux_btf"}]
    }
  },
  "base_types": {
    "char": {"kind": "char", "size": 1, "signed": true, "endian": "little"},
    "int": {"kind": "int", "size": 4, "signed": true, "endian": "little"},
    "long": {"kind": "int", "size": 8, "signed": true, "endian": "little"},
    "pointer": {"kind": "int", "size": 8, "signed": false, "endian": "little"}
  },
  "user_types": {
    "list_head": {
      "kind": "struct",
      "size": 16,
      "fields": {
        "next": {"offset": 0, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}},
        "prev": {"offset": 8, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}}
      }
    },
    "module_sect_attr": {"kind": "struct", "size": 0, "fields": {}}
  },
  "enums": {
    "mod_mem_type": {
      "base": "int",
      "size": 4,
      "constants": {"MOD_TEXT": 0, "MOD_DATA": 1, "MOD_RODATA": 2}
    }
  },
  "symbols": {
    "init_task": {
      "address": 18446744071608273216,
      "type": {"kind": "struct", "name": "task_struct"}
    },
    "linux_banner": {
      "address": 18446744071597273600,
      "type": {"kind": "array", "count": 0, "subtype": {"kind": "base", "name": "char"}},
      "constant_data": "TGludXggdmVyc2lvbiA2LjEyLjAtZXhhbXBsZSAoYnVpbGRlckBob3N0KSAoZ2NjIDE0LjIuMCkgIzEgU01QIFBSRUVNUFRfRFlOQU1JQwoA"
    }
  }
}
```

On disk Pakunoda writes the JSON with sorted keys. `pakunoda extract` writes
`<dump stem>_profile.isf.json` beside the dump. `-o` names another file, or a directory that
receives that file name.

## Details

The subsections below follow the chart, one section at a time. Typedef copies and the rules
that stand in for normalisation come after `user_types`. The last subsections cover the
`constant_data` field and schema validation. Each says what is written, the exact rule,
why, and which test pins it. Everything here describes `ISFGenerator`
([`generators/isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py)),
the one emitter both the [BTF](../reference/glossary.md#btf) leg and the dwarfdump [donor](../reference/glossary.md#donor) leg run
through. The [vmcoreinfo](../reference/glossary.md#vmcoreinfo)-types leg builds through the same `TypeStore` and
`required_base_types`.

### metadata: format, producer and provenance

**What is written.** `format` is
[`ISF_FORMAT_VERSION`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L356),
`6.2.0`; the schema accepts any `6.x.y`. `producer` comes from
[`producer_metadata`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L419):
`name` [`dwarf2json`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L369),
`version` [`0.9.0`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L375),
a UTC `datetime` ending in `Z`, and Pakunoda's own block under `producer.pakunoda`. The BTF
leg adds `metadata.linux` with `symbols: [{kind: system-map, name: kallsyms}]` and
`types: [{kind: dwarf, name: vmlinux_btf}]`
([`_btf_leg_metadata`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L319)).
The donor, vmcoreinfo-types and layout legs write their own `metadata.linux`, which names
their source in `name`.

**The rule.** The outer `name` and `version` are a compatibility identity, not a claim of
authorship. Some Volatility 3 plugins check them before they run.
`linux.malware.hidden_modules` raises unless a loaded table declares `dwarf2json` 0.8.0 or
later. `linux.kmsg` and `linux.dmesg` return nothing when a `dwarf2json` table declares version
0.4.1 or lower.

The schema closes `metadata` to new keys (`additionalProperties: false`) but
leaves `producer` open. So `producer.pakunoda` is the only place where a provenance block can
live and still validate. The `kind` of a `metadata.linux` entry must be `dwarf`, `symtab` or
`system-map`. [`stamp_reconstructed_provenance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/provenance.py#L224)
fills the block. For a donor,
[`stamp_selected_donor_provenance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/provenance.py#L152)
fills it:

| Key | When | Content |
|---|---|---|
| `name`, `version` | always | `pakunoda` and its version |
| `profile_mode` | always | `reconstructed` (built from the dump) or `selected` (a donor profile was chosen) |
| `kaslr_shift` | a [slide](../reference/glossary.md#slide) was adopted | the slide as a hex string ([KASLR](kaslr.md)) |
| `paging_levels` | the kernel stated its depth | `{"levels": 4 or 5, "source": ...}` ([page tables](page-tables.md)) |
| `taint_flags_count` | the profile has a `taint_flags` array | the measurement: `count` (0 when refused), `outcome`, `reason`, `count_max` and the read details |
| `synthetic_symbol_aliases` | non-empty | `{alias, source, address, justification}` per alias |
| `vol3_compat_tombstones` | non-empty | `{name: reason}` for each size-0 compatibility struct |
| `donor_profile` | `selected` mode | filename, SHA-256, kernel version, architecture, matched [banner](../reference/glossary.md#banner-linux-banner), selection tier, source URL, original producer |

A reconstructed profile always says `reconstructed`, so a missing mode never has to be read
as "written by an older Pakunoda". When the run adopted no slide, `kaslr_shift` is left out
rather than written as `0x0`. Pakunoda removes `taint_flags_count` and `paging_levels` when no
leg published them this run
([`_stamp_published_records`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/provenance.py#L250)).
So a donor that Pakunoda itself once emitted cannot carry its old run's paging depth into the
new profile.

**Why these values.** Version 0.9.0 is above both thresholds Volatility tests and parses
with its `int(x) for x in version.split(".")` split. The keys follow from the schema, not
from a choice.

**Pinned by.** [`test_isf_producer_vol3_compat.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_isf_producer_vol3_compat.py#L130),
[`TestReconstructedProvenanceCarriesTheSlide`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_kaslr_slide_reporting.py#L482)
and [`TestDonorOwnRecordsAreNotInherited`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_taint_flags_legs.py#L474).

### base_types: the required set, endianness and the `long` alias

**What is written.** Nineteen base types always, from
[`_REQUIRED_BASE_TYPE_SPEC`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L264):
`void`, `pointer`, the `char`, `short`, `int`, `long`, `long long` and `__int128` families,
`_Bool`, `ssizetype`, `float` and `double`. Then every named BTF `INT` and `FLOAT` not
already present. Each entry carries `kind`, `size`, `signed` and `endian`.

**The rule.** [`required_base_types`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L287)
sizes `pointer`, `long`, `long int`, `long unsigned int` and `ssizetype` to
`ArchDefinition.pointer_size`, so they are 8 bytes on x86_64 and arm64 and 4 on
[x86_32](../reference/glossary.md#x86-32).
Every `endian` is `arch.endianness`, never a literal. `long` is a signed, pointer-width
alias of `long int`. No Pakunoda emitter refers to it: an enum's base is one of the four names
under [enums](#enums).

**Why.** Without `pointer` Volatility's automagic cannot detect the architecture at all,
and `pakunoda validate` reports its absence as an error. A symbol typed
`long unsigned int` dangles unless that name is declared, so the set is emitted whether or
not BTF names it.

**Worked example.** On x86_64, `"pointer": {"kind": "int", "size": 8, "signed": false,
"endian": "little"}`; on x86_32 the same entry has `"size": 4`.

**Pinned by.** [`test_endianness_in_base_types`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L268)
and [`TestBaseTypes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_dwarfdump_isf.py#L575) (the required set,
4-byte `pointer` and `long` on x86_32, the `long` alias and the [byte order](../reference/glossary.md#byte-order)).

### user_types: definitions, FWD tombstones and compatibility stubs

**What is written.** Every BTF `STRUCT` and `UNION`, each with `kind`, `size` and `fields`
at byte offsets ([BTF](btf.md)). Without BTF, the recovery legs supply the layout
([Without BTF](../no-btf/index.md)). Anonymous members keep a synthetic name and are
marked `"anonymous": true`. Typedefs over aggregates are copied under the typedef name
([Typedef copies](#typedef-copies)).

**The rule.** Four cases produce or choose an entry:

1. **Several definitions of one name.** The better one wins by
   [`_definition_rank`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L146):
   more fields first, then larger size; a tie keeps the first.
2. **A named `FWD` that nothing defines** becomes a size-0 *tombstone*,
   `{"kind": "struct", "size": 0, "fields": {}}`, or `union` when the FWD's `kind_flag` is
   set ([`_emit_fwd_tombstones`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L568)).
   A tombstone ranks below any populated definition. A nameless FWD becomes `void`, because
   a reference with no definition would dangle.
3. **A Volatility gate name this kernel lacks.** `module_sect_attr` is copied from
   `module_sect_attrs` when only the newer name exists. If neither exists, as on a
   `CONFIG_KALLSYMS=n` kernel, a size-0 struct stands in and the reason is recorded under
   `vol3_compat_tombstones`
   ([`_emit_vol3_compat_tombstones`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L667)).
   Only names that one supported Volatility build demands and another treats as optional
   are stubbed, so `task_struct` is never faked.
4. **A `TYPEDEF` over a struct or union** gets a second entry under the typedef name, a copy
   of the aggregate's entry ([`_compute_typedef_aliases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L596),
   [`_emit_typedef_user_types`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L630)).
   It gets none when a struct, union, `FWD` or earlier typedef already owns that name.
   The pass also has a branch for a typedef over an enum. `generate` emits `enums` only after
   this pass, so that branch finds nothing and writes no copy. The next section works
   through `kernel_cap_t`.

**Why.** A missing field is a hard failure inside a Volatility plugin, while size only
strides arrays, so field count ranks first. A tombstone lets a pointer to an opaque type
resolve without inventing a layout. The layout [cross-check](../reference/glossary.md#cross-check) reads a tombstone
as "not described", never as a contradiction.

**Pinned by.** [`test_fwd_declaration_tombstone`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L553),
`test_fwd_not_emitted_if_definition_exists`,
[`test_tombstone_ranks_below_any_populated_definition`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L2011)
and [`test_isf_vol3_compat_tombstones.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_vol3_compat_tombstones.py#L55).

### Typedef copies: `kernel_cap_t` {#typedef-copies}

**What is read.** BTF `TYPEDEF` records and the type each resolves to through the qualifier
chain ([BTF kinds](btf.md#kinds)). The capability sets of a task are the clearest case,
because the kernel changed their shape in 6.3. Up to 6.2 the typedef names a named struct,
[`kernel_cap_struct`](https://elixir.bootlin.com/linux/v6.2/source/include/linux/capability.h#L24),
whose `cap` member is two 32-bit words. From 6.3 the typedef names an anonymous struct,
[`kernel_cap_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/capability.h#L24),
with one 64-bit `val`. Both are 8 bytes.

In both versions the five members of `struct cred`,
[`cred.cap_effective`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L124)
among them, are declared with the typedef
([`cred.cap_effective`](https://elixir.bootlin.com/linux/v6.2/source/include/linux/cred.h#L130)
at v6.2).

**The check.** The shape of the BTF decides; no kernel version is tested. A typedef whose
target resolves to a `STRUCT` or `UNION` gets a copy of that aggregate's entry under its own
name ([`_compute_typedef_aliases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L596)).
That needs two things: no struct, union, `FWD` or earlier typedef owns the name, and the
aggregate has an entry to copy. The descriptor of a member declared with such a typedef names
the typedef, not the struct
([`_typedef_descriptor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L947)).

The generator chases every other typedef through to its target, so `task_struct.pid` is plain
`int`. A typedef whose name a struct already owns is described by the aggregate it points to. Field
descriptors and the copies read one map, so a member never names a copy that was not emitted.

![kernel_cap_t before and from 6.3: the BTF graph from cred.cap_effective through the typedef to the struct, the two user_types entries each shape gives, and the member descriptor naming kernel_cap_t in both](../assets/diagrams/isf-output-typedef-copy.svg)

**Why.** The generator's docstring gives the reason: Volatility binds its extension classes by
ISF type name (`kernel_cap_t`, `cpumask_t`). dwarf2json emits both names too (`atomic` and
`atomic_t`). Because 6.3 changed the type, the Volatility contract for
`linux.capabilities.Capabilities` accepts either name, with either member: `kernel_cap_t` or `kernel_cap_struct`, holding
`val` or `cap` ([`vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L1476)).
The contract's own note records that it is looser than Volatility: each class demands its
own member, and `kernel_cap_t.get_capabilities` raises without `val`.

**Worked example.** Before 6.3 the profile holds `kernel_cap_struct` (size 8, field `cap`) and
a copy named `kernel_cap_t`, and `cred.cap_effective` is
`{"kind": "struct", "name": "kernel_cap_t"}`. From 6.3 it holds `unnamed_<hash>` (size 8, field
`val`) and the copy `kernel_cap_t`, and there is no `kernel_cap_struct`; the member
descriptor is the same.

!!! warning "The pre-6.3 shape is not pinned"
    No test builds a typedef over a *named* capability struct. The analogous shape is pinned
    with `spinlock_t` over `struct spinlock`. Note what follows from the code for a pre-6.3
    profile: `cred.cap_effective` names `kernel_cap_t`, and that copy carries `cap`, not `val`.
    The contract accepts that pairing, while its note says Volatility's `kernel_cap_t` class
    needs `val`
    ([`kernel_cap_t.get_capabilities`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/symbols/linux/extensions/__init__.py#L2367)).
    dwarf2json names the member the same way on a pre-6.3 kernel (`kernel_cap_t`, with `cap`).
    So this follows the reference generator rather than departing from it.

**Pinned by.** In [`test_isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py):
[`_typedef_showcase_table`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L165)
(the 6.3 `kernel_cap_t` shape, `spinlock_t`, scalar, union, enum, pointer, nested and `const`
typedefs),
[`test_typedef_over_anonymous_struct_emits_typedef_name`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L1820),
[`test_typedef_over_named_struct_prefers_the_typedef_name`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L1839),
[`test_typedef_colliding_with_a_struct_name_chases_through`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L1897)
and [`test_typedef_struct_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L1589).

### Types are not normalised {#types-are-not-normalised}

Pakunoda never rewrites a type into a canonical form. A struct's size and field offsets are
the ones its source states. Where two sources of one name could disagree, or a name is
missing, the generator applies a fixed rule instead:

| Situation | What the generator does | Where |
|---|---|---|
| Several definitions of one name | the higher [`_definition_rank`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L146) wins (field count, then size); an equal rank keeps the incumbent | [user_types](#user_types-definitions-fwd-tombstones-and-compatibility-stubs), rule 1 |
| A named `FWD` that nothing defines | a size-0 tombstone | rule 2 |
| An anonymous struct, union or enum | `unnamed_` plus the first 16 hex digits of a SHA-1 over its kind, size, members (name, type id, bit offset, bit size) and enumerators ([`_anon_type_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L930)). So one BTF table always gives the same shape the same name. The member type ids make the name differ between tables. | [BTF](btf.md#from-btf-types-to-isf-user-types) |
| A nameless member | `unnamed_field_<n>` with `"anonymous": true` | [BTF](btf.md#parsing-the-chosen-blob) |
| A Volatility gate name the kernel lacks | a copy from the newer name, or a size-0 stub recorded in `vol3_compat_tombstones` | rule 3 |
| A typedef over an aggregate | a second entry under the typedef name | [Typedef copies](#typedef-copies) |
| A bitfield over a type the ISF cannot wrap, which only an inferred type table produces | a plain field at its byte offset, without the bit length and bit position ([`_can_be_a_bitfield`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L417)) | – |

Apart from the bitfield case, each rule adds or picks an entry; none edits a layout. The same holds for addresses
([Address frames](address-frames.md#what-normalise-means)).

### enums

**What is written.** Every BTF `ENUM` and `ENUM64` with `size`, `base` and `constants`.

**The rule.** The base comes from the enum's sign bit (`kind_flag`):
`int` or `unsigned int` for `ENUM`, `long long int` or `long long unsigned int` for
`ENUM64` ([`_enum_base_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L399)).
All four names are in the required base types, so every enum base resolves.

**Pinned by.** [`TestEmitEnums`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L684) in
[`test_isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py). The enum cases in
[`test_isf_validator_backends.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_isf_validator_backends.py#L82)
check that the schema accepts an enum entry.

### symbols: link-time address and a type that resolves

**What is written.** One entry per name in the run's symbol table: `address`, in the
[link frame](../reference/glossary.md#link-frame), and `type`
([`_emit_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L786)).
The addresses are [de-shifted](../reference/glossary.md#de-shift) before they get here,
because Volatility expects link-time addresses ([Address frames](address-frames.md#details)).

![KASLR on x86_64: the ISF stores the link-time address; the running kernel uses it moved by the slide, and the image delta leads on to physical memory](../assets/diagrams/kaslr-slide.svg)

**The rule.** [`_symbol_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L832)
tries four sources in order. The first is the Volatility contract in
[`core/vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py),
asked with this dump's release and architecture
([`resolve_symbol_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L2225)).
Then come the `pkmap_count` rule (an array whose element count selects Volatility's 32-bit
paging layer), the BTF type of the variable, and `void`. A type is used only if every type it
names is defined in the same profile. So [`init_task`](../reference/glossary.md#init-task) is `struct task_struct`,
`linux_banner` is an array of `char`, and nothing points at a type the profile lacks.

Finally, when the profile proves its address, the generator adds one alias: `tk_core`, which
`linux.boottime` reads. From v6.17 the kernel defines
[`tk_core`](https://elixir.bootlin.com/linux/v6.17/source/kernel/time/timekeeping.c#L62) as a
macro, so no symbol table names it.

**Which symbols are synthesised.** Apart from the `synthetic_symbol_aliases` record, the ISF
itself does not say which addresses came from [kallsyms](../reference/glossary.md#kallsyms) and which Pakunoda
derived. A symbol
entry holds only `address`, `type` and `constant_data`; the schema allows only these and
`linkage_name`. The run's metadata records them
instead, in the `metadata` object of `pakunoda extract --json`
([synthesized symbols](../reference/glossary.md#synthesized-symbols)):

- `synthesized_symbols`, top level: every data symbol the symbol-synthesis tier recovered
  from memory content, recorded before the merge in which kallsyms wins
  ([`absorb_data_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L514)).
  Where both answer, only this record shows the recovered value.
- `layout_types.synthesised_symbols`: what the layout leg adopted on a text-only kallsyms
  table, each as `{address, evidence}`
  ([`_layout_leg_record`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L524)).
  These are `linux_banner` and the statics derived from `init_task` (`init_cred`,
  `init_files`, `init_mm`), each only when kallsyms left the name empty. `swapper_pg_dir`
  comes from the derived page-table root, only when the table names no page-table root at all.
- `vmcoreinfo_adopted`: names filled from the [vmcoreinfo](vmcoreinfo.md) note.
- `system_map_adopted`, `ksymtab_adopted`, `tracepoints_adopted` and `btf_percpu_adopted`:
  the names those tiers filled, under `symbols`.

**Pinned by.** [`test_isf_generator_symbol_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator_symbol_contract.py)
and, for the layout leg's record,
[`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L384).

### `linux_banner.constant_data`

**What is written.** The banner bytes the dump holds, base64-encoded, in one extra field of
the `linux_banner` symbol
([`_add_banner_constant_data`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L808)).
The kernel defines the string as `"Linux version " … UTS_VERSION "\n"`
([`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28)),
so in memory it ends in a newline and the C string's NUL.

**The rule.** [`encode_banner_constant_data`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L489)
strips trailing NUL and newline bytes, appends exactly
[`\n\0`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L486)
and encodes the result. Stripping first makes the encoding idempotent: a doubled suffix
would match nothing, silently. With no banner bytes the field is left out.

**Why.** This field is how Volatility picks the profile. Its Linux identifier decodes each
profile's `constant_data` and scans the image for those bytes. A profile without the field
never enters the banner index, so Volatility never selects it (see
[How Volatility matches a profile to a dump](#how-volatility-matches-a-profile-to-a-dump)).

**Worked example** (illustrative). The trimmed profile above carries a `constant_data`
that decodes to
`Linux version 6.12.0-example (builder@host) (gcc 14.2.0) #1 SMP PREEMPT_DYNAMIC\n\0`.
Encoding a copy read as `…DYNAMIC\n\0\0\0` gives the same value, because the trailing
NULs and newline are stripped before `\n\0` is appended once.

**Pinned by.** [`test_banner_constant_data`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L252),
`test_banner_without_bytes_no_constant_data`,
[`test_banner_constant_data_is_byte_identical_to_the_open_coded_encoder`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L827)
and [`TestEncodeBannerConstantData`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_constants.py#L529) (the stripping and the idempotence).

### Schema 6.2.0 validation

**What is read.** The finished ISF dict and the schema vendored at
[`vendor/isf_schema_6_2_0.json`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/vendor/isf_schema_6_2_0.json),
falling back to the copy inside an installed `volatility3`
([`_load_isf_schema`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_validator.py#L83)).

**The rule.** Every emitting leg checks its profile with
[`validate_isf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_validator.py#L318).
Schema conformance comes first. Then come the five top-level sections, the `pointer` base
type, the critical structs and symbols, and `task_struct`'s essential fields. It also checks
that every type descriptor resolves in the same profile. It checks the format version, the
legacy printk symbol group, the banner, a DTB symbol and the symbol-table invariants too.

[`_record_validation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/emit.py#L141) records the result for
every profile that a leg keeps. The schema runs through `fastjsonschema` when it
is installed and `jsonschema` otherwise; both reach the same verdict. A schema check that
cannot run is an error, never a pass. On the BTF, donor and WS8 legs the profile is still written
beside its validation errors, and the loadability verdict is judged from the result. The
vmcoreinfo-types and layout legs refuse a profile that fails instead
([What checks each section](#what-checks-each-section)).

**Why.** Volatility validates the same schema when it loads a profile, so a violation here
is a profile Volatility would refuse.

**Pinned by.** [`test_isf_validator_backends.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_isf_validator_backends.py#L250),
[`TestBackendAgreement`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_isf_validator_backends.py#L279)
and [`TestUnrunnableSchemaCheck`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_isf_validator_backends.py#L417).

## What checks each section {#what-checks-each-section}

Some checks *gate*: they refuse or drop something, so it never reaches the profile. Others
only *report*: they add a warning or a metadata record and change nothing. The
[cross-checks between sources](index.md#cross-checks) run before emission and are listed
there; this table lists, per ISF element, the checks that decide or describe it.

![A grid of ISF elements against checks: BTF parse integrity gates the types; validate_isf and loadability report on the BTF, donor and WS8 legs and gate on the vmcoreinfo-types and layout legs; the vmcoreinfo layout comparison reports on user_types; the unique-answer rule gates synthesized symbols; the Layout check gates all symbols; the symbol-table invariants report](../assets/diagrams/isf-output-checks.svg)

| Element | Check | Gates or reports |
|---|---|---|
| `base_types`, `user_types`, `enums` from BTF | Parse-time integrity, on a table of at least 50 types or 1 KiB ([`_check_integrity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L367)). The walk consumes the type section exactly, no type's name offset points past the strings, and at least 3 types are named. | Gates. A copy that fails is not parsed and never ranked ([BTF](btf.md#parsing-the-chosen-blob)). |
| Every element, BTF, donor and WS8 legs | [`validate_isf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_validator.py#L318) (schema, sections, `pointer`, critical names, `task_struct` fields, dangling type references, banner, DTB) and [`assess_vol3_loadability`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/emit.py#L54) (the document is valid and neither Volatility load gate is broken) | Reports. [`_accept_profile`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/emit.py#L307), or [`_accept_ws8_profile`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/ws8_leg.py#L90) on the WS8 leg, records both and publishes the profile anyway. An unloadable profile is still written, and `pakunoda extract` exits 3 ([`cli.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py#L356)). A donor has already passed the [donor gate](../no-btf/donor-ladder.md#the-gate), unless `--allow-unvalidated-profile` kept a donor that the probe contradicted. |
| Every element, vmcoreinfo-types and layout legs | The same two, plus the structural probe ([`probe_profile`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py#L246)) and, on the layout leg, the `linux.pslist.PsList` contract. A note that did not cross-validate against kallsyms is gated instead on a `swapper/0` and PID 0 read at the note's own offsets. Its probe is only recorded ([`_try_vmcoreinfo_types_blind`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo_leg.py#L97)). | Gates. [`_accept_synthesized_profile`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/emit.py#L211) returns the reason, and the leg [declines](../reference/glossary.md#decline-refusal) with no profile. |
| `user_types` | The note's `OFFSET()` and `SIZE()` lines against the emitted types ([`_report_vmcoreinfo_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L119)) | Reports: warnings and `metadata.vmcoreinfo_layout`. It runs after the loadability judgement and cannot withdraw a profile. It is skipped for types built from the note itself. |
| Symbols a recovery synthesized | One surviving candidate; where two independent routes both answer, they agree | Gates. Otherwise the recovery [withholds](../reference/glossary.md#withheld) the symbol and records the reason ([refusals](../no-kallsyms/index.md#a-unique-answer-or-a-refusal)). |
| Every symbol | The [Layout check](index.md#layout-check) against the symbol's address class ([`_check_and_omit_layout_anomalies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L350)) | Gates. A convicted symbol is dropped, with a warning. A symbol with no recorded class is judged as a kernel-image address. |
| Every symbol | [`SYMBOL_TABLE_INVARIANTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/symbol_invariants.py#L913): `ksymtab-stride`, `ksymtab-bounds`, `ksymtab-slots`, `kernel-text-order`, run inside `validate_isf` | Reports: one warning per violated result. `ksymtab-stride` judges each ksymtab table separately. |
| A symbol's `type` on the BTF leg and in a `register-donor` build | [`_symbol_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L832) uses a type only if every type it names is defined | Neither: the next source is tried, then `void`. The symbol stays. |
| `linux_banner.constant_data` | Encoded with exactly one `\n\0`; the donor leg encodes the raw banner bytes without adding it. `validate_isf` warns when it is missing or does not decode | The `LinuxStacker` load gate needs it. Reports on the BTF, donor and WS8 legs: without it the profile is written and `pakunoda extract` exits 3. Gates on the vmcoreinfo-types and layout legs, which decline. |

**Pinned by.** [`test_a_refusing_probe_declines_and_leaves_no_profile`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L841),
[`test_a_contradiction_does_not_withdraw_the_profile`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_vmcoreinfo.py#L694),
[`test_a_classified_violation_is_dropped`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_symbol_invariants.py#L606)
and [`test_quiet_unusable_run_still_exits_nonzero`](https://github.com/monkeywave/pakunoda/blob/main/tests/integration/test_cli.py#L721).

### What "ambiguous" means {#what-ambiguous-means}

In the code, *ambiguous* is not a score. It is a named refusal: more than one candidate
survived, or two independent readings disagree, so the step publishes nothing. The recovery
and synthesis modules name these refusals by convention: `*_AMBIGUOUS_WARNING` (for example
`MODULE_LIST_AMBIGUOUS_WARNING`, `PROG_IDR_AMBIGUOUS_WARNING`), `*_NOT_UNIQUE_WARNING`
(`ETEXT_NOT_UNIQUE_WARNING`), `*_ROUTES_DISAGREE_*` (`MOD_TREE_ROUTES_DISAGREE_WARNING`,
`IDT_ROUTES_DISAGREE_SILENCE`), `CORROBORATION_DISAGREEMENT_WARNING` and
`DUPLICATE_CHILD_REFUSAL`.

Symbol synthesis files a refusal through
[`_RefusalReporter.refuse`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/reporting.py#L49)
into `metadata["symbol_refusals"]`. The refusal becomes a warning only when the run needed the
symbol ([Refusals are recorded](../no-kallsyms/index.md#refusals-are-recorded)). Other steps keep
their own record: the no-BTF `modules` sweep writes `metadata["modules_symbol"]`, and the
`_etext` tier writes `metadata["etext_tier"]`. Two refusals concern no symbol at all. When two
kernel identities are carved equally often, `TIED_VOTE_ABSTENTION` records the abstention of an
architecture claim
([`utsname.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/utsname.py#L111)).
The layout leg's `POPULATION_AMBIGUOUS_WARNING` withholds the members of one population rule,
such as `pid` and `tgid`.

Some steps choose one candidate where several remain, and do not refuse:

| Step | What it picks | Explained in |
|---|---|---|
| `init_task` candidates that no anchor settles | the lowest physical address, among the candidates in the anchor window when several sit there, with a *"Multiple init_task candidates detected"* warning | [init_task](init-task.md#choosing-among-several-candidates) |
| The heuristic `init_task` base | the first base reaching the top score | [init_task](init-task.md#base-from-self-pointers) |
| The image-delta vote | on a tie, the delta seen first, which is the lowest-address pair | [init_task](init-task.md#voting-the-image-delta) |
| BTF copies | most named structs and unions; then, on a dump with two or more releases, nearest a running banner; then the scanner's confidence order | [BTF](btf.md#ranking-the-copies) |
| Banner copies | the best-ranked copy, switched for a closer one when it lies far from every anchor | [Linux banner](banner.md#match-and-rank), [anchor proximity](banner.md#anchor-proximity) |
| The last donor rung | the smallest version distance | [Donor ladder](../no-btf/donor-ladder.md#rung-closest-version) |
| Candidate loops | the first that passes: `__kcrctab` carves over candidate deltas, page-table anchors in order | [`_carve_kcrctab_over_deltas`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L127), [`_build_verified_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L209) |

## How Volatility matches a profile to a dump

```mermaid
sequenceDiagram
    participant V as Volatility 3
    participant C as symbol cache
    participant D as memory image
    V->>C: read linux_banner constant_data of every ISF
    V->>D: scan the image for each banner string
    D-->>V: a banner matches
    V->>V: load that ISF as the symbol table
    V->>D: stack layers, translate with the profile's symbols
```

Pakunoda's docstrings and tests record the mechanism
([`_decode_constant_data`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_validator.py#L1132)). Volatility's Linux identifier base64-decodes each
profile's `constant_data` and uses it as a needle against the image. A profile whose
`constant_data` is absent, empty or undecodable never enters the identifier dictionary, so it
can never be selected for any image. The aarch64
fork of Volatility goes further and checks that the banner sits byte-exactly at the
`linux_banner` address. Upstream Volatility 3, used on x86_64, has no equivalent check. Volatility also strips the
trailing `\x00\n` from remote identifiers before it compares them.

!!! tip "Let the automagic do it"
    Matching needs the profile on Volatility's symbol path before the layer stackers run.
    Pakunoda's `PakunodaAutomagic` acts when a plugin's symbol table is still empty and
    Volatility has no profile for the image's banner. It then writes the ISF there and
    re-indexes the identifier cache.
    It writes only a profile that Volatility can load. See
    [Volatility plugin](../usage/volatility-plugin.md).

## Checking a profile: `pakunoda validate`

[`pakunoda validate`](../usage/cli-reference.md#pakunoda-validate) checks an ISF file without the
dump. The file is plain JSON, or JSON compressed with xz, gzip or bzip2; the magic bytes
decide, not the suffix. It runs the 6.2.0 schema,
then Pakunoda's own structure checks, then a Volatility loadability assessment.

| Check | Outcome when it fails |
|---|---|
| schema conformance | error |
| a top-level section is missing | error |
| no `pointer` base type | error |
| `linux_banner` address is zero or invalid | error |
| a type reference resolves to no definition | error for a symbol type Pakunoda wrote; warning for a field type or a donor's own symbol type |
| `format` does not start with `6.` | error from the schema, plus a warning |
| critical structs or symbols missing | warning |
| `task_struct` fields missing | warning |
| `linux_banner` `constant_data` missing or undecodable | warning |
| no page-table root (DTB) symbol | warning |
| a partial legacy printk symbol group | warning |
| a symbol-table invariant is violated | warning |

A warning can also make the profile unloadable, when a Volatility load gate needs the missing
item. Examples are `init_mm`, a DTB symbol, `task_struct.comm` and `constant_data`. `validate`
then exits 3.

```console
$ pakunoda validate profile.isf.json --json
```

The JSON payload carries `valid`, `loadable`, `unloadable_reason`, `errors`, `warnings` and
`plugin_readiness`. The exit status is 2 for an invalid profile and 3 for a profile Volatility
cannot load. It is 1 for warnings under `--strict`, and 5 when the file is not an ISF at all.
`-v` names every missing item behind each plugin verdict.

## Related pages

- [Banner](banner.md): how the banner is found in the dump.
- [KASLR](kaslr.md): why symbol addresses are in the link-time frame.
- [CLI reference](../usage/cli-reference.md)
