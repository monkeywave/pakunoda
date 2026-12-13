# ISF output

Which information does Volatility 3 need to interpret a memory dump, and how does it select the
corresponding profile?

Volatility 3 uses the [*Intermediate Symbol Format*](../reference/glossary.md#isf) (ISF) to
describe a kernel in a JSON profile. The profile specifies the layouts of the kernel types and
the link-time addresses of its symbols. Pakunoda writes version `6.2.0` of the format and
validates each profile against the JSON schema in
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

The schema requires all five keys at the top level, even for empty sections. In memory,
`TypeStore.to_isf_dict` creates them in the order `metadata`, `base_types`, `user_types`,
`enums` and `symbols`.

The following example illustrates part of an x86_64 profile.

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

Pakunoda sorts the JSON keys before writing the file. By default, `pakunoda extract` saves
`<dump stem>_profile.isf.json` in the directory that contains the dump. Use `-o` to specify a
different file or a directory in which to save the file under its default name.

## Details

Each section below describes the rules for one part of the ISF and the tests that verify them.
For `user_types`, we also discuss typedefs and conflicting definitions. The last two steps cover
`constant_data` and schema validation.

Both the [BTF](../reference/glossary.md#btf) leg and the dwarfdump
[donor](../reference/glossary.md#donor) leg use `ISFGenerator`
([`generators/isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py)).
When Pakunoda derives the types from [vmcoreinfo](../reference/glossary.md#vmcoreinfo), it uses
the same `TypeStore` and `required_base_types`.

### metadata: format, producer and provenance

**What is written.** For a newly generated profile, Pakunoda sets `format` to `6.2.0`
([`ISF_FORMAT_VERSION`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L356)).
The schema accepts versions of the form `6.x.y`. The function
[`producer_metadata`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L419)
supplies the `producer` entry. It sets `name` to
[`dwarf2json`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L369)
and `version` to
[`0.9.0`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L375),
records a UTC `datetime` ending in `Z` and adds Pakunoda's own information under
`producer.pakunoda`.

For BTF, `metadata.linux` contains `symbols: [{kind: system-map, name: kallsyms}]` and
`types: [{kind: dwarf, name: vmlinux_btf}]`
([`_btf_leg_metadata`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L319)).
For a donor build from dwarfdump, the vmcoreinfo-types leg and the layout leg, the `name` field
in `metadata.linux` identifies the respective source. When Pakunoda selects an existing donor,
it retains a usable outer producer entry.

**The rule.** Several Volatility 3 plugins check the outer `name` and `version` before they run.
These values indicate compatibility. Pakunoda identifies itself within `producer.pakunoda`. The
plugin `linux.malware.hidden_modules` raises an exception unless a loaded table declares
`dwarf2json` 0.8.0 or later. For a `dwarf2json` table with version 0.4.1 or earlier,
`linux.kmsg` and `linux.dmesg` return no results.

The schema forbids additional keys in `metadata` (`additionalProperties: false`) but permits
them in `producer`. Pakunoda can therefore record the origin of a profile under
`producer.pakunoda`. In `metadata.linux`, the only permitted values of `kind` are `dwarf`,
`symtab` and `system-map`. For a reconstructed profile,
[`stamp_reconstructed_provenance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/provenance.py#L224)
records the following information. For a selected donor,
[`stamp_selected_donor_provenance`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/provenance.py#L152)
performs this step.

| Key | When | Content |
|---|---|---|
| `name`, `version` | always | `pakunoda` and its version |
| `profile_mode` | always | `reconstructed` (built from the dump) or `selected` (a donor profile was chosen) |
| `kaslr_shift` | a [slide](../reference/glossary.md#slide) was adopted | the slide as a hex string ([KASLR](kaslr.md)) |
| `paging_levels` | the kernel stated its depth | `{"levels": 4 or 5, "source": ...}` ([page tables](page-tables.md)) |
| `taint_flags_count` | the profile has a `taint_flags` array | `count` (0 on refusal), `outcome`, `reason`, `count_max` and details of the read |
| `synthetic_symbol_aliases` | non-empty | `{alias, source, address, justification}` per alias |
| `vol3_compat_tombstones` | non-empty | `{name: reason}` for each size-0 compatibility struct |
| `donor_profile` | `selected` mode | filename, SHA-256, kernel version, architecture, matched [banner](../reference/glossary.md#banner-linux-banner), selection tier, source URL, original producer |

Pakunoda explicitly sets the mode of every reconstructed profile to `reconstructed`. Readers
therefore need no assumption about older versions to interpret this mode. If the run did not
adopt a slide, the profile omits `kaslr_shift`. A value of `0x0` would indicate a zero slide.

A donor profile can itself originate from an earlier Pakunoda run. To prevent its paging depth
or array measurement from carrying over,
[`_stamp_published_records`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/provenance.py#L250)
removes `paging_levels` and `taint_flags_count` when the current run supplies no corresponding
record.

**Why these values.** Version 0.9.0 exceeds both plugin thresholds. Volatility can parse each of
its components with `int(x) for x in version.split(".")`. The schema determines which keys
Pakunoda can use.

**Pinned by.** [`test_isf_producer_vol3_compat.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_isf_producer_vol3_compat.py#L130),
[`TestReconstructedProvenanceCarriesTheSlide`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_kaslr_slide_reporting.py#L482)
and [`TestDonorOwnRecordsAreNotInherited`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_taint_flags_legs.py#L474).

### base_types: the required set, endianness and the `long` alias

**What is written.** The generator always includes the 19 base types in
[`_REQUIRED_BASE_TYPE_SPEC`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L264).
These cover `void`, `pointer`, the `char`, `short`, `int`, `long`, `long long` and `__int128`
families, `_Bool`, `ssizetype`, `float` and `double`. It then adds each named BTF `INT` and
`FLOAT` that is still missing. Each definition specifies `kind`, `size`, `signed` and `endian`.

**The rule.** For `pointer`, `long`, `long int`, `long unsigned int` and `ssizetype`,
[`required_base_types`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L287)
uses `ArchDefinition.pointer_size`. These types occupy 8 bytes on x86_64 and arm64 and 4 bytes
on [x86_32](../reference/glossary.md#x86-32). The architecture also supplies the byte order for
each `endian` field through `arch.endianness`.

The alias `long` denotes the signed, pointer-sized type `long int`. Pakunoda declares this alias
without referring to it in the emitted descriptors. In particular, each enum uses one of the
four base names listed under [enums](#enums).

**Why.** Volatility's automagic needs `pointer` to detect the architecture. If the definition is
missing, `pakunoda validate` reports an error. Similarly, a symbol with type `long unsigned int`
requires a definition under that name. Pakunoda therefore includes the required set even when
BTF omits these names.

**Worked example.** An x86_64 profile contains
`"pointer": {"kind": "int", "size": 8, "signed": false, "endian": "little"}`. On x86_32, the
same entry specifies `"size": 4`.

**Pinned by.** [`test_endianness_in_base_types`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L268)
and [`TestBaseTypes`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_dwarfdump_isf.py#L575) (the required set,
4-byte `pointer` and `long` on x86_32, the `long` alias and the [byte order](../reference/glossary.md#byte-order)).

### user_types: definitions, FWD tombstones and compatibility stubs

**What is written.** For each BTF `STRUCT` and `UNION`, the generator records `kind`, `size` and
the byte offsets of the `fields` (see [BTF](btf.md)). If BTF is absent, the recovery legs supply
the layout ([Without BTF](../no-btf/index.md)). Anonymous members receive a generated name and
the marker `"anonymous": true`. A typedef can also give an aggregate a second name
([Typedef copies](#typedef-copies)).

**The rule.** The generator distinguishes four cases.

1. **Several definitions of one name.** The function
   [`_definition_rank`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L146)
   gives precedence to the definition with the most fields. If the counts match, the generator
   chooses the larger definition. An exact tie leaves the first definition in place.
2. **A named `FWD` without a definition.** The generator adds a *tombstone*, i.e. a zero-sized
   entry of the form `{"kind": "struct", "size": 0, "fields": {}}`. If the `FWD` sets
   `kind_flag`, the entry describes a `union`
   ([`_emit_fwd_tombstones`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L568)).
   Any populated definition takes precedence. For a nameless FWD, the generator uses `void` to
   avoid an unresolved reference.
3. **A name that Volatility requires but the kernel lacks.** If the kernel supplies only the
   newer name `module_sect_attrs`, Pakunoda copies the definition to `module_sect_attr`. When
   both are absent, e.g. on a kernel with `CONFIG_KALLSYMS=n`,
   [`_emit_vol3_compat_tombstones`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L667)
   adds a zero-sized structure and records the reason under `vol3_compat_tombstones`. This rule
   applies only to names that one supported Volatility build requires and another makes
   optional. It cannot supply a missing `task_struct`.
4. **A `TYPEDEF` for a structure or union.** The generator copies the definition under the
   typedef name unless a structure, union, `FWD` or earlier typedef already uses that name
   ([`_compute_typedef_aliases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L596),
   [`_emit_typedef_user_types`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L630)).
   The same pass contains code to copy an enum. However, `generate` populates `enums` only after
   this pass, so there is no enum to copy at this point. The following example illustrates the
   rule for `kernel_cap_t`.

**Why.** A Volatility plugin can fail when a required field is missing. The size determines the
distance between successive array elements. This explains why the generator considers the field
count first. A tombstone lets Volatility resolve a pointer to an opaque type without assuming a
layout. The layout [cross-check](../reference/glossary.md#cross-check) treats this type as "not
described".

**Pinned by.** [`test_fwd_declaration_tombstone`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L553),
`test_fwd_not_emitted_if_definition_exists`,
[`test_tombstone_ranks_below_any_populated_definition`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L2011)
and [`test_isf_vol3_compat_tombstones.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_vol3_compat_tombstones.py#L55).

### Typedef copies: `kernel_cap_t` {#typedef-copies}

**What is read.** Pakunoda reads the BTF `TYPEDEF` records and follows the type qualifiers to
the underlying type (see [BTF kinds](btf.md#kinds)). The capability sets of a task illustrate
why this distinction matters. Through v6.2, the typedef referred to
[`kernel_cap_struct`](https://elixir.bootlin.com/linux/v6.2/source/include/linux/capability.h#L24),
a named structure whose `cap` member comprised two 32-bit words. Since v6.3,
[`kernel_cap_t`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/capability.h#L24)
has referred to an anonymous structure with a single 64-bit member, `val`. Both structures
occupy 8 bytes.

In both versions, `struct cred` uses the typedef for all five capability sets, including
[`cred.cap_effective`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/cred.h#L124)
(compare
[`cred.cap_effective`](https://elixir.bootlin.com/linux/v6.2/source/include/linux/cred.h#L130)
in v6.2).

**The check.** The BTF records determine the result independently of the kernel version. If a
typedef resolves to a `STRUCT` or `UNION`,
[`_compute_typedef_aliases`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L596)
checks whether the aggregate has an entry and whether the typedef name is available. A
structure, union, `FWD` or earlier typedef can already occupy that name. When both checks pass,
the generator copies the entry under the typedef name. A member declared with this typedef then
refers to the copy
([`_typedef_descriptor`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L947)).

In all other cases, the generator follows the typedef to its target. For example,
`task_struct.pid` resolves to `int`. If a structure already uses the typedef name, the member
descriptor refers to the underlying aggregate. The descriptors and copies use the same mapping,
which prevents references to missing copies.

![kernel_cap_t before and from 6.3: the BTF graph from cred.cap_effective through the typedef to the struct, the two user_types entries each shape gives, and the member descriptor naming kernel_cap_t in both](../assets/diagrams/isf-output-typedef-copy.svg)

**Why.** Volatility associates an extension class with its ISF type name, e.g. `kernel_cap_t` or
`cpumask_t`. As the generator's docstring explains, dwarf2json also emits both names for an
aggregate and its typedef, e.g. `atomic` and `atomic_t`.

To cover the change in v6.3, the contract for `linux.capabilities.Capabilities` accepts
`kernel_cap_t` or `kernel_cap_struct` with either `val` or `cap`
([`vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L1476)).
Volatility imposes a stricter condition. Each class requires its own member, and
`kernel_cap_t.get_capabilities` raises an exception if `val` is absent.

**Worked example.** Before v6.3, the profile contains `kernel_cap_struct` (size 8, member `cap`)
and a copy named `kernel_cap_t`. The descriptor for `cred.cap_effective` is
`{"kind": "struct", "name": "kernel_cap_t"}`. From v6.3 onwards, the original entry is
`unnamed_<hash>` (size 8, member `val`). The copy retains the name `kernel_cap_t`, and the same
descriptor applies even though `kernel_cap_struct` is absent.

!!! warning "The pre-6.3 shape is not pinned"
    No test constructs a typedef for a *named* capability structure. The tests cover the
    analogous case of `spinlock_t` for `struct spinlock`. For a pre-6.3 profile, the code
    implies that `cred.cap_effective` refers to `kernel_cap_t` and that the copy contains `cap`.
    The contract accepts this combination, although Volatility's `kernel_cap_t` class requires
    `val`
    ([`kernel_cap_t.get_capabilities`](https://github.com/volatilityfoundation/volatility3/blob/v2.28.0/volatility3/framework/symbols/linux/extensions/__init__.py#L2367)).
    The reference generator dwarf2json also uses `kernel_cap_t` with `cap` on these kernels.

**Pinned by.** In
[`test_isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py),
[`_typedef_showcase_table`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L165)
covers the v6.3 layout of `kernel_cap_t`, `spinlock_t` and typedefs for scalars, unions, enums,
pointers, nested types and `const` types. See also
[`test_typedef_over_anonymous_struct_emits_typedef_name`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L1820),
[`test_typedef_over_named_struct_prefers_the_typedef_name`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L1839),
[`test_typedef_colliding_with_a_struct_name_chases_through`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L1897)
and
[`test_typedef_struct_alias`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L1589).

### Types are not normalised {#types-are-not-normalised}

Pakunoda retains the structure size and field offsets given by the source. When definitions
compete or a name is missing, the generator applies the following rules.

| Situation | What the generator does | Where |
|---|---|---|
| Several definitions of one name | Select the highest [`_definition_rank`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L146) by field count and then by size. Keep the first definition on a tie. | [user_types](#user_types-definitions-fwd-tombstones-and-compatibility-stubs), rule 1 |
| A named `FWD` without a definition | Add a zero-sized tombstone. | rule 2 |
| An anonymous structure, union or enum | Append the first 16 hexadecimal digits of a SHA-1 digest to `unnamed_` ([`_anon_type_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L930)). The input includes the kind, size, members (name, type ID, bit offset and bit size) and enumerators. Within one BTF table, identical inputs yield the same name. Member type IDs can differ between tables. | [BTF](btf.md#from-btf-types-to-isf-user-types) |
| An unnamed member | Use `unnamed_field_<n>` with `"anonymous": true`. | [BTF](btf.md#parsing-the-chosen-blob) |
| A required Volatility name that the kernel lacks | Copy the definition from the newer name if available. Otherwise, add a zero-sized compatibility stub and record the stub in `vol3_compat_tombstones`. | rule 3 |
| A typedef for an aggregate | Copy the definition if the aggregate has an entry and the typedef name is available. | [Typedef copies](#typedef-copies) |
| A bitfield whose type the ISF cannot represent as a bitfield, possible only in an inferred type table | Record a plain field at its byte offset and omit the bit length and position ([`_can_be_a_bitfield`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L417)). | – |

Except for the bitfield case, these rules select or add entries without changing the layout.
Pakunoda also preserves the address conventions described in
[Address frames](address-frames.md#what-normalise-means).

### enums

**What is written.** Each BTF `ENUM` and `ENUM64` entry specifies `size`, `base` and
`constants`.

**The rule.** The sign bit (`kind_flag`) determines which base type to use. For `ENUM`,
[`_enum_base_name`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L399)
selects `int` or `unsigned int`. For `ENUM64`, it selects `long long int` or
`long long unsigned int`. All four definitions belong to the required set of base types.

**Pinned by.** [`TestEmitEnums`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L684) in
[`test_isf_generator.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py). The enum cases in
[`test_isf_validator_backends.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_isf_validator_backends.py#L82)
check that the schema accepts an enum entry.

### symbols: link-time address and a type that resolves

**What is written.** For each name in the symbol table,
[`_emit_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L786)
writes an `address` in the [link frame](../reference/glossary.md#link-frame) and a `type`.
Volatility expects link-time addresses. Pakunoda therefore uses the
[de-shifted](../reference/glossary.md#de-shift) values at this stage (see
[Address frames](address-frames.md#details)).

![For a symbol in the x86_64 kernel image, adding the KASLR slide to the link-time address in the ISF gives the runtime address. Subtracting the image delta gives the physical address.](../assets/diagrams/kaslr-slide.svg)

**The rule.** The function
[`_symbol_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L832)
considers four sources in order. It first queries the Volatility contract in
[`core/vol3_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py)
for the release and architecture of this dump
([`resolve_symbol_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/vol3_contract.py#L2225)).
Next comes the special rule for `pkmap_count`, an array whose element count determines which
32-bit paging layer Volatility selects. The remaining choices are the variable's BTF type and
`void`.

Every type that a descriptor refers to must have a definition in the same profile. For example,
with the corresponding definitions available, [`init_task`](../reference/glossary.md#init-task)
has type `struct task_struct` and `linux_banner` is an array of `char`.

Finally, the generator adds the alias `tk_core` if the name is missing and the profile
establishes its address. The plugin `linux.boottime` reads this symbol. Since v6.17, the kernel
has defined
[`tk_core`](https://elixir.bootlin.com/linux/v6.17/source/kernel/time/timekeeping.c#L62) as a
macro, so the name no longer appears in the symbol table.

**Which symbols are synthesised.** The generator writes `address` and `type` and can add
`constant_data`. The schema also permits `linkage_name`. Apart from the
`synthetic_symbol_aliases` record, the ISF gives no indication of which addresses originate from
[kallsyms](../reference/glossary.md#kallsyms) and which Pakunoda derived. To identify their
sources, inspect the `metadata` object in the output of `pakunoda extract --json` (see
[synthesized symbols](../reference/glossary.md#synthesized-symbols)).

- The top-level `synthesized_symbols` record contains every data symbol that the synthesis step
  recovered from memory
  ([`absorb_data_symbols`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/synthesis.py#L514)).
  Pakunoda writes this record before the merge. When kallsyms also supplies an address, its
  value takes precedence in the profile and only this record retains the recovered value.
- With a text-only kallsyms table, `layout_types.synthesised_symbols` records each symbol that
  the layout leg adopted as `{address, evidence}`
  ([`_layout_leg_record`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L524)).
  This includes `linux_banner` and the static objects derived from `init_task` (`init_cred`,
  `init_files` and `init_mm`) if kallsyms omitted their names. The leg uses the derived
  page-table root for `swapper_pg_dir` only if the table names no page-table root.
- Under `symbols`, `vmcoreinfo_adopted` lists the missing names that the
  [vmcoreinfo](vmcoreinfo.md) note supplied during the merge.
- The records `system_map_adopted`, `ksymtab_adopted`, `tracepoints_adopted` and
  `btf_percpu_adopted` each list only the missing names that the corresponding source supplied
  during the merge. These names appear under `symbols`.

**Pinned by.** [`test_isf_generator_symbol_contract.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator_symbol_contract.py)
and, for the layout leg's record,
[`test_pipeline_ksymtab_carve_delta.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_ksymtab_carve_delta.py#L384).

### `linux_banner.constant_data`

**What is written.** The generator stores the base64-encoded banner from the dump in an
additional field of the `linux_banner` entry
([`_add_banner_constant_data`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L808)).
The kernel defines
[`linux_banner`](https://elixir.bootlin.com/linux/v6.12/source/init/version-timestamp.c#L28) as
`"Linux version " … UTS_VERSION "\n"`. Consequently, the bytes in memory end with a newline
followed by the terminating NUL of the C string.

**The rule.** Before encoding the banner,
[`encode_banner_constant_data`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L489)
removes trailing NUL and newline bytes and appends exactly one
[`\n\0`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/constants.py#L486).
Repeating this operation gives the same result. A duplicate suffix would prevent a match without
producing an error. If the banner bytes are unavailable, the generator omits the field.

**Why.** Volatility's Linux identifier decodes `constant_data` for each profile and searches the
image for this byte sequence. Without the field, the profile cannot enter the banner index and
Volatility cannot select it automatically (see
[How Volatility matches a profile to a dump](#how-volatility-matches-a-profile-to-a-dump)).

**Worked example** (illustrative). In the abbreviated profile above, `constant_data` decodes to
`Linux version 6.12.0-example (builder@host) (gcc 14.2.0) #1 SMP PREEMPT_DYNAMIC\n\0`. A copy
ending in `…DYNAMIC\n\0\0\0` gives the same result. The encoder removes the newline and all
trailing NULs before appending `\n\0` once.

**Pinned by.**
[`test_banner_constant_data`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L252),
`test_banner_without_bytes_no_constant_data`,
[`test_banner_constant_data_is_byte_identical_to_the_open_coded_encoder`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/generators/test_isf_generator.py#L827)
and
[`TestEncodeBannerConstantData`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_constants.py#L529)
cover the encoding, removal of trailing bytes and repeated application of the rule.

### Schema 6.2.0 validation

**What is read.** Pakunoda reads the completed ISF dictionary and the schema in
[`vendor/isf_schema_6_2_0.json`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/vendor/isf_schema_6_2_0.json).
If this copy is unavailable,
[`_load_isf_schema`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_validator.py#L83)
uses the schema from an installed `volatility3` package.

**The rule.** Each leg that produces a profile calls
[`validate_isf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_validator.py#L318).
After checking the schema, the validator examines the five top-level sections, the `pointer`
base type, critical structures and symbols, and the essential fields of `task_struct`. It
follows each type descriptor to a definition within the profile. Further checks cover the format
version, the legacy printk symbol group, the banner, a DTB symbol and the symbol-table
invariants.

For every profile that a leg retains,
[`_record_validation`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/emit.py#L141)
records the result. Pakunoda uses `fastjsonschema` if available and `jsonschema` otherwise. Both
validators give the same verdict. If the schema check cannot run, validation fails.

The BTF, donor and WS8 legs still write the profile and report any validation errors. Pakunoda
uses the result to assess whether Volatility can load the profile. The vmcoreinfo-types and
layout legs decline a profile that fails these checks (see
[What checks each section](#what-checks-each-section)).

**Why.** Volatility checks the same schema when loading a profile. A schema violation would
therefore prevent Volatility from loading the file.

**Pinned by.** [`test_isf_validator_backends.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_isf_validator_backends.py#L250),
[`TestBackendAgreement`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_isf_validator_backends.py#L279)
and [`TestUnrunnableSchemaCheck`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_isf_validator_backends.py#L417).

## What checks each section {#what-checks-each-section}

Some checks *gate* a result, i.e. a failure excludes an entry or the entire profile. Other
checks only *report* a discrepancy in a warning or a metadata record. The
[cross-checks between sources](index.md#cross-checks) take place before Pakunoda writes the ISF.
The following table identifies the checks that apply to each element.

![BTF integrity determines which types enter the ISF. Validation and loadability checks report failures on the BTF, donor and WS8 legs and exclude failing profiles on the vmcoreinfo-types and layout legs. The vmcoreinfo comparison reports differences in user_types. Synthesised symbols require a unique answer. All symbols undergo the Layout check. The symbol-table invariants only report discrepancies.](../assets/diagrams/isf-output-checks.svg)

| Element | Check | Gates or reports |
|---|---|---|
| `base_types`, `user_types` and `enums` from BTF | For a table with at least 50 types or a type section of at least 1 KiB, [`_check_integrity`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/parsers/btf/parser.py#L367) checks that parsing consumes the entire type section, that each name offset is within the string table and that at least 3 types have names. | Gates. A copy that fails the check cannot enter the ranking ([BTF](btf.md#parsing-the-chosen-blob)). |
| All elements on the BTF, donor and WS8 legs | [`validate_isf`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_validator.py#L318) checks the schema, sections, `pointer`, critical names, `task_struct` fields, unresolved type references, banner and DTB. The function [`assess_vol3_loadability`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/emit.py#L54) requires a valid document. Neither Volatility load check may give `BROKEN`. A `DEGRADED` result is acceptable. | Reports. The function [`_accept_profile`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/emit.py#L307) or, on the WS8 leg, [`_accept_ws8_profile`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/ws8_leg.py#L90) records both results and retains the profile. The CLI writes the file. If Pakunoda classifies the profile as unloadable, `pakunoda extract` exits with status 3 ([`cli.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/cli.py#L356)). A donor must already have passed the [donor gate](../no-btf/donor-ladder.md#the-gate) unless `--allow-unvalidated-profile` retained it despite a contradiction in the probe. |
| All elements on the vmcoreinfo-types and layout legs | Both checks above also apply here, along with a structural probe ([`probe_profile`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/profile_probe.py#L246)). The layout leg also requires the `linux.pslist.PsList` contract. For a note without cross-validation against kallsyms, [`_try_vmcoreinfo_types_blind`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo_leg.py#L97) records the probe result but bases the structural decision on reading `swapper/0` and PID 0 at the offsets in the note. | Gates. On failure, the leg [declines](../reference/glossary.md#decline-refusal) without producing a profile. For the layout leg and cross-validated notes, [`_accept_synthesized_profile`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/emit.py#L211) returns the reason. The blind path handles refusal separately. |
| `user_types` | The function [`_report_vmcoreinfo_layout`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/vmcoreinfo.py#L119) compares the `OFFSET()` and `SIZE()` entries with the emitted types. It skips types derived from the note itself. | Reports. After assessing loadability, Pakunoda records the result in `metadata.vmcoreinfo_layout` and warns about discrepancies. The profile remains available. |
| Each synthesised symbol | One candidate must remain. If two independent methods give an answer, the results must agree. | Gates. On failure, Pakunoda [withholds](../reference/glossary.md#withheld) the symbol and records the reason ([refusals](../no-kallsyms/index.md#a-unique-answer-or-a-refusal)). |
| Every symbol | The [Layout check](index.md#layout-check) uses the symbol's address class ([`_check_and_omit_layout_anomalies`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/post_merge.py#L350)). If no class is available, the check assumes a kernel-image address. | Gates. Pakunoda removes a symbol that violates the rule and issues a warning. |
| Every symbol | Within `validate_isf`, [`SYMBOL_TABLE_INVARIANTS`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/symbol_invariants.py#L913) covers `ksymtab-stride`, `ksymtab-bounds`, `ksymtab-slots` and `kernel-text-order`. The `ksymtab-stride` check examines each ksymtab table separately. | Reports. Each violation produces one warning. |
| Symbol `type` on the BTF leg and in a `register-donor` build | The function [`_symbol_type`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_generator.py#L832) requires definitions for all referenced types. | Neither. Pakunoda tries the next source and ultimately uses `void`. It retains the symbol. |
| `linux_banner.constant_data` | The encoder adds exactly one `\n\0`. The donor leg encodes the raw banner bytes without adding this suffix. The validator `validate_isf` warns if the field is missing or cannot be decoded. | `LinuxStacker` requires this field. The BTF, donor and WS8 legs write the profile on failure and `pakunoda extract` exits with status 3. The vmcoreinfo-types and layout legs decline. |

**Pinned by.** [`test_a_refusing_probe_declines_and_leaves_no_profile`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_layout_leg.py#L841),
[`test_a_contradiction_does_not_withdraw_the_profile`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_vmcoreinfo.py#L694),
[`test_a_classified_violation_is_dropped`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/core/test_symbol_invariants.py#L606)
and [`test_quiet_unusable_run_still_exits_nonzero`](https://github.com/monkeywave/pakunoda/blob/main/tests/integration/test_cli.py#L721).

### What "ambiguous" means {#what-ambiguous-means}

In the code, *ambiguous* identifies a reason for refusal. If several candidates remain or two
independent readings disagree, the step withholds the result. The recovery and synthesis modules
use the following names for these cases.

The patterns `*_AMBIGUOUS_WARNING`, `*_NOT_UNIQUE_WARNING` and `*_ROUTES_DISAGREE_*` occur in
identifiers such as `MODULE_LIST_AMBIGUOUS_WARNING`, `PROG_IDR_AMBIGUOUS_WARNING`,
`ETEXT_NOT_UNIQUE_WARNING`, `MOD_TREE_ROUTES_DISAGREE_WARNING` and
`IDT_ROUTES_DISAGREE_SILENCE`. Two further names are `CORROBORATION_DISAGREEMENT_WARNING` and
`DUPLICATE_CHILD_REFUSAL`.

During symbol synthesis,
[`_RefusalReporter.refuse`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/reporting.py#L49)
records a refusal in `metadata["symbol_refusals"]`. Only a symbol that the run needed triggers a
warning (see [Refusals are recorded](../no-kallsyms/index.md#refusals-are-recorded)). The no-BTF
search for `modules` and the `_etext` step keep separate records in `metadata["modules_symbol"]`
and `metadata["etext_tier"]`, respectively.

Ambiguity can also affect other results. When two kernel identities occur equally often in the
carve, `TIED_VOTE_ABSTENTION` records that this source cannot identify the architecture
([`utsname.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/utsname.py#L111)).
In the layout leg, `POPULATION_AMBIGUOUS_WARNING` indicates that Pakunoda withheld the members
of one population rule, e.g. `pid` and `tgid`.

The following steps have explicit selection rules when several candidates remain.

| Step | What it picks | Explained in |
|---|---|---|
| `init_task` candidates that no anchor distinguishes | Choose the lowest physical address and warn *"Multiple init_task candidates detected"*. If several candidates lie in the anchor window, restrict the choice to those candidates. | [init_task](init-task.md#choosing-among-several-candidates) |
| Heuristic `init_task` base | Keep the first base with the highest score. | [init_task](init-task.md#base-from-self-pointers) |
| Image-delta vote | On a tie, keep the first delta encountered, which comes from the lowest-address pair. | [init_task](init-task.md#voting-the-image-delta) |
| BTF copies | Prefer the copy with the largest number of named structures and unions. On a dump with two or more releases, break ties by proximity to a running banner. Finally use the scanner's confidence order. | [BTF](btf.md#ranking-the-copies) |
| Banner copies | Select the highest-ranked copy. If it lies far from all anchors, switch to a closer copy when available. | [Linux banner](banner.md#match-and-rank), [anchor proximity](banner.md#anchor-proximity) |
| Last donor rung | Choose the smallest version distance. | [Donor ladder](../no-btf/donor-ladder.md#rung-closest-version) |
| Candidate loops | Use the first successful `__kcrctab` carve over the candidate deltas or the first page-table anchor that passes its checks. | [`_carve_kcrctab_over_deltas`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/table_carves.py#L127), [`_build_verified_walker`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/translation.py#L209) |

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

Volatility's Linux identifier decodes the base64 value in `constant_data` and searches the image
for the resulting byte sequence (see
[`_decode_constant_data`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/generators/isf_validator.py#L1132)
and the corresponding tests). If this value is missing, empty or undecodable, the profile never
enters the identifier dictionary. Volatility cannot select it automatically for any image.

The aarch64 fork additionally requires an exact byte match at the address of `linux_banner`.
Upstream Volatility 3 on x86_64 omits this check. For remote identifiers, Volatility removes
trailing `\x00\n` bytes before the comparison.

!!! tip "Let the automagic do it"
    Volatility needs the profile on its symbol path before the layer stackers run. If a plugin
    still has an empty symbol table and Volatility has no profile for the banner,
    `PakunodaAutomagic` writes a loadable ISF to this path and rebuilds the identifier index. It
    skips profiles that Volatility cannot load. See
    [Volatility plugin](../usage/volatility-plugin.md).

## Checking a profile: `pakunoda validate`

Use [`pakunoda validate`](../usage/cli-reference.md#pakunoda-validate) to check a profile
without the dump. It accepts plain JSON and files compressed with xz, gzip or bzip2. The command
identifies the compression format from the magic bytes, independently of the file extension. It
first applies the 6.2.0 schema, then checks the structure and finally assesses whether
Volatility can load the ISF.

| Check | Outcome when it fails |
|---|---|
| schema conformance | error |
| a top-level section is missing | error |
| no `pointer` base type | error |
| `linux_banner` address is zero or invalid | error |
| a type reference has no definition | error for a symbol type that Pakunoda wrote, warning for a field type or a donor's own symbol type |
| `format` does not start with `6.` | error from the schema, plus a warning |
| critical structs or symbols missing | warning |
| `task_struct` fields missing | warning |
| `linux_banner` `constant_data` missing or undecodable | warning |
| no page-table root (DTB) symbol | warning |
| a partial legacy printk symbol group | warning |
| a symbol-table invariant is violated | warning |

A warning can identify a missing item that Volatility requires to load the profile. Examples
include `init_mm`, a DTB symbol, `task_struct.comm` and `constant_data`. If the profile is
otherwise valid, `validate` then exits with status 3.

```console
$ pakunoda validate profile.isf.json --json
```

The JSON output contains `valid`, `loadable`, `unloadable_reason`, `errors`, `warnings` and
`plugin_readiness`. Use `-v` to list the missing items for each plugin.

A file that is not an ISF gives exit status 5. An invalid profile gives status 2. For a valid
profile that Pakunoda classifies as unloadable, the status is 3. If the profile passes both
checks but has warnings, `--strict` sets the exit status to 1.

## Related pages

- [Banner](banner.md) describes how Pakunoda locates the banner in a dump.
- [KASLR](kaslr.md) explains why the ISF uses link-time addresses.
- [CLI reference](../usage/cli-reference.md)
