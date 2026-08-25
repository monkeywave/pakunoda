"""Symbol-to-type descriptor mapping for Volatility 3 ISF.

Maps critical kernel symbols to their ISF type descriptors. Used by
ISFGenerator to assign correct types to kallsyms symbols (instead of the
prototype's bug of assigning void to everything).

This map takes **precedence over BTF**: `isf_generator._emit_symbols` consults
`_resolve_symbol_type_from_btf` only when the lookup here returns void. So an
entry added on a hunch does not merely fill a gap -- it overrides whatever BTF
would have said. Add a name only when its type is stable across the
ground-truth corpus *and* BTF does not already supply it.

On the no-BTF donor path the precedence is **reversed**:
`profile_selector._apply_live_kallsyms` keeps a non-void dwarf2json type from
the selected donor and consults this map only otherwise. That is why an entry
here cannot displace a donor's better answer -- the hazard is BTF, not donors.
"""

from __future__ import annotations

from typing import Any

# Marks known-symbol array descriptors whose true element count is NR_CPUS
# rather than a fixed number (currently just __per_cpu_offset). isf_generator
# recognizes an array descriptor whose "count" equals this sentinel and
# substitutes the real per-dump CPU count, derived from the size of BTF's
# `cpumask` struct (see ISFGenerator._derive_nr_cpus_from_btf) — see that
# method's docstring for the derivation and its one known imprecision.
#
# It is deliberately defined as 1, today's placeholder value: get_symbol_type()
# has no BTF access and cannot derive anything, so any caller that consumes
# its return value directly without a derivation step (e.g. profile_selector.
# py's no-BTF donor path) reproduces the current count-of-1 behavior exactly,
# byte for byte. Only isf_generator, which does have BTF access, upgrades it.
CPU_COUNT_SENTINEL: int = 1

# Full ISF type descriptors — supports pointer subtypes
KNOWN_SYMBOL_TYPES: dict[str, dict[str, Any]] = {
    # Process management
    "init_task": {"kind": "struct", "name": "task_struct"},
    "init_pid_ns": {"kind": "struct", "name": "pid_namespace"},
    # Memory management
    "init_mm": {"kind": "struct", "name": "mm_struct"},
    "page_offset_base": {"kind": "base", "name": "long unsigned int"},
    "vmemmap_base": {"kind": "base", "name": "long unsigned int"},
    "vmalloc_base": {"kind": "base", "name": "long unsigned int"},
    "vmap_area_list": {"kind": "struct", "name": "list_head"},
    # The >= 6.9 replacement for vmap_area_list: `static struct vmap_node
    # *vmap_nodes` plus `static __read_mostly unsigned int nr_vmap_nodes` in
    # mm/vmalloc.c, so the pointer shape here mirrors the C declaration rather
    # than being inferred. Both currently emit as void -- neither has a BTF VAR
    # entry on the 6.12.48 dump even though `struct vmap_node` itself is in its
    # BTF (type_id 16254, size 6272) -- so this curated map is the only route
    # to a real type for them.
    "vmap_nodes": {"kind": "pointer", "subtype": {"kind": "struct", "name": "vmap_node"}},
    "nr_vmap_nodes": {"kind": "base", "name": "unsigned int"},
    # DTB / page table base (Vol3 only uses the address)
    "init_top_pgt": {"kind": "base", "name": "long unsigned int"},
    "init_level4_pgt": {"kind": "base", "name": "long unsigned int"},
    "swapper_pg_dir": {"kind": "base", "name": "long unsigned int"},
    # KASLR
    "init_files": {"kind": "struct", "name": "files_struct"},
    # Modules
    "modules": {"kind": "struct", "name": "list_head"},
    # Networking
    "init_net": {"kind": "struct", "name": "net"},
    "socket_file_ops": {"kind": "struct", "name": "file_operations"},
    # Read by Vol3 sockstat/netstat on the line after socket_file_ops: a file is
    # a socket if its f_op is either of the two, so typing one without the other
    # leaves the plugin aborting one symbol later.
    "sockfs_dentry_operations": {"kind": "struct", "name": "dentry_operations"},
    "tcp4_seq_afinfo": {"kind": "struct", "name": "tcp_seq_afinfo"},
    "tcp6_seq_afinfo": {"kind": "struct", "name": "tcp_seq_afinfo"},
    "udp4_seq_afinfo": {"kind": "struct", "name": "udp_seq_afinfo"},
    "udp6_seq_afinfo": {"kind": "struct", "name": "udp_seq_afinfo"},
    "net_namespace_list": {"kind": "struct", "name": "list_head"},
    # Filesystem
    "mount_hashtable": {"kind": "pointer", "subtype": {"kind": "struct", "name": "hlist_head"}},
    "mountpoint_hashtable": {"kind": "pointer", "subtype": {"kind": "struct", "name": "hlist_head"}},
    "super_blocks": {"kind": "struct", "name": "list_head"},
    # Logging
    "log_buf": {"kind": "pointer", "subtype": {"kind": "base", "name": "char"}},
    "log_buf_len": {"kind": "base", "name": "unsigned int"},
    "log_first_idx": {"kind": "base", "name": "unsigned int"},
    "log_next_idx": {"kind": "base", "name": "unsigned int"},
    "clear_idx": {"kind": "base", "name": "unsigned int"},
    "prb": {"kind": "pointer", "subtype": {"kind": "struct", "name": "printk_ringbuffer"}},
    # CPU. Real array is `unsigned long __per_cpu_offset[NR_CPUS]`; count is
    # CPU_COUNT_SENTINEL, resolved by isf_generator (see that constant's
    # docstring above).
    "__per_cpu_offset": {
        "kind": "array",
        "subtype": {"kind": "base", "name": "long unsigned int"},
        "count": CPU_COUNT_SENTINEL,
    },
    # Kernel text
    "linux_banner": {"kind": "array", "subtype": {"kind": "base", "name": "char"}, "count": 0},
    "_text": {"kind": "base", "name": "void"},
    "_etext": {"kind": "base", "name": "void"},
    "_stext": {"kind": "base", "name": "void"},
    # Security
    "sysctl_table_root": {"kind": "struct", "name": "ctl_table_root"},
    "idt_table": {"kind": "struct", "name": "gate_struct"},
    # Module introspection (Vol3 check_modules needs typed access)
    "module_kset": {"kind": "pointer", "subtype": {"kind": "struct", "name": "kset"}},
    # Module tainting (Vol3 tainting.py iterates this array)
    "taint_flags": {
        "kind": "array",
        "subtype": {"kind": "struct", "name": "taint_flag"},
        "count": 32,
    },
    # Data symbols Volatility 3 asks for by name that BTF can never supply.
    #
    # pahole encodes `.data..percpu` variables as BTF VARs, and every VAR name
    # observed in this corpus (631 distinct, across 17 profiles) is per-CPU
    # shaped. Read that as a strong regularity rather than a proven invariant:
    # on AArch64 and relative-kallsyms x86 builds a per-CPU symbol's kallsyms
    # address is itself a kernel VA, so the address alone cannot confirm the
    # universal. What matters here is narrower and is measured: **none of the
    # ten below collides with a BTF VAR on any dump**. They are ordinary
    # globals, which is why they fall to void on *every* dump -- including those
    # carrying 355+ VARs -- and not merely on the three whose BTF yields no
    # usable VARs at all (`debian-11`, `debian-12`-arm64, `opensuse-tumbleweed`).
    # Each type below is byte-identical across all 16 dwarf2json ground-truth
    # profiles. Whether each target name actually resolves in the emitted
    # `user_types` is no longer a hand-check: `isf_validator`.
    # `dangling_type_references` walks every emitted descriptor and reports an
    # unresolvable one authored from this map as a validation *error*. That
    # matters most on the donor path, where `profile_selector.
    # _apply_live_kallsyms` writes these types into a borrowed profile's
    # namespace, which need not define them at all.
    #
    # Deliberately absent, and worth not "completing" later without measuring:
    # `runqueues` is per-CPU, so BTF *does* type it (verified non-void on
    # `debian-12` and `alma-8`) -- and because this map takes precedence over
    # BTF in `isf_generator._emit_symbols`, adding it here would shadow a
    # correct answer with a static guess. `tk_core` is an anonymous struct
    # before 6.13 -- its ground-truth name is a content hash there -- and a real
    # `struct tk_data` from 6.13 on, so no single spelling is stable across the
    # corpus. `net_families`, `ia32_sys_call_table`, `mem_section`, `node_data`
    # and `idt_desc` all vary across kernels in count or spelling too.
    "iomem_resource": {"kind": "struct", "name": "resource"},
    "ftrace_ops_list": {
        "kind": "pointer",
        "subtype": {"kind": "struct", "name": "ftrace_ops"},
    },
    "cap_last_cap": {"kind": "base", "name": "int"},
    "num_registered_fb": {"kind": "base", "name": "int"},
    "prog_idr": {"kind": "struct", "name": "idr"},
    "init_user_ns": {"kind": "struct", "name": "user_namespace"},
    "proc_root": {"kind": "struct", "name": "proc_dir_entry"},
    "jiffies": {"kind": "base", "name": "long unsigned int"},
    # `jiffies_64` is the same storage as `jiffies` on these kernels -- the two
    # resolve to one address via the linker-script alias -- but a *different*
    # declared width, and dwarf2json says so consistently: `long long unsigned
    # int` in all 16 ground-truth profiles against `long unsigned int` for
    # `jiffies`. Both are 8 bytes on LP64, so the distinction only matters to a
    # reader; typing one and leaving the other void would be an asymmetry with
    # no justification behind it. Verified non-shadowing: `jiffies_64` is void
    # in every pakunoda-produced profile, so BTF supplies it nowhere.
    "jiffies_64": {"kind": "base", "name": "long long unsigned int"},
    "nr_threads": {"kind": "base", "name": "int"},
}


def get_symbol_type(name: str) -> dict[str, Any]:
    """Get the ISF type descriptor for a known symbol.

    Returns a void type for unknown symbols.
    """
    return KNOWN_SYMBOL_TYPES.get(name, {"kind": "base", "name": "void"})
