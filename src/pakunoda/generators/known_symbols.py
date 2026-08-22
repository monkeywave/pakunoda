"""Symbol-to-type descriptor mapping for Volatility 3 ISF.

Maps ~32 critical kernel symbols to their ISF type descriptors.
Used by ISFGenerator to assign correct types to kallsyms symbols
(instead of the prototype's bug of assigning void to everything).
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
}


def get_symbol_type(name: str) -> dict[str, Any]:
    """Get the ISF type descriptor for a known symbol.

    Returns a void type for unknown symbols.
    """
    return KNOWN_SYMBOL_TYPES.get(name, {"kind": "base", "name": "void"})
