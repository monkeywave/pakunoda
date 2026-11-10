"""The twelve constellation patterns (A-L) scored by ConstellationEngine.

A constellation is a group of correlated signals that together indicate one
kernel subsystem. A single signal may be ambiguous across a multi-gigabyte
dump; several co-occurring ones are far stronger evidence. Each pattern's
weight sets its share of the engine's combined confidence.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ConstellationSignal:
    """A single signal type within a constellation."""

    name: str
    description: str
    scanner: str  # Which scanner/algorithm produces this signal


@dataclass(frozen=True)
class ConstellationPattern:
    """A constellation pattern definition.

    Attributes:
        id: Single letter identifier (A-L).
        name: Human-readable name.
        weight: Relative importance for ISF completeness scoring.
        signals: Expected signals for this constellation.
        description: What kernel subsystem this constellation represents.
        arch_requirement: Architecture name the pattern applies to, or None for all.
    """

    id: str
    name: str
    weight: float
    signals: tuple[ConstellationSignal, ...]
    description: str
    arch_requirement: str | None = None


# ---------------------------------------------------------------------------
# Constellation definitions (A-L)
# ---------------------------------------------------------------------------

KERNEL_IMAGE_FOOTPRINT = ConstellationPattern(
    id="A",
    name="Kernel Image Footprint",
    weight=10.0,
    description="Core kernel image artifacts in .rodata",
    signals=(
        ConstellationSignal("linux_banner", "Linux version banner string", "linux_banner_scanner"),
        ConstellationSignal("btf_magic", "BTF header magic 0xEB9F", "btf_scanner"),
        ConstellationSignal("kallsyms_markers", "Kallsyms token table markers", "kallsyms_scanner"),
        ConstellationSignal(
            "rodata_strings",
            "Kernel log format strings in .rodata",
            "pointer_oracle",
        ),
    ),
)

PROCESS_LIST_RING = ConstellationPattern(
    id="B",
    name="Process List Ring",
    weight=4.0,
    description="Circular doubly-linked list of task_struct instances",
    signals=(
        ConstellationSignal(
            "swapper_comm",
            '"swapper/0" string (init_task.comm)',
            "init_task_finder",
        ),
        ConstellationSignal("pid_zero", "PID field = 0 adjacent to swapper", "init_task_finder"),
        ConstellationSignal(
            "tasks_pointer_pair",
            "tasks.next/prev kernel VA pointers at constant stride",
            "chain_classifier",
        ),
        ConstellationSignal(
            "comm_strings",
            "Printable 16-byte comm fields at regular stride",
            "field_prober",
        ),
    ),
)

MODULE_CHAIN = ConstellationPattern(
    id="C",
    name="Module Chain",
    weight=2.5,
    description="Linked list of loaded kernel modules",
    signals=(
        ConstellationSignal(
            "module_names",
            "Printable 56-byte module name fields",
            "ssl_signatures",
        ),
        ConstellationSignal(
            "module_state",
            "state int in {0,1,2,3} (MODULE_STATE_*)",
            "field_prober",
        ),
        ConstellationSignal(
            "module_list_head",
            "list_head pairs linking module entries",
            "chain_classifier",
        ),
    ),
)

NETWORK_NAMESPACE = ConstellationPattern(
    id="D",
    name="Network Namespace",
    weight=2.0,
    description="Network namespace with loopback device",
    signals=(
        ConstellationSignal("loopback_name", '"lo\\0" loopback device name', "ssl_signatures"),
        ConstellationSignal("mtu_values", "MTU integer values (68-65535 range)", "field_prober"),
        ConstellationSignal(
            "dev_list_ptrs",
            "Device list pointers in kernel VA range",
            "pointer_oracle",
        ),
    ),
)

PAGE_TABLE_HIERARCHY = ConstellationPattern(
    id="E",
    name="Page Table Hierarchy",
    weight=3.0,
    description="Multi-level page table entries",
    signals=(
        ConstellationSignal(
            "pte_entries",
            "Page-aligned entries with permission bits",
            "pointer_oracle",
        ),
        ConstellationSignal(
            "cr3_candidate",
            "CR3/TTBR0 register value candidate",
            "direct_mapping",
        ),
        ConstellationSignal(
            "page_flags",
            "Page table entry flags (present, writable, etc.)",
            "field_prober",
        ),
    ),
)

SLAB_ALLOCATOR = ConstellationPattern(
    id="F",
    name="Slab Allocator",
    weight=2.0,
    description="SLUB/SLAB allocator metadata",
    signals=(
        ConstellationSignal(
            "cache_names",
            "Slab cache name strings (task_struct, dentry, etc.)",
            "slab_validator",
        ),
        ConstellationSignal(
            "object_sizes",
            "Consistent object sizes in kmem_cache descriptors",
            "slab_validator",
        ),
        ConstellationSignal(
            "slab_list_ptrs",
            "Slab list pointers linking cache entries",
            "chain_classifier",
        ),
    ),
)

FILESYSTEM_MOUNT = ConstellationPattern(
    id="G",
    name="Filesystem Mount",
    weight=1.5,
    description="Mounted filesystem metadata",
    signals=(
        ConstellationSignal(
            "fs_type_names",
            'FS type name strings ("ext4", "tmpfs", etc.)',
            "ssl_signatures",
        ),
        ConstellationSignal("mount_paths", "Mount path dentry pointers", "pointer_oracle"),
        ConstellationSignal("superblock_magic", "Superblock magic numbers", "field_prober"),
    ),
)

TIMER_JIFFIES = ConstellationPattern(
    id="H",
    name="Timer/Jiffies",
    weight=1.0,
    description="Kernel timer subsystem",
    signals=(
        ConstellationSignal(
            "jiffies_counter",
            "Monotonically increasing jiffies value",
            "field_prober",
        ),
        ConstellationSignal("hz_constant", "HZ constant (100, 250, or 1000)", "field_prober"),
        ConstellationSignal(
            "timer_fn_ptrs",
            "Timer callback function pointers in kernel VA",
            "pointer_oracle",
        ),
    ),
)

IDT_X86_64 = ConstellationPattern(
    id="I",
    name="IDT (x86-64)",
    weight=1.5,
    description="Interrupt Descriptor Table (x86-64 specific)",
    signals=(
        ConstellationSignal(
            "gate_entries",
            "256 gate_struct entries at regular stride",
            "pointer_oracle",
        ),
        ConstellationSignal(
            "handler_addrs",
            "Interrupt handler addresses in kernel text range",
            "pointer_oracle",
        ),
    ),
    arch_requirement="x86_64",
)

CREDENTIALS = ConstellationPattern(
    id="J",
    name="Credentials",
    weight=1.5,
    description="Process credential structures",
    signals=(
        ConstellationSignal(
            "uid_gid_zero",
            "UID/GID zero clusters (root credentials)",
            "ssl_signatures",
        ),
        ConstellationSignal("cap_bitmasks", "Capability bitmask patterns", "field_prober"),
        ConstellationSignal("cred_refcounts", "Small positive refcount values", "field_prober"),
    ),
)

PRINTK_RING = ConstellationPattern(
    id="K",
    name="Printk Ring",
    weight=1.5,
    description="Kernel log ring buffer",
    signals=(
        ConstellationSignal("dmesg_strings", "Dmesg-style log message strings", "ssl_signatures"),
        ConstellationSignal(
            "log_levels",
            "Log level integers (0-7, KERN_EMERG to KERN_DEBUG)",
            "field_prober",
        ),
        ConstellationSignal("ring_buffer_ptrs", "Ring buffer structure pointers", "pointer_oracle"),
    ),
)

CPU_STATE = ConstellationPattern(
    id="L",
    name="CPU State",
    weight=2.0,
    description="Per-CPU data structures",
    signals=(
        ConstellationSignal(
            "percpu_offsets",
            "Per-CPU offset array (one entry per CPU)",
            "pointer_oracle",
        ),
        ConstellationSignal("current_task_ptrs", "current_task pointers per CPU", "pointer_oracle"),
        ConstellationSignal("gdt_entries", "GDT entries (x86) or VBAR (ARM64)", "field_prober"),
    ),
)

# ---------------------------------------------------------------------------
# Complete collection
# ---------------------------------------------------------------------------

ALL_CONSTELLATIONS: tuple[ConstellationPattern, ...] = (
    KERNEL_IMAGE_FOOTPRINT,
    PROCESS_LIST_RING,
    MODULE_CHAIN,
    NETWORK_NAMESPACE,
    PAGE_TABLE_HIERARCHY,
    SLAB_ALLOCATOR,
    FILESYSTEM_MOUNT,
    TIMER_JIFFIES,
    IDT_X86_64,
    CREDENTIALS,
    PRINTK_RING,
    CPU_STATE,
)

# ISF completeness tier -> constellations that must all be detected, with the
# approximate ISF completeness each tier yields:
# Tier 1 (100%): A (BTF + kallsyms)
# Tier 2 (70-80%): B, C, D, F and G
# Tier 3 (40%): B and E (pslist + V2P)
# Tier 4 (triage): any one constellation
ISF_TIER_REQUIREMENTS: dict[int, tuple[str, ...]] = {
    1: ("A",),
    2: ("B", "C", "D", "F", "G"),
    3: ("B", "E"),
    4: (),  # Any single constellation
}
