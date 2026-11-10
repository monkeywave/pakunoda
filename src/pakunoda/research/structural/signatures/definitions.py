"""SSL signature definitions for well-known kernel structures.

Each signature defines field constraints that hold across kernel
versions. Offset ranges account for version-to-version layout drift.
"""

from __future__ import annotations

from pakunoda.research.structural.signatures.schema import (
    FieldConstraint,
    FieldConstraintKind,
    SSLSignature,
)

# ---------------------------------------------------------------------------
# init_task (task_struct where comm == "swapper/0" and pid == 0)
# ---------------------------------------------------------------------------

INIT_TASK = SSLSignature(
    name="init_task",
    struct_type="task_struct",
    description="Idle task (PID 0, comm='swapper/0')",
    min_size=4096,
    max_size=16384,
    anchor_string=b"swapper/0\x00",
    constraints=(
        FieldConstraint(
            offset_range=(0, 0),
            size=8,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"min": 0, "max": 0x7FFF},
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(1600, 2400),
            size=16,
            kind=FieldConstraintKind.STRING_MATCH,
            params={"pattern": b"swapper/0\x00"},
            required=True,
            entropy_bits=56.0,
        ),
        FieldConstraint(
            offset_range=(800, 1200),
            size=4,
            kind=FieldConstraintKind.EXACT_VALUE,
            params={"value": 0},  # pid == 0
            required=True,
            entropy_bits=32.0,
        ),
        FieldConstraint(
            offset_range=(16, 64),
            size=0,  # pointer_size
            kind=FieldConstraintKind.KERNEL_VA,
            required=False,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(600, 1000),
            size=0,
            kind=FieldConstraintKind.LIST_HEAD,
            params={"field": "tasks"},
            required=False,
            entropy_bits=32.0,
        ),
    ),
    min_match_ratio=0.6,
)

# ---------------------------------------------------------------------------
# module_entry (struct module with name as printable ASCII)
# ---------------------------------------------------------------------------

MODULE_ENTRY = SSLSignature(
    name="module_entry",
    struct_type="module",
    description="Loaded kernel module descriptor",
    min_size=256,
    max_size=1024,
    constraints=(
        FieldConstraint(
            offset_range=(0, 16),
            size=0,
            kind=FieldConstraintKind.LIST_HEAD,
            params={"field": "list"},
            required=True,
            entropy_bits=32.0,
        ),
        FieldConstraint(
            offset_range=(16, 80),
            size=56,
            kind=FieldConstraintKind.PRINTABLE_ASCII,
            params={"min_len": 2, "max_len": 55},
            required=True,
            entropy_bits=56.0,
        ),
        FieldConstraint(
            offset_range=(256, 512),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "module_core"},
            required=False,
            entropy_bits=16.0,
        ),
    ),
    min_match_ratio=0.6,
)

# ---------------------------------------------------------------------------
# cred (struct cred with uid/gid fields)
# ---------------------------------------------------------------------------

CRED = SSLSignature(
    name="cred",
    struct_type="cred",
    description="Credentials structure (uid/gid/capabilities)",
    min_size=128,
    max_size=256,
    anchor_string=None,
    constraints=(
        FieldConstraint(
            offset_range=(0, 8),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"min": 1, "max": 0xFFFF},  # atomic_t usage count
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(4, 8),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"min": 0, "max": 65535},  # uid
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(8, 12),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"min": 0, "max": 65535},  # gid
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(12, 16),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"min": 0, "max": 65535},  # suid
            required=False,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(16, 20),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"min": 0, "max": 65535},  # sgid
            required=False,
            entropy_bits=16.0,
        ),
    ),
    min_match_ratio=0.6,
)

# ---------------------------------------------------------------------------
# mm_struct (memory descriptor)
# ---------------------------------------------------------------------------

MM_STRUCT = SSLSignature(
    name="mm_struct",
    struct_type="mm_struct",
    description="Memory descriptor for a process",
    min_size=512,
    max_size=2048,
    constraints=(
        FieldConstraint(
            offset_range=(0, 32),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "mmap"},
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(32, 96),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "pgd"},
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(96, 160),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"min": 0, "max": 0x100000},  # map_count
            required=False,
            entropy_bits=12.0,
        ),
    ),
    min_match_ratio=0.6,
)

# ---------------------------------------------------------------------------
# dentry (directory entry with d_name as printable ASCII)
# ---------------------------------------------------------------------------

DENTRY = SSLSignature(
    name="dentry",
    struct_type="dentry",
    description="Directory entry cache node",
    min_size=128,
    max_size=512,
    anchor_string=b"/\x00",
    constraints=(
        FieldConstraint(
            offset_range=(0, 16),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"min": 0, "max": 0xFFFF},  # d_flags
            required=False,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(16, 64),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "d_parent"},
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(32, 80),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "d_inode"},
            required=False,
            entropy_bits=16.0,
        ),
    ),
    min_match_ratio=0.6,
)

# ---------------------------------------------------------------------------
# inode (index node)
# ---------------------------------------------------------------------------

INODE = SSLSignature(
    name="inode",
    struct_type="inode",
    description="VFS inode",
    min_size=256,
    max_size=1024,
    constraints=(
        FieldConstraint(
            offset_range=(0, 16),
            size=2,
            kind=FieldConstraintKind.NONZERO,
            params={"field": "i_mode"},
            required=True,
            entropy_bits=1.0,
        ),
        FieldConstraint(
            offset_range=(32, 96),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"min": 0, "max": 65535, "field": "i_uid"},
            required=False,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(64, 128),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "i_sb"},
            required=False,
            entropy_bits=16.0,
        ),
    ),
    min_match_ratio=0.5,
)

# ---------------------------------------------------------------------------
# file (struct file)
# ---------------------------------------------------------------------------

FILE_STRUCT = SSLSignature(
    name="file_struct",
    struct_type="file",
    description="Open file descriptor",
    min_size=128,
    max_size=512,
    constraints=(
        FieldConstraint(
            offset_range=(0, 32),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "f_path.dentry"},
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(32, 64),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "f_inode"},
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(64, 128),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "f_op"},
            required=False,
            entropy_bits=16.0,
        ),
    ),
    min_match_ratio=0.6,
)

# ---------------------------------------------------------------------------
# vm_area_struct
# ---------------------------------------------------------------------------

VM_AREA_STRUCT = SSLSignature(
    name="vm_area_struct",
    struct_type="vm_area_struct",
    description="Virtual memory area descriptor",
    min_size=128,
    max_size=512,
    constraints=(
        FieldConstraint(
            offset_range=(0, 8),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "vm_start"},
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(8, 16),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "vm_end"},
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(32, 64),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "vm_mm"},
            required=False,
            entropy_bits=16.0,
        ),
    ),
    min_match_ratio=0.6,
)

# ---------------------------------------------------------------------------
# fs_struct
# ---------------------------------------------------------------------------

FS_STRUCT = SSLSignature(
    name="fs_struct",
    struct_type="fs_struct",
    description="Filesystem information for a process",
    min_size=32,
    max_size=128,
    constraints=(
        FieldConstraint(
            offset_range=(0, 8),
            size=4,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"min": 1, "max": 0xFFFF},  # users count
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(16, 48),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "root.dentry"},
            required=True,
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(32, 64),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "pwd.dentry"},
            required=False,
            entropy_bits=16.0,
        ),
    ),
    min_match_ratio=0.6,
)

# ---------------------------------------------------------------------------
# net_device (network device with printable name)
# ---------------------------------------------------------------------------

NET_DEVICE = SSLSignature(
    name="net_device",
    struct_type="net_device",
    description="Network device descriptor",
    min_size=512,
    max_size=4096,
    anchor_string=b"lo\x00",
    constraints=(
        FieldConstraint(
            offset_range=(0, 16),
            size=16,
            kind=FieldConstraintKind.PRINTABLE_ASCII,
            params={"min_len": 1, "max_len": 15, "field": "name"},
            required=True,
            entropy_bits=56.0,
        ),
        FieldConstraint(
            offset_range=(256, 512),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"field": "netdev_ops"},
            required=False,
            entropy_bits=16.0,
        ),
    ),
    min_match_ratio=0.5,
)

# ---------------------------------------------------------------------------
# mount (filesystem mount point)
# ---------------------------------------------------------------------------

MOUNT_HASHTABLE = SSLSignature(
    name="mount_hashtable",
    struct_type="mount",
    description="Filesystem mount point entry",
    min_size=128,
    max_size=1024,
    constraints=(
        FieldConstraint(
            offset_range=(0, 64),
            size=0,
            kind=FieldConstraintKind.LIST_HEAD,
            params={"description": "mnt_hash list"},
            entropy_bits=32.0,
        ),
        FieldConstraint(
            offset_range=(32, 128),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"description": "mnt_parent pointer"},
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(64, 192),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"description": "mnt_mountpoint dentry pointer"},
            entropy_bits=16.0,
        ),
    ),
    min_match_ratio=0.6,
)


# ---------------------------------------------------------------------------
# init_net (initial network namespace)
# ---------------------------------------------------------------------------

INIT_NET = SSLSignature(
    name="init_net",
    struct_type="net",
    description="Initial network namespace (contains loopback device)",
    min_size=256,
    max_size=4096,
    constraints=(
        FieldConstraint(
            offset_range=(0, 32),
            size=4,
            kind=FieldConstraintKind.NONZERO,
            params={"description": "net.count refcount"},
            entropy_bits=1.0,
        ),
        FieldConstraint(
            offset_range=(64, 256),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"description": "loopback_dev pointer"},
            entropy_bits=16.0,
        ),
    ),
    anchor_string=b"lo\x00",
    min_match_ratio=0.5,
)


# ---------------------------------------------------------------------------
# sock (network socket)
# ---------------------------------------------------------------------------

SOCK = SSLSignature(
    name="sock",
    struct_type="sock",
    description="Network socket structure",
    min_size=256,
    max_size=2048,
    constraints=(
        FieldConstraint(
            offset_range=(0, 32),
            size=0,
            kind=FieldConstraintKind.KERNEL_VA,
            params={"description": "sk_node.next pointer"},
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(16, 64),
            size=2,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={"min": 0, "max": 45, "description": "sk_family (AF_INET=2, AF_INET6=10, etc.)"},
            entropy_bits=16.0,
        ),
        FieldConstraint(
            offset_range=(32, 128),
            size=2,
            kind=FieldConstraintKind.BOUNDED_INT,
            params={
                "min": 0,
                "max": 263,
                "description": "sk_type (SOCK_STREAM=1, SOCK_DGRAM=2, etc.)",
            },
            entropy_bits=16.0,
        ),
    ),
    min_match_ratio=0.6,
)

# ---------------------------------------------------------------------------
# Collected signatures for matcher
# ---------------------------------------------------------------------------

ALL_SIGNATURES: tuple[SSLSignature, ...] = (
    INIT_TASK,
    MODULE_ENTRY,
    CRED,
    MM_STRUCT,
    DENTRY,
    INODE,
    FILE_STRUCT,
    VM_AREA_STRUCT,
    FS_STRUCT,
    NET_DEVICE,
    MOUNT_HASHTABLE,
    INIT_NET,
    SOCK,
)
