# Raw dumps and containers

Pakunoda reads four kinds of memory image directly. Nothing needs converting
first. It decides the format from the file's content, plus one rule based on the
file name for VMware.

| Format | How it is recognised | Address mapping |
|---|---|---|
| Raw | anything that matches nothing below | file offset = physical address |
| LiME | `EMiL` magic at offset 0 | one 32-byte header per physical range |
| ELF core | `\x7fELF` at offset 0; 32-bit and 64-bit, either byte order | `PT_LOAD` program headers |
| VMware `.vmem` | a `.vmss` or `.vmsn` file next to the `.vmem` | the checkpoint's region table |

`pakunoda info <dump>` prints the format it chose and the physical segments. Check
it before trusting any offset. The outputs on this page are illustrative.

```console
$ pakunoda info memory.vmem --no-banner
Dump: memory.vmem
  Format: VMware vmem
  Size: 4.00 GB (4,294,967,296 bytes)
  Segments: 2, 4.00 GB of physical memory
    [0] 0x000000000000-0x0000c0000000  3.00 GB
    [1] 0x000100000000-0x000140000000  1.00 GB
```

## ELF cores without physical addresses

A `/proc/kcore` capture from a kernel before v4.11, including a 32-bit one, sets
every [`p_paddr`](https://elixir.bootlin.com/linux/v4.10/source/fs/proc/kcore.c#L376)
to zero and describes only virtual addresses. From v4.11 the kernel writes
[`p_paddr`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/kcore.c#L405) for
RAM segments. When every `p_paddr` is zero and every `p_vaddr` is set, Pakunoda
anchors the segments on the lowest `p_vaddr` and says so
([`_direct_map_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L542)).
That address is the kernel's direct-map base. Only the segments contiguous with that base, the direct map, count as RAM. Vmalloc
and module space stay readable but are not reported as physical memory.

```console
$ pakunoda info kcore.img --no-banner
pakunoda.core.memory_dump: ELF core carries no p_paddr; anchoring 2 PT_LOAD segments on the lowest p_vaddr 0xc0000000. ...
Dump: kcore.img
  Format: ELF core
  Size: 1016.00 MB (1,065,349,120 bytes)
  Segments: 1, 255.94 MB of physical memory
    [0] 0x000000000000-0x00000fff0000  255.94 MB
  Also readable: 1 further segment(s) that are not RAM (vmalloc/module space)
```

## VMware: keep the `.vmsn` beside the `.vmem`

A `.vmem` has no header. When guest RAM is larger than the space below the PCI
hole, the file stores the pieces back to back, so file offset stops being the
physical address above that hole. The region table that says where each piece
belongs is in the `.vmss` (suspend) or `.vmsn` (snapshot) file. Copy it with the
`.vmem` under the same base name. Without it the `.vmem` is read as raw, and reads
above the hole are wrong.

## Opening the same image in Volatility 3

Volatility's `-f` lets its automagic detect the container, so it needs one it can
recognise.

| Image | Volatility 3 option |
|---|---|
| LiME, ELF core | `-f memdump.lime` |
| VMware `.vmem` with its `.vmsn`/`.vmss` beside it | `-f memory.vmem` |
| Headerless raw | `--single-location "file:///abs/path/memdump.img"` |

```bash
python vol.py -s symbols --single-location "file:///cases/memdump.img" linux.lsmod.Lsmod
```

`pakunoda extract` prints a ready-made `vol -f ...` line. For a headerless raw
image, replace its `-f` with `--single-location` as shown above.
