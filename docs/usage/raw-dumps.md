# Raw dumps and containers

Pakunoda reads four memory image formats without prior conversion. It identifies the format from
the file contents. For VMware images, it also checks the file names.

| Format | How it is recognised | Address mapping |
|---|---|---|
| Raw | none of the other formats matches | file offset = physical address |
| [LiME](../reference/glossary.md#lime) | `EMiL` magic at offset 0 | one 32-byte header per physical range |
| [ELF core](../reference/glossary.md#elf-core) | `\x7fELF` at offset 0 (32-bit or 64-bit, either [byte order](../reference/glossary.md#byte-order)) | `PT_LOAD` program headers |
| VMware `.vmem` | a `.vmss` or `.vmsn` file next to the `.vmem` | the checkpoint's region table |

Before you interpret an offset, run `pakunoda info <dump>` and check the detected format and
physical segments. The examples on this page show illustrative output.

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

Before v4.11, `/proc/kcore` records only virtual addresses. Every
[`p_paddr`](https://elixir.bootlin.com/linux/v4.10/source/fs/proc/kcore.c#L376) is zero,
including on 32-bit kernels. Starting with v4.11, the kernel sets
[`p_paddr`](https://elixir.bootlin.com/linux/v6.12/source/fs/proc/kcore.c#L405-L409) to the
physical address for RAM and kernel text, and to `-1` for all other segments (see
[`p_paddr`](https://elixir.bootlin.com/linux/v4.11/source/fs/proc/kcore.c#L377-L380) in v4.11).

If every `p_paddr` is zero and every `p_vaddr` is set, Pakunoda uses the lowest `p_vaddr` as the
kernel's [direct-map](../reference/glossary.md#direct-map) base and reports this assumption
([`_direct_map_base`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/memory_dump.py#L542)).
Only segments contiguous with that base count as RAM. You can still read vmalloc and module
space, although Pakunoda excludes them from the physical memory ranges.

On arm64 kernels before v4.11, vmalloc space ends below the direct map
([`VMALLOC_END`](https://elixir.bootlin.com/linux/v4.10/source/arch/arm64/include/asm/pgtable.h#L34)).
The lowest address therefore falls in module or vmalloc space. In this case, Pakunoda reports
incorrect physical ranges.

If at least one `p_paddr` is non-zero, Pakunoda uses all the recorded values. For `/proc/kcore`
captures from v4.11 onwards, `pakunoda info` therefore also lists segments with `-1` as physical
memory.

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

A `.vmem` file has no header. If guest RAM extends beyond the PCI hole, VMware stores the
regions on either side of the hole consecutively. Above the hole, the file offset therefore
differs from the physical address.

The `.vmss` (suspend) or `.vmsn` (snapshot) file contains the region table that maps each part
of the image to its physical address. Copy this file together with the `.vmem` and keep the same
base name for both. Without the table, Pakunoda treats the image as raw and reads the wrong data
above the hole.

## Opening the same image in Volatility 3

When you pass `-f`, Volatility relies on its automagic to recognise the container. Choose the
option that matches your image.

| Image | Volatility 3 option |
|---|---|
| LiME, ELF core | `-f memdump.lime` |
| VMware `.vmem` with its `.vmsn`/`.vmss` beside it | `-f memory.vmem` |
| Headerless raw | `--single-location "file:///abs/path/memdump.img"` |

```bash
python vol.py -s symbols --single-location "file:///cases/memdump.img" linux.lsmod.Lsmod
```

`pakunoda extract` prints an example command that uses `vol -f ...`. For a headerless raw image,
replace `-f` and its argument with `--single-location` and the file URL shown above.
