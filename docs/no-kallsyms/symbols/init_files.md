---
kernel_ref: v6.12
regimes: [BTF, KALLSYMS_ALL=n, KALLSYMS=n, no-BTF]
arch: [x86_64, aarch64, x86_32]
technique: [pointer chain]
source:
  - src/pakunoda/symbol_synthesis/pointer_chains.py
  - src/pakunoda/recovery/layout/derived.py
  - src/pakunoda/pipeline_stages/layout_leg.py
  - src/pakunoda/donor_data_symbols.py
tests:
  - tests/unit/test_pipeline_pointer_following.py
  - tests/unit/recovery/layout/test_derived.py
  - tests/unit/test_donor_data_symbols.py
---

# `init_files`

The idle task uses the file table `init_files`. Volatility 3's `LinuxStacker` needs its address
to determine the KASLR shift (see `core/vol3_contract.py`). If the profile lacks this symbol,
the stacker fails before a plugin can run.

## At a glance

| | |
|---|---|
| Kernel object | `struct files_struct init_files` defined in [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) |
| Used when | Kallsyms omits `init_files`. With `CONFIG_KALLSYMS_ALL=n`, the table contains only text symbols and, from v6.10, the section markers [`__start_`](https://elixir.bootlin.com/linux/v6.10/source/scripts/kallsyms.c#L223) and `__stop_`. With `CONFIG_KALLSYMS=n`, there is no table. |
| Architectures | The BTF method applies to any supported architecture with the required type information. Rule E′ applies to x86_64, aarch64 and x86_32. Any architecture with a donor profile can use the donor method, which the tests exercise on x86_32. |
| Kernel versions | All releases from 2.6.14 onwards, including 2.6.26, have the embedded [`fdtab`](https://elixir.bootlin.com/linux/v2.6.14/source/include/linux/file.h#L39). Rule E′ requires at least 2.6.20 on 32-bit kernels or 2.6.17 on 64-bit kernels. |
| Pakunoda function | `symbol_synthesis.pointer_chains.recover_init_files`, `recovery.layout.derived.derive_init_files`, `donor_data_symbols.derive_donor_data_symbols` |

## What it is in the kernel

The kernel defines [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454)
as a static instance of
[`files_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L38). The
initialiser of [`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65)
stores its address in
[`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126), i.e.
[`task_struct.files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144).

Two pointers in `init_files` refer to members of the same object. The first,
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456), points to the embedded
[`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L457). Its
[`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L458) is
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24)
(`BITS_PER_LONG`), and the second pointer,
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459), points to the embedded
[`fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56).

The position of these members gives Pakunoda a way to identify the object. Immediately after
[`files_struct.fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46)
lies
[`files_struct.fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47).
This [`fdtable`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L26)
starts with
[`fdtable.max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27)
and [`fdtable.fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28).

Linux 2.6.26 already uses the same initialiser for
[`init_files`](https://elixir.bootlin.com/linux/v2.6.26/source/fs/file.c#L414). In this version,
[`fdt`](https://elixir.bootlin.com/linux/v2.6.26/source/fs/file.c#L416) follows the reference
count directly, and the
[`files`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L160) entry
of the `INIT_TASK` macro sets the pointer in the boot task. Later kernels use
`init/init_task.c`.

The kernel has embedded
[`fdtab`](https://elixir.bootlin.com/linux/v2.6.14/source/include/linux/file.h#L39) since
2.6.14. Through 2.6.19, the table contains
[`max_fdset`](https://elixir.bootlin.com/linux/v2.6.19/source/include/linux/file.h#L36) between
`max_fds` and `fd`. Through 2.6.16, it also contains
[`next_fd`](https://elixir.bootlin.com/linux/v2.6.16/source/include/linux/file.h#L23). On 64-bit
kernels from 2.6.17 onwards, `max_fdset` fits in the padding after `max_fds` until its removal.
Thus, `fd` already lies at the next pointer-aligned offset in 2.6.17.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

All three methods are [gap-only](../../reference/glossary.md#gap-only). If an earlier source
supplied `init_files`, the merge retains that address.

1. **BTF** (`recover_init_files`). Read the word in `init_task` at the offset that BTF gives for
   `task_struct.files`. If the word contains a kernel pointer, Pakunoda
   [de-shifts](../../reference/glossary.md#de-shift) the value and publishes the address in the
   [link frame](../../reference/glossary.md#link-frame). The recovery of [`init_fs`](init_fs.md)
   and [`init_nsproxy`](init_nsproxy.md) includes a
   [residency gate](../../reference/glossary.md#residency-gate). This step omits that check.
2. **Rule E′ of the layout leg** (`derive_init_files`). If the image lacks BTF and kallsyms
   contains only text symbols, examine the window starting at `init_task`. Within the window,
   consider each non-zero, [image-placed](../../reference/glossary.md#image-placed) pointer
   whose target lies outside it. At an offset of at most 64 bytes (`FDT_REACH`) in the
   referenced object, `fdt` must point to the next word. There, the 32-bit field `max_fds` must
   equal `BITS_PER_LONG`. The next pointer, `fd`, must refer to an address less than 2048 bytes
   beyond `fdt` (`FD_ARRAY_REACH`). If exactly one candidate passes, `_adopt_layout_derivations`
   subtracts the slide and records the symbol and its evidence under
   [`synthesised_symbols`](../../reference/glossary.md#synthesized-symbols).
3. **Donor profile** (`donor_data_symbols.py`). This method runs only if Pakunoda could not
   parse a BTF table and the preceding legs did not complete the run (see
   [`_no_btf_type_legs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L185)).
   Using the banner as an anchor, Pakunoda translates the link address of `init_files` from the
   [donor](../../reference/glossary.md#donor) profile. At this address, `fdt` must point to the
   object's own `fdtab`. This reference also gives the
   [slide](../../reference/glossary.md#slide).

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart TD
    A{BTF parsed?} -->|yes| B(read init_task.files)
    B -->|kernel pointer| D[init_files, link frame]
    A -->|no: layout leg| E(image-placed words of init_task)
    E --> F{one fdt signature?}
    F -->|yes| D
    A -->|no, leg declined: donor| G(fdt names own fdtab)
    G -->|slide agrees| D
    B -->|no member or no pointer| X[declined]
    F -->|no| X
    G -->|no| X
```

## Details

The BTF method reads a single word, as described in
[`init_cred`'s BTF route](init_cred.md#btf-gives-the-offset-of-task_structcred). The layout leg
examines the same window of `init_task` as [rule C](init_cred.md#pinning-comm-without-btf). In
the following, we describe the checks specific to `init_files`. See
[Thresholds](../../reference/thresholds.md) for the constants.

![Three pointer words of init_task point into the kernel-image window. init_fs and init_nsproxy pass the residency gate. Pakunoda publishes init_files and init_net, the second hop, without the gate. If the fs word points at a slab fs_struct in the direct map, the gate withholds init_fs](../../assets/diagrams/init-task-pointer-fanout.svg)

### BTF route: one word, no residency gate

**What is read.** The function `btf_member_offset` obtains the byte offset of
[`task_struct.files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144)
from BTF. At this offset in `init_task`,
[`_PhysMemory.ptr`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/readers.py#L261)
reads one pointer-sized word. The reader masks the tag bits and requires a kernel virtual
address (see
[`decode_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/reads.py#L91)).
It treats NULL as a missing pointer.

**The check.** If the table lacks `task_struct.files` or the word fails the pointer check,
[`recover_init_files`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L244)
returns without recording a refusal. Otherwise, it publishes the address after subtracting the
slide. For a required symbol that remains unexplained,
[`_backstop`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py#L301)
reports *"'init_files' was not recovered and no step recorded why. This is a gap in this
module's own reporting rather than a statement about the dump: …"*.

!!! warning "What the BTF route does not check"
    The BTF method omits the check against the
    [kernel-image window](../../reference/glossary.md#kernel-image-window). It also reads no
    bytes at the address, so it checks neither `count` nor the `fdt -> fdtab` reference used by
    rule E′ and the donor method. In
    [`test_synthesizes_all_three_symbols_x86_64`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L240),
    `init_task.files` contains a [direct-map](../../reference/glossary.md#direct-map) address.
    The test expects this address minus the slide as the value of `init_files`.

    On a running kernel, the boot task's `files` pointer holds `&init_files`. What happens if
    the task identified as `init_task` is the idle task of another CPU? Since
    [`fork_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2694) passes only
    [`CLONE_VM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2698),
    [`copy_files`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1756) gives that
    task a separate table allocated by
    [`dup_fd`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1778). The BTF
    method then publishes the address of this slab object under the static name.

**Why this value.** The offset describes the layout of the kernel under examination. The check
needs no threshold.

**Worked example** (illustrative values). BTF places `files` at `+0x830`. The word at
`&init_task + 0x830` contains `0xffffffff82b3e180`. Subtracting the measured slide of
`0x1000000` gives the link address `0xffffffff81b3e180`.

**Pinned by.** The tests in
[`TestSynthesizeDataSymbols`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L237)
check the published address, the absence of the BTF member
([`test_missing_btf_fields_graceful`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L464))
and the rejection of a user-space address
([`test_non_kernel_va_pointer_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L484)).

### Rule E′: the one pointee that reads `fdt -> fdtab`

**What is read.** Without BTF, the layout leg cannot look up the offset of `files`. It uses the
same `init_task` window as [rule C](init_cred.md#pinning-comm-without-btf), with a maximum
length of [`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) bytes. The function
[`_in_image_words`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L222)
selects the non-zero, image-placed kernel addresses that point neither to `init_task` itself nor
into its window. For each such pointer, a single read requests `FDT_REACH` bytes plus three
words from the referenced object, i.e. 88 bytes on a 64-bit kernel.

**The check.** Let `P` denote the address of the object, `S` the pointer size and
`fdt = P + delta` the address of the pointer under examination. The function
[`_fdtab_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L411)
tries each pointer-aligned value of `delta` from 0 to 64 bytes inclusive. It returns the first
offset that satisfies all three conditions.

1. The kernel pointer at `fdt` equals `fdt + S`. It points to the next word.
2. The unsigned 32-bit value at `fdt + S` equals `8 × S`, i.e. 64 on a 64-bit kernel and 32 on
   x86_32.
3. The word at `fdt + 2S` contains a kernel pointer `fd` for which `fdt < fd < fdt + 2048`.

The function
[`derive_init_files`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L433)
requires exactly one candidate with a matching offset. Otherwise, it reports *"init_files: not
in kallsyms and expected 1 in-image pointer in init_task whose pointee holds the fdt -> fdtab
signature (fdt == &fdtab, max_fds == BITS_PER_LONG, fd interior), found N (…) of M in-image
pointer(s)"*.

Rule C stops at `comm`. Since the kernel declares `files` after
[`comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128), rule E′
must examine the entire window.

**Why these values.** The initialiser sets
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) to `&init_files.fdtab`. As
[`files_struct.fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47)
follows
[`files_struct.fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46)
directly, the pointer refers to the next word. The embedded table starts with
[`fdtable.max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27),
an `unsigned int` set to
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24)
(`BITS_PER_LONG`). At the next pointer-aligned offset,
[`fdtable.fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28)
contains the address of the first element of `init_files.fd_array` (see
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459)). This address lies further
into the same object. We use two heuristic bounds to test this layout.

- **Offset of `fdt`.** The limit [`FDT_REACH`](../../reference/thresholds.md#derived-fdt-reach)
  is 64 bytes, a heuristic bound, not calibrated. In v6.12,
  [`files_struct.count`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L42),
  a flag and the wait queue
  [`files_struct.resize_wait`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L44)
  precede `fdt`. On x86_64 without lock debugging or `PREEMPT_RT`, these members place `fdt` at
  offset 32. The i686 fixtures in `test_donor_data_symbols.py` use offsets of 4 bytes for 2.6.26
  and 20 bytes for 4.19. A larger spinlock can put `fdt` beyond the limit. On a 64-bit v6.12
  build with `CONFIG_DEBUG_LOCK_ALLOC`, for example, the
  [`dep_map`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/spinlock_types_raw.h#L21)
  member of the wait queue's spinlock increases the offset to at least 88 bytes. Rule E′ then
  misses the table. Increasing the limit also gives unrelated objects more opportunities to pass
  all three checks, in which case a second match prevents recovery.
- **Distance from `fdt` to the address in `fd`.** The limit
  [`FD_ARRAY_REACH`](../../reference/thresholds.md#derived-fd-array-reach) is 2048 bytes, a
  heuristic bound, not calibrated. Between `fdtab` and
  [`files_struct.fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56)
  lie a lock on a separate cache line, `next_fd` and three one-word bitmaps. On an SMP x86_64
  build without lock debugging or `PREEMPT_RT`, the array starts 128 bytes after `fdt`. A
  smaller limit could exclude a table with large locks or cache lines. A larger one would admit
  more nearby addresses outside the object.

![Rule E′ reads the first bytes of a files_struct pointee: fdt at +0x20 names the next word, and max_fds at +0x28 reads 64. fd at +0x30 points at fd_array, 0x80 bytes past fdt. Rule E′ does not count a decoy whose max_fds reads 32](../../assets/diagrams/files-struct-fdt-signature.svg)

**What rule E′ does not check.** Only three words determine whether an offset matches. The rule
skips `count`, the `close_on_exec` and `open_fds` pointers and the lock. For the address of the
object itself, the rule requires image placement. The function
[`image_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L216)
takes the lowest available `_text` or `_stext` address as the base. If neither symbol is
available, the architecture supplies the default window. The address must lie within the
resulting kernel-image window, and applying the
[image delta](../../reference/glossary.md#image-delta) must give a non-negative physical
address. On x86_32, this window lies within the direct map. A slab object in the window can
therefore pass the placement check.

**Worked example** (illustrative values, x86_64). The word at `init_task+0x830` contains
`P = 0xffffffff82b3e180`. For `delta = 0x20`, the pointer at `P + 0x20` contains
`0xffffffff82b3e1a8`, i.e. `P + 0x28`. The 32-bit value at this address is 64. At `P + 0x30`,
the pointer contains `0xffffffff82b3e220`, which lies `0x80` bytes beyond `fdt`.

No other image-placed word in the window passes. Thus, `P` gives the address of `init_files`. As
in [rule C](init_cred.md#rule-c-the-one-pair-below-comm-whose-pointee-opens-with-a-counter), the
function
[`_adopt_layout_derivations`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L459)
subtracts the slide and records the following evidence.

```text
init_task+0x830 == 0xffffffff82b3e180: fdt at +0x20 points at the next word, max_fds == 64, fd interior (1 of 6 in-image pointers)
```

**Pinned by.** In
[`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L515),
`test_init_files_is_the_fdt_signature` checks the signature on x86_64 and x86_32. The test
`test_init_files_evidence_is_stable` checks the evidence line. Two tests cover an incorrect
`max_fds`. The first, `test_fdtab_offset_finds_fdt_and_rejects_wrong_max_fds`, verifies the
single 88-byte read and the rejection. The second,
`test_init_files_decoy_with_wrong_max_fds_is_not_counted`, checks that the rule still selects
the valid table in the presence of the decoy. Finally, `test_two_files_signatures_are_refused`
covers two matching signatures.

### Donor route: `fdt` names its own `fdtab`

**What is read.** The donor profile gives the link address of `init_files` and the offsets of
`files_struct.fdt` and `files_struct.fdtab`. Since the image is contiguous in both address
frames, the distance from `linux_banner` is the same in each. Pakunoda therefore computes
`phys(X) = banner_phys + (X_link - banner_link)`. At `init_files + offsetof(fdt)`,
[`_witness_displacement`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L210)
reads one pointer without masking it.

**The check.** From this pointer, Pakunoda calculates the slide as
`stored - (link_va + offsetof(fdtab))` (see
[`SelfReference.displacement`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L96)).
If available, the reference in `init_mm.mmlist` supplies a second measurement. The function
[`_agreed_slide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L230)
requires all measured displacements to agree. Their common value must be a non-negative multiple
of the page size. If Pakunoda also measured the slide when it de-shifted kallsyms, that
measurement must agree as well.

The function
[`_confirm_self_reference`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L326)
accepts `init_files` only if its own measurement equals the agreed slide. Volatility adds the
slide itself, so Pakunoda retains the donor's link address. The method fills gaps only. Unless
Pakunoda can establish that the live symbols are in the
[link frame](../../reference/glossary.md#link-frame), it withholds all the donor addresses. With
a measured slide of zero, the link and runtime frames coincide.

**Why this value.** The expected pointer depends on the address of the object. Thus, a match
checks the proposed address as well as the layout. Volatility's stacker also requires a
page-aligned KASLR shift.

**Worked example.** The test uses measurements from a Debian 4.19 i686 kernel. The donor gives
`0xc18c5380` for `init_files` and offsets of 20 and 24 bytes for `fdt` and `fdtab`,
respectively. In memory, `fdt` contains `0xc58c5398`. Subtracting the expected link address
gives `0xc58c5398 - (0xc18c5380 + 24) = 0x4000000`. Since `init_mm.mmlist` gives the same slide,
Pakunoda adopts `0xc18c5380` for `init_files`.

**Pinned by.** The tests in
[`TestDerivationOnAVerifiedSlide`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py#L302)
check the slide obtained from the two self-references, the published link address and the
reference to `fdtab` in the evidence. See
[`TestRefusals`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py#L368)
for conflicting, unaligned and negative slides.

## Why the answer is unique

The BTF method reads a single word at a specified offset. If kallsyms also supplies an address,
the merge retains that value. A difference between the two addresses triggers a *"Symbol base
disagreement"* warning.

Rule E′ checks an address that depends on the candidate itself. The pointer `fdt` must point to
the very next word, where the embedded `fdtable` starts. As the docstring of `derive_init_files`
explains, exactly one pointer in the whole window must lead to this layout. A text-only symbol
table can leave the window at its full length of 16 KiB, which can include static objects after
`init_task`. We cannot stop at `comm` because the declaration of `files` follows it.

With a donor, the address of `fdtab` again depends on that of `init_files`. The displacement
must agree with the measurements from `init_mm.mmlist` and the kallsyms de-shift whenever they
are available.

### When it declines

- **BTF.** If the table lacks `task_struct.files` or the word fails the kernel pointer check,
  the step gives no reason. For a required symbol, the synthesis backstop then reports
  *"'init_files' was not recovered and no step recorded why. …"*.
- **Rule E′.** If the table lacks `init_task`, the rule reports *"init_files: not in kallsyms
  and init_task is not in kallsyms to derive it from"*.
- If no candidate passes or several do, the message reads *"init_files: not in kallsyms and
  expected 1 in-image pointer in init_task whose pointee holds the fdt -> fdtab signature (fdt
  == &fdtab, max_fds == BITS_PER_LONG, fd interior), found N (…) of M in-image pointer(s)"*.
- **Donor profile.** Without a banner anchor or an agreed slide, Pakunoda rejects the entire
  derivation. If the donor supplies no address, the reason is *"donor states no address for
  init_files"*. If the donor gives an address but the pointer there is unreadable,
  `init_mm.mmlist` can still supply the slide. In this case, only `init_files` fails the
  self-reference check. Pakunoda reports *"init_files at donor address … could not be verified
  at slide …"*.

See [regimes](../../how-it-works/regimes.md), the
[init_task explainer](../../how-it-works/init-task.md) and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)
- [`donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py)
- [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py)
- [`recovery/layout/test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
- [`test_donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py)
