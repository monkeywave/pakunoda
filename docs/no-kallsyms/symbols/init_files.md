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

The file table of the idle task. Volatility 3's `LinuxStacker` takes its address while it
settles the KASLR shift (`core/vol3_contract.py`), so a profile without it fails before any
plugin runs.

## At a glance

| | |
|---|---|
| Kernel object | `struct files_struct init_files` defined in [`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) |
| Used when | kallsyms does not name it: a `CONFIG_KALLSYMS_ALL=n` table holds only text symbols and, from v6.10, [`__start_`](https://elixir.bootlin.com/linux/v6.10/source/scripts/kallsyms.c#L223)/`__stop_` section markers, and a `CONFIG_KALLSYMS=n` kernel has no table |
| Architectures | x86_64 and aarch64 through BTF. Through rule E′, any architecture the layout leg runs on (x86_64, aarch64, x86_32). Through the donor route, any architecture with a donor profile; the tests exercise it on x86_32 |
| Kernel versions | every release from 2.6.14, which added [`fdtab`](https://elixir.bootlin.com/linux/v2.6.14/source/include/linux/file.h#L39), so 2.6.26 is included. Rule E′ needs 2.6.20 or later, or 2.6.17 or later on a 64-bit kernel |
| Pakunoda function | `symbol_synthesis.pointer_chains.recover_init_files`, `recovery.layout.derived.derive_init_files`, `donor_data_symbols.derive_donor_data_symbols` |

## What it is in the kernel

[`init_files`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L454) is a static
[`files_struct`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L38).
[`init_task`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L65) points at it
through [`files`](https://elixir.bootlin.com/linux/v6.12/source/init/init_task.c#L126), the
[`task_struct.files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144)
member.

Its initialiser makes the object point into itself.
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) is set to the address of
the embedded [`fdtab`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L457), whose
[`max_fds`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L458) is
[`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24)
(`BITS_PER_LONG`) and whose [`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459)
points at the embedded
[`fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56). In the
struct, [`files_struct.fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46)
is immediately followed by
[`files_struct.fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47),
a [`fdtable`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L26) that opens
with [`fdtable.max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27)
and [`fdtable.fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28).
Pakunoda uses that self-reference as its signature.

The shape is old. In 2.6.26 the same initialiser sits in
[`init_files`](https://elixir.bootlin.com/linux/v2.6.26/source/fs/file.c#L414), with
[`fdt`](https://elixir.bootlin.com/linux/v2.6.26/source/fs/file.c#L416) directly after the
count. The
[`files`](https://elixir.bootlin.com/linux/v2.6.26/source/include/linux/init_task.h#L160) line of
the `INIT_TASK` macro, not `init/init_task.c`, wires the boot task to it.

The embedded [`fdtab`](https://elixir.bootlin.com/linux/v2.6.14/source/include/linux/file.h#L39)
first appears in 2.6.14. Up to 2.6.19 the table holds
[`max_fdset`](https://elixir.bootlin.com/linux/v2.6.19/source/include/linux/file.h#L36) between
`max_fds` and `fd`, and up to 2.6.16 also
[`next_fd`](https://elixir.bootlin.com/linux/v2.6.16/source/include/linux/file.h#L23). On a 64-bit
kernel from 2.6.17, `max_fdset` fills the padding after `max_fds`, so `fd` is still the next
pointer-aligned word.

![init_task's words matched against named symbol addresses, each match pinning one task_struct member](../../assets/diagrams/init-task-words.svg)

## How Pakunoda finds it

Three routes exist. Each is [gap-only](../../reference/glossary.md#gap-only): it never replaces a
name that an earlier source supplied.

1. **BTF route** (`recover_init_files`). BTF gives the offset of `task_struct.files`. The route
   reads the word at that offset in `init_task`. If the word is a kernel pointer, the route
   [de-shifts](../../reference/glossary.md#de-shift) it into the
   [link frame](../../reference/glossary.md#link-frame) and publishes it. Unlike
   its siblings [`init_fs`](init_fs.md) and [`init_nsproxy`](init_nsproxy.md), this route applies
   no [residency gate](../../reference/glossary.md#residency-gate).
2. **Layout-leg route, rule E′** (`derive_init_files`). With no BTF and a text-only kallsyms, the
   leg reads a window at `init_task`. Every non-zero,
   [image-placed](../../reference/glossary.md#image-placed) word in it that points neither at
   `init_task` nor into the window is a candidate. A candidate survives when its pointee holds,
   at an offset of at most 64 bytes (`FDT_REACH`), a word `fdt` that names the next word. A
   32-bit `max_fds` equal to `BITS_PER_LONG` must follow it, then an `fd` pointer that lands less
   than 2048 bytes past `fdt` (`FD_ARRAY_REACH`). Exactly one candidate
   must survive, and `_adopt_layout_derivations` then de-shifts it and records it under
   [`synthesised_symbols`](../../reference/glossary.md#synthesized-symbols) with its evidence line.
3. **Donor route** (`donor_data_symbols.py`). It runs only when no BTF table parsed and the legs
   before it did not complete the run
   ([`_no_btf_type_legs`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/no_btf.py#L185)).
   With a [donor](../../reference/glossary.md#donor) profile, Pakunoda translates the donor's link
   address for `init_files` through the banner anchor. `fdt` at that address must point at the
   object's own `fdtab`, which also measures the [slide](../../reference/glossary.md#slide).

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

The three routes share nothing but the target. The BTF route reads one word, the way
[`init_cred`'s BTF route](init_cred.md#btf-gives-the-offset-of-task_structcred) does, and the
layout leg reads the same `init_task` window as [rule C](init_cred.md#pinning-comm-without-btf).
The subsections below cover what is specific to `init_files`. The constants link to their rows
in [Thresholds](../../reference/thresholds.md).

![Three pointer words of init_task point into the kernel-image window. init_fs and init_nsproxy pass the residency gate. Pakunoda publishes init_files and init_net, the second hop, without the gate. If the fs word points at a slab fs_struct in the direct map, the gate withholds init_fs](../../assets/diagrams/init-task-pointer-fanout.svg)

### BTF route: one word, no residency gate

**What is read.** The byte offset of
[`task_struct.files`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1144),
taken from BTF by `btf_member_offset` exactly as the pilot describes. Then one pointer-sized word
at `init_task` plus that offset, read through
[`_PhysMemory.ptr`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/readers.py#L261).
That reader masks tag bits, requires a kernel virtual address
([`decode_pointer`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/core/reads.py#L91))
and treats NULL as no pointer.

**The check.** [`recover_init_files`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py#L244)
returns without a word when BTF has no `task_struct.files` or the word is not a kernel pointer.
Otherwise it publishes the de-shifted value. That is the whole check. The step files no refusal
of its own. The synthesis backstop
([`_backstop`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/synthesis.py#L301))
then reports the absence: *"'init_files' was not recovered and no step recorded why. This is a gap
in this module's own reporting rather than a statement about the dump: …"*.

!!! warning "What the BTF route does not check"
    The route does not test the address against the
    [kernel-image window](../../reference/glossary.md#kernel-image-window). It reads nothing
    at the pointee: not `count`, and not the `fdt -> fdtab` self-reference that rule E′ and the
    donor route rely on. A unit test pins this. In
    [`test_synthesizes_all_three_symbols_x86_64`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L240)
    `init_task.files` holds a [direct-map](../../reference/glossary.md#direct-map) address, and
    the test expects that address, de-shifted by the slide, as `init_files`.

    On a running kernel the boot task's `files` is `&init_files`, so the read is correct when
    `init_task` is. The read is wrong when the task is another CPU's idle task.
    [`fork_idle`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2694) passes only
    [`CLONE_VM`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L2698), so
    [`copy_files`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1756) gives that
    task its own table from [`dup_fd`](https://elixir.bootlin.com/linux/v6.12/source/kernel/fork.c#L1778),
    a slab object. The BTF route then publishes that slab address under the static name.

**Why this value.** No threshold is involved. The offset is the build's own statement about its
layout.

**Worked example** (illustrative values). BTF places `files` at `+0x830`. The word at
`&init_task + 0x830` reads `0xffffffff82b3e180`. With a measured slide of `0x1000000` the
published link-frame address is `0xffffffff81b3e180`.

**Pinned by.** [`TestSynthesizeDataSymbols`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L237):
the published value, a missing BTF member
([`test_missing_btf_fields_graceful`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L464))
and a user-space word rejected
([`test_non_kernel_va_pointer_rejected`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py#L484)).

### Rule E′: the one pointee that reads `fdt -> fdtab`

**What is read.** Without BTF the leg does not know the offset of `files`. It reads the same
`init_task` window that [rule C](init_cred.md#pinning-comm-without-btf) reads, at most
[`WINDOW_CAP`](../../reference/thresholds.md#layout-window-cap) bytes. Every word of it that passes
[`_in_image_words`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L222)
is a candidate: non-zero, a kernel virtual address, image-placed, and neither `&init_task` nor an
address inside the window. For each candidate the leg reads `FDT_REACH` bytes plus three words
of the pointee in one call, 88 bytes on a 64-bit kernel.

**The check.** [`_fdtab_offset`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L411)
tries each pointer-aligned offset `delta` from 0 to 64 bytes, both included, as the position of
`fdt`. With `P` the pointee, `S` the pointer size and `fdt = P + delta`, the offset matches when
all three hold:

1. the word at `fdt` is a kernel pointer equal to `fdt + S`, the address of the next word;
2. the unsigned 32-bit value at `fdt + S` equals `8 × S` (64 on a 64-bit kernel, 32 on x86_32);
3. the word at `fdt + 2S` is a kernel pointer `fd` with `fdt < fd < fdt + 2048`.

[`derive_init_files`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py#L433)
keeps every candidate with a matching offset. Exactly one must survive. Otherwise it refuses with
*"init_files: not in kallsyms and expected 1 in-image pointer in init_task whose pointee holds the
fdt -> fdtab signature (fdt == &fdtab, max_fds == BITS_PER_LONG, fd interior), found N (…) of M
in-image pointer(s)"*. Rule C bounds its search at `comm`. Rule E′ does not, because `files` is
declared after [`comm`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/sched.h#L1128)
and the signature alone has to single out one pointee across the whole window.

**Why these values.** The three tests restate the static initialiser.
[`fdt`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L456) is
`&init_files.fdtab`, and [`files_struct.fdtab`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L47)
is declared right after [`files_struct.fdt`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L46),
so `fdt` names the next word. The first member of the embedded table is
[`fdtable.max_fds`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L27), an
`unsigned int` set to [`NR_OPEN_DEFAULT`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L24),
which is `BITS_PER_LONG`. The next pointer-aligned word is
[`fdtable.fd`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L28), set to
[`fd`](https://elixir.bootlin.com/linux/v6.12/source/fs/file.c#L459) `= &init_files.fd_array[0]`,
an address further into the same object. The two reaches are not derived:

- [`FDT_REACH`](../../reference/thresholds.md#derived-fdt-reach), 64 bytes, is a heuristic bound,
  not calibrated, on the offset of `fdt`. In v6.12
  [`files_struct.count`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L42),
  a flag and the wait queue
  [`files_struct.resize_wait`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L44)
  precede `fdt`, which puts it at 32 bytes on x86_64 without lock debugging or `PREEMPT_RT`. The
  unit-test fixtures in `test_donor_data_symbols.py` state `fdt` at 4 bytes on a 2.6.26 i686 build
  and at 20 bytes on a 4.19 i686 build. Too small, and a build whose spinlock grows with lock
  debugging pushes `fdt` out of reach, so rule E′ finds no survivor. A 64-bit
  `CONFIG_DEBUG_LOCK_ALLOC` build is already out of reach: the
  [`dep_map`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/spinlock_types_raw.h#L21)
  in the wait queue's spinlock puts `fdt` at 88 bytes or more in v6.12. Too large, and more
  unrelated objects get a chance to match all three tests by accident, so rule E′ can find two
  survivors and refuse.
- [`FD_ARRAY_REACH`](../../reference/thresholds.md#derived-fd-array-reach), 2048 bytes, bounds how far
  past `fdt` the `fd` pointer can lie. A heuristic bound, not calibrated. Between `fdtab` and
  [`files_struct.fd_array`](https://elixir.bootlin.com/linux/v6.12/source/include/linux/fdtable.h#L56)
  sit a lock on its own cache line, `next_fd` and three one-word bitmaps. On an SMP x86_64 build
  without lock debugging or `PREEMPT_RT`, this puts `fd` 128 bytes past `fdt`. Too small, and a
  build with large locks or cache lines loses `init_files`. Too large,
  and the third test stops telling an interior pointer from any nearby one.

![Rule E′ reads the first bytes of a files_struct pointee: fdt at +0x20 names the next word, and max_fds at +0x28 reads 64. fd at +0x30 points at fd_array, 0x80 bytes past fdt. Rule E′ does not count a decoy whose max_fds reads 32](../../assets/diagrams/files-struct-fdt-signature.svg)

**What rule E′ does not check.** It reads the three words above and nothing else: not `count`,
not the `close_on_exec`/`open_fds` pointers and not the lock. It tests only that the pointee
is image-placed. The pointee must lie inside the kernel-image window that
[`image_window`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/reads.py#L216) anchors at the lower of `_text`
and `_stext`. The [image delta](../../reference/glossary.md#image-delta) must also give it a
non-negative physical address. On x86_32 that window lies inside the direct map, so a slab object
inside it passes.

**Worked example** (illustrative values, x86_64). The candidate at `init_task+0x830` holds
`P = 0xffffffff82b3e180`. At `delta = 0x20` the word reads `0xffffffff82b3e1a8`, which is
`P + 0x28`. The 32-bit value at `P + 0x28` is 64. The word at `P + 0x30` is
`0xffffffff82b3e220`, 0x80 bytes past `fdt`. No other image-placed word of the window passes, so
`P` is `init_files`. [`_adopt_layout_derivations`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py#L459)
de-shifts it, as the [pilot](init_cred.md#rule-c-the-one-pair-below-comm-whose-pointee-opens-with-a-counter)
describes, and records this evidence line:

```text
init_task+0x830 == 0xffffffff82b3e180: fdt at +0x20 points at the next word, max_fds == 64, fd interior (1 of 6 in-image pointers)
```

**Pinned by.** [`test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py#L515).
`test_init_files_is_the_fdt_signature` pins the signature on x86_64 and x86_32, and
`test_init_files_evidence_is_stable` pins the evidence line.
`test_fdtab_offset_finds_fdt_and_rejects_wrong_max_fds` pins the one 88-byte read and the
wrong-`max_fds` rejection. `test_init_files_decoy_with_wrong_max_fds_is_not_counted` keeps that
decoy out of the count, and `test_two_files_signatures_are_refused` pins the refusal of two
signatures.

### Donor route: `fdt` names its own `fdtab`

**What is read.** The donor profile states a link address for `init_files` and the offsets of
`files_struct.fdt` and `files_struct.fdtab` in its own types. The image is contiguous in both
frames, so Pakunoda translates the donor address by its distance from `linux_banner`:
`phys(X) = banner_phys + (X_link - banner_link)`. It reads one pointer, unmasked, at
`init_files + offsetof(fdt)`
([`_witness_displacement`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L210)).

**The check.** The pointer implies a slide:
`stored - (link_va + offsetof(fdtab))`
([`SelfReference.displacement`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L96)).
`init_mm.mmlist` measures one the same way.
[`_agreed_slide`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L230)
then requires the witnesses to be unanimous and the slide to be a non-negative multiple of the
page size. When the kallsyms de-shift measured a slide, the two must also be equal.

[`_confirm_self_reference`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py#L326)
accepts `init_files` only when its own measurement equals the agreed slide. The adopted address is
the donor's link address, unchanged, because Volatility adds the slide itself. The adoption is
gap-only, and Pakunoda withholds it as a whole when this run's live symbols are not proven to be
in the [link frame](../../reference/glossary.md#link-frame).

**Why this value.** The expected pointer depends on the address under test. A match therefore
confirms this exact address, not just an object of the right type. The page alignment is the same
demand Volatility's stacker makes of a KASLR shift.

**Worked example.** The unit test uses numbers measured on a Debian 4.19 i686 kernel. The donor
places `init_files` at `0xc18c5380`, with `fdt` at offset 20 and `fdtab` at offset 24.
In memory `fdt` reads `0xc58c5398`. The slide is
`0xc58c5398 - (0xc18c5380 + 24) = 0x4000000`, which matches the `init_mm.mmlist` witness, so
Pakunoda adopts `init_files` at `0xc18c5380`.

**Pinned by.** [`TestDerivationOnAVerifiedSlide`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py#L302):
the slide measured from the self-references, the link address emitted and `fdtab` named in the
evidence. [`TestRefusals`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py#L368): disagreeing,
unaligned or negative slides refused.

## Why the answer is unique

In the BTF route the answer is a single read at a BTF-stated offset, so it has no competitor. A
kallsyms value, when present, wins the merge, and a disagreement between the two raises a
*"Symbol base disagreement"* warning.

In rule E′ the signature depends on the candidate's own address: `fdt` must equal the pointee's
address plus the offset of the next word. Any object can contain a pointer, but only an object
that embeds its first `fdtable` right after a pointer to it reads that way. The rule demands
exactly one survivor among all image-placed pointers of the window. The `derive_init_files`
docstring states this demand: the signature alone must single out one pointee across the whole
window, statics past `init_task` included. On a text-only table that window can reach the 16 KiB
cap. Rule E′ applies no `comm` bound, because `files` is declared after `comm`.

In the donor route the self-reference also depends on the address. Its slide must equal every
other measured slide: the `init_mm.mmlist` witness's, and the kallsyms de-shift's when one was
measured.

### When it declines

- BTF route: the step itself stays silent when BTF does not describe `task_struct.files` or the
  word did not read as a kernel pointer. The synthesis backstop then reports *"'init_files' was
  not recovered and no step recorded why. …"*.
- Rule E′, `init_task` unnamed: *"init_files: not in kallsyms and init_task is not in kallsyms to
  derive it from"*.
- Rule E′, not exactly one survivor: *"init_files: not in kallsyms and expected 1 in-image pointer
  in init_task whose pointee holds the fdt -> fdtab signature (fdt == &fdtab, max_fds ==
  BITS_PER_LONG, fd interior), found N (…) of M in-image pointer(s)"*.
- Donor route: the whole derivation declines when there is no banner anchor or the witnesses
  disagree on a slide. The `init_files` witness can also measure no slide while the
  `init_mm.mmlist` witness measures one. Pakunoda then refuses `init_files` alone with
  *"init_files at donor address … could not be verified at slide …"*.

See [regimes](../../how-it-works/regimes.md), the [init_task explainer](../../how-it-works/init-task.md)
and the [symbol index](index.md).

## Source and tests

- [`symbol_synthesis/pointer_chains.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/symbol_synthesis/pointer_chains.py)
- [`recovery/layout/derived.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/derived.py)
- [`pipeline_stages/layout_leg.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/pipeline_stages/layout_leg.py)
- [`donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/donor_data_symbols.py)
- [`test_pipeline_pointer_following.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_pipeline_pointer_following.py)
- [`recovery/layout/test_derived.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/recovery/layout/test_derived.py)
- [`test_donor_data_symbols.py`](https://github.com/monkeywave/pakunoda/blob/main/tests/unit/test_donor_data_symbols.py)
