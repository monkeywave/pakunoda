"""Read a BTF string section's type names as an architecture claim.

A vmlinux BTF describes the types that were *compiled into that kernel*, so its
string section is a census of the ports whose source built. An ``arm64_ftr_reg``
is in there because ``arch/arm64/kernel/cpufeature.c`` was compiled; no x86-64
kernel can produce that name. That makes the string section architecture
evidence, and it is free wherever the BTF is already being read.

The motivating image is a Pixel 7 Android 16 capture, kernel 6.1 aarch64, on
which every textual rung is silent: its banner is ``Linux version
6.1.134-android14-11-g66e758f7d0c0-ab13748739 (build-user@build-host) (Android
...)``, which names no architecture in any position `detection.read_banner_arch`
recognises -- the substring ``64`` occurs in it only inside a build number. The
run defaulted to x86_64 and emitted zero symbols. Its BTF string section, read
here, carries **656 aarch64-exclusive identifiers and 0 x86-64 ones**.

Three measurements shape everything below. All three are over the full string
section of the vmlinux BTF in two images: the Pixel 7 capture (127,021 distinct
bare identifiers) and ``memory.vmem``, Ubuntu 6.5.0-41 x86_64 (134,461).

**The signal is enormous and the accepted table leaks nothing.** Summed over the
tokens this module ships, ``aarch64`` scores 656/0 across the two images and
``x86_64`` scores 435/0. Neither architecture's tokens match a single identifier
in the other's kernel.

**Plausible tokens leak, and they leak through UAPI headers.** ``s390_`` matches
five identifiers in *both* images -- ``s390_sieic``, ``s390_stsi``, ``s390_tsch``,
``s390_ucontrol``, ``s390_reset_flags``, every one of them a member of the KVM
UAPI union in ``include/uapi/linux/kvm.h``, which every port compiles.
``riscv_`` matches ``riscv_csr`` and ``riscv_sbi`` from the same header, on both.
Neither token is in the table. So do subsystem names that merely read as an
architecture: ``opal_`` matches 38 identifiers on the x86_64 image, all of them
the TCG *Opal* self-encrypting-drive spec in ``block/sed-opal.c`` rather than
PowerNV firmware, and ``ccw_`` matches seven fbdev rotation helpers from
``drivers/video/fbdev/core/fbcon_ccw.c`` rather than s390 channel I/O.

**A family is not an architecture, and this rung publishes only what it can
defend.** ``cpuinfo_x86``, ``desc_struct`` and ``x86_hw_tss`` are each measured
1/0 in the x86-64 kernel's favour, and ``__ia32_`` scores 548 there -- but every
one of them names the x86 *family* without its pointer width, and ``__ia32_`` in
particular is present on the 64-bit image precisely because
``CONFIG_IA32_EMULATION`` compiles the 32-bit syscall wrappers into an x86-64
kernel. ``kernel_vm86_regs``, the obvious 32-bit-only candidate, is measured
*present* in that same x86-64 kernel. There is therefore no measured x86-32
token, and this rung abstains on an i386 image rather than guessing. MIPS is
excluded for the matching reason: ``mips_``, ``cpuinfo_mips``, ``octeon_``,
``loongson_`` and ``cvmx_`` are all measured 0/0 and read as clean, but they
name the family without the width, and every ``uname -m`` spelling this project
has for MIPS also states one -- `machine.read_machine` maps ``"mips"`` to a
four-byte pointer, which these names cannot support on a ``mips64`` image.

Matching is **anchored at the identifier's first character**, over whole
NUL-delimited strings that are bare C identifiers. That is what separates
``arm64_ftr_reg`` from ``foo_arm64_thing``, and it is not theoretical: the
Pixel 7 image holds 1,055 identifiers containing the substring ``arm`` -- almost
all of them ``alarmtimer``, ``disarm`` and ``__io_arm_poll_handler`` on the
x86-64 side -- and the x86-64 image holds 270 containing ``x86`` that a bare
``x86`` token would sweep up. Anchoring also settles the ``x86`` inside
``x86_64`` question by construction: no bare ``x86`` token ships, and ``x86_``
is not in the table anyway because it is measurably not exclusive (it matches
``x86_prev_mask`` on the *aarch64* image).

The reading **abstains on conflict, never first-wins**. Every architecture whose
count reaches `MINIMUM_ARCH_NAME_MATCHES` is a claimant; one claimant answers,
two or more publish nothing and say which two. That is `evidence`'s own rule --
`resolve_architecture` declines on a top-strength tie rather than picking by
declaration order -- applied one level down, and it is what a dump holding a
foreign BTF blob needs: a container image's cross-built vmlinux in the page
cache is a real possibility, and answering "whichever architecture I tested
first" over a mixture is the failure this whole cascade exists to remove.

Pure over `bytes`, like `orientation`'s two probes and for the same layering
reason: locating a BTF blob needs a `MemoryDump` and is a scanner's job, while
reading names out of a string section needs only the bytes. Nothing here opens a
dump, imports a scanner, or raises -- a buffer that holds no identifiers scores
zero everywhere and abstains with a reason.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

__all__ = [
    "MINIMUM_ARCH_NAME_MATCHES",
    "BtfNameReading",
    "read_btf_name_arch",
]


@dataclass(frozen=True)
class _NameRule:
    """One arch-exclusive identifier prefix, and the source that makes it so.

    Data rather than a branch, the shape `detection._BANNER_RULES` and
    `kernel_config._FAMILIES` already use. *why* is carried on the rule instead
    of in a comment beside it so that a token can never be added without the
    argument for it -- every entry below names the file whose compilation is the
    only way the prefix can appear.
    """

    #: Matched against the start of a whole identifier, never as a substring.
    prefix: bytes
    #: The ``uname -m`` spelling this prefix establishes. Deliberately a token
    #: rather than an `ArchDefinition`: `machine.read_machine` already turns one
    #: into an architecture, a support level, a byte order and a width, and it
    #: is the module that knows which ports this build models.
    machine: str
    #: Why the prefix cannot appear in another port's kernel.
    why: str


#: The measured token table. Every entry was checked against both images named
#: in the module docstring; the counts in *why* are (Pixel 7 aarch64 / Ubuntu
#: x86_64) and a zero on the other side is the exclusivity claim.
#:
#: Five architectures, and the two absentees are deliberate. x86-32 and MIPS
#: have no entry because no token for either was measured to name the width as
#: well as the family -- see the module docstring, which records the candidates
#: that were rejected and why, so a later rung can pick them up rather than
#: rediscover them.
_ARCH_NAME_RULES: tuple[_NameRule, ...] = (
    _NameRule(
        b"arm64_",
        "aarch64",
        "arch/arm64 internal types -- arm64_cpu_capabilities, arm64_ftr_reg, "
        "arm64_ftr_bits -- compiled only under CONFIG_ARM64 (35/0)",
    ),
    _NameRule(
        b"aarch64_",
        "aarch64",
        "the A64 instruction encoder, aarch64_insn_* in arch/arm64/lib and "
        "arch/arm64/kernel/insn.c (75/0)",
    ),
    _NameRule(
        b"_aarch64_",
        "aarch64",
        "struct _aarch64_ctx, the arm64 signal-frame record header in "
        "arch/arm64/include/uapi/asm/sigcontext.h (1/0)",
    ),
    _NameRule(
        b"__arm64_",
        "aarch64",
        "the arm64 syscall-wrapper mangling __arm64_sys_* and "
        "__arm64_compat_sys_* from arch/arm64/include/asm/syscall_wrapper.h; "
        "x86-64 spells the same wrappers __x64_ (540/0)",
    ),
    _NameRule(
        b"kvm_nvhe_",
        "aarch64",
        "the nVHE hypervisor objects in arch/arm64/kvm/hyp/nvhe, which exist "
        "on no other port (5/0)",
    ),
    _NameRule(
        b"__x64_",
        "x86_64",
        "the x86-64 syscall-wrapper mangling __x64_sys_* from "
        "arch/x86/include/asm/syscall_wrapper.h, emitted only under "
        "CONFIG_X86_64 (0/433)",
    ),
    _NameRule(
        b"x86_64_",
        "x86_64",
        "x86_64_start_kernel and x86_64_start_reservations in "
        "arch/x86/kernel/head64.c, built only under CONFIG_X86_64 (0/2)",
    ),
    _NameRule(
        b"riscv_isa",
        "riscv",
        "the ISA-extension bitmap in arch/riscv/kernel/cpufeature.c (0/0)",
    ),
    _NameRule(
        b"riscv_cpuinfo",
        "riscv",
        "struct riscv_cpuinfo in arch/riscv/kernel/cpu.c (0/0)",
    ),
    _NameRule(
        b"riscv_pmu",
        "riscv",
        "the RISC-V perf drivers in drivers/perf/riscv_pmu*.c (0/0)",
    ),
    _NameRule(
        b"sbi_",
        "riscv",
        "the RISC-V Supervisor Binary Interface, arch/riscv/kernel/sbi.c; the "
        "anchor keeps it clear of riscv_sbi, the KVM UAPI member that made "
        "the bare riscv_ token unusable (0/0)",
    ),
    _NameRule(
        b"lowcore",
        "s390",
        "struct lowcore, the s390 per-CPU prefix page in "
        "arch/s390/include/asm/lowcore.h (0/0)",
    ),
    _NameRule(
        b"sclp_",
        "s390",
        "the Service-Call Logical Processor console and driver core in "
        "drivers/s390/char (0/0)",
    ),
    _NameRule(
        b"zcrypt",
        "s390",
        "the s390 cryptographic coprocessor stack, drivers/s390/crypto (0/0)",
    ),
    _NameRule(
        b"qdio_",
        "s390",
        "Queued Direct I/O, drivers/s390/cio/qdio*.c (0/0)",
    ),
    _NameRule(
        b"dasd_",
        "s390",
        "the s390 Direct Access Storage Device driver, drivers/s390/block (0/0)",
    ),
    _NameRule(
        b"ppc_",
        "powerpc",
        "arch/powerpc machine-description internals -- ppc_md, ppc_pci_io; "
        "the anchor keeps it clear of cppc_ and acpi_processor_ppc_*, which "
        "are ACPI collaborative processor performance control on x86 (0/0)",
    ),
    _NameRule(
        b"kvmppc_",
        "powerpc",
        "the PowerPC KVM implementation, arch/powerpc/kvm (0/0)",
    ),
    _NameRule(
        b"pnv_",
        "powerpc",
        "the PowerNV bare-metal platform, arch/powerpc/platforms/powernv (0/0)",
    ),
    _NameRule(
        b"pseries_",
        "powerpc",
        "the pSeries logical-partition platform, "
        "arch/powerpc/platforms/pseries (0/0)",
    ),
    _NameRule(
        b"xive_",
        "powerpc",
        "the POWER9 XIVE interrupt controller, arch/powerpc/sysdev/xive (0/0)",
    ),
)

#: How many matching identifiers an architecture needs before it may speak.
#:
#: Eight, and the number is bounded from both sides by measurement rather than
#: chosen for roundness. **From below** by the leak of the tokens this table
#: rejects: the largest single block of cross-architecture contamination
#: measured is the five ``s390_*`` members of the KVM UAPI union, present
#: verbatim in both a x86-64 and an aarch64 kernel, and the largest overall is
#: ``ccw_`` at seven fbdev helpers. Eight is strictly above both, so an entire
#: UAPI header block leaking into a future token cannot on its own produce an
#: answer. **From above** by the genuine signal, which is 656 and 435 on the two
#: measured images -- fifty times the threshold, so no real kernel is anywhere
#: near it.
#:
#: The threshold is the second line of defence and not the first. The first is
#: the table: every token in it leaks zero identifiers across both images, and a
#: token that needed the threshold to be safe would not belong there.
MINIMUM_ARCH_NAME_MATCHES = 8

#: The architectures the table can name, in the order the evidence reports them.
#: Derived from the rules rather than restated, so a rule for a sixth
#: architecture publishes its count without a second edit -- and so the fragment
#: list can never fall out of step with what was actually counted.
_MACHINES: tuple[str, ...] = tuple(
    dict.fromkeys(rule.machine for rule in _ARCH_NAME_RULES)
)

#: One `str.startswith` argument per architecture. Built once at import so the
#: sweep costs one C-level call per (identifier, architecture) pair rather than
#: one per (identifier, token): on the measured 127,021-identifier section that
#: is 635k calls instead of 2.8M.
_PREFIXES_BY_MACHINE: Mapping[str, tuple[bytes, ...]] = MappingProxyType({
    machine: tuple(
        rule.prefix for rule in _ARCH_NAME_RULES if rule.machine == machine
    )
    for machine in _MACHINES
})

#: A whole bare C identifier and nothing else. Anchored at both ends with
#: `fullmatch` semantics, which is the module docstring's whole-identifier rule
#: made mechanical: the candidate is one NUL-delimited string, so a name that
#: merely *contains* an identifier -- a DATASEC name such as ``.data..percpu``,
#: or the format strings a string section also carries -- is not a candidate at
#: all.
_IDENTIFIER = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")

_NO_IDENTIFIERS = (
    "the buffer holds no NUL-separated C identifiers, so it is not a BTF "
    "string section (it is empty, truncated, compressed, or the offsets that "
    "carved it were wrong)"
)

_NOTHING_NAMED = (
    "no identifier in this string section is exclusive to any architecture "
    "this rung knows tokens for, so the kernel's own type names establish "
    "nothing here (an i386 or MIPS kernel reaches this outcome by design -- "
    "see the module docstring)"
)


@dataclass(frozen=True)
class BtfNameReading:
    """What a BTF string section's type names established, and on what counts.

    Shaped like `machine.MachineReading`, `kernel_config.KernelConfigReading`
    and `orientation.OrientationReading`: a pure reading of one piece of kernel
    self-description, so a caller that has learned one has learned this one.

    `machine` is the ``uname -m`` spelling rather than an `ArchDefinition`,
    which keeps this module free of the registry and lets
    `machine.read_machine` make the one decision it exists to make -- whether
    this build models the named port, or must decline by name.
    """

    #: The architecture the names established, as a ``uname -m`` token, or None
    #: when they established none. None is never a stand-in for "probably x86".
    machine: str | None
    #: Matching identifiers per architecture, every architecture in the table
    #: included, zeroes and all. A reader who disagrees with the threshold or
    #: the conflict rule can re-decide from these.
    counts: Mapping[str, int]
    #: Distinct bare identifiers the section held, matched or not -- the
    #: denominator the counts above are small numbers against.
    identifiers: int = 0
    #: Auditable fragments: the counts this rests on, never a score.
    evidence: tuple[str, ...] = ()
    #: Why nothing was established, when nothing was. None when something was.
    note: str | None = None

    @property
    def resolved(self) -> bool:
        return self.machine is not None


def _distinct_identifiers(strings: bytes) -> set[bytes]:
    """Every whole bare C identifier among the NUL-separated strings.

    A set rather than a list, and the deduplication is the measurement's own
    unit: the counts in the module docstring are over distinct names, because a
    string section that happened to repeat one name should not thereby out-vote
    a section that names twenty different things.
    """
    return {
        name
        for name in strings.split(b"\x00")
        if name and _IDENTIFIER.fullmatch(name)
    }


def _count_matches(identifiers: set[bytes]) -> dict[str, int]:
    """Matching identifiers per architecture, zeroes included.

    Every architecture in the table gets an entry whether or not it matched,
    because a published zero is what makes the conflict rule auditable: a reader
    seeing ``btf_names.x86_64=0`` beside ``btf_names.aarch64=656`` can tell that
    the x86 tokens were tested and found nothing, where a missing fragment would
    leave open that they were never tried.
    """
    counts = dict.fromkeys(_MACHINES, 0)
    for identifier in identifiers:
        for machine, prefixes in _PREFIXES_BY_MACHINE.items():
            if identifier.startswith(prefixes):
                counts[machine] += 1
    return counts


def read_btf_name_arch(strings: bytes) -> BtfNameReading:
    """Read one BTF string section's type names as an architecture.

    Never raises and never guesses. Garbage, an empty buffer and a section whose
    names name no port all reach an abstention carrying the reason, which is the
    contract `orientation` states for its two probes and this module keeps.

    *strings* is the section itself -- the ``str_len`` bytes at ``hdr_len +
    str_off`` -- not the whole BTF blob and not a window around it. Carving it
    needs the header's arithmetic, which `orientation.is_self_consistent_btf_header`
    already validates and a scanner already performs.
    """
    identifiers = _distinct_identifiers(strings)
    counts = _count_matches(identifiers)
    evidence = _reading_evidence(counts, len(identifiers))
    claimants = _claimants(counts)
    if len(claimants) == 1:
        return BtfNameReading(
            machine=claimants[0],
            counts=MappingProxyType(counts),
            identifiers=len(identifiers),
            evidence=evidence,
        )

    return BtfNameReading(
        machine=None,
        counts=MappingProxyType(counts),
        identifiers=len(identifiers),
        evidence=evidence,
        note=_decline(claimants, counts, len(identifiers)),
    )


def _reading_evidence(counts: Mapping[str, int], identifiers: int) -> tuple[str, ...]:
    """The auditable fragments: every count, the denominator and the threshold."""
    return tuple(
        [f"btf_names.{machine}={counts[machine]}" for machine in _MACHINES]
        + [
            f"btf_names.identifiers={identifiers}",
            f"btf_names.threshold={MINIMUM_ARCH_NAME_MATCHES}",
        ]
    )


def _claimants(counts: Mapping[str, int]) -> list[str]:
    """Every architecture whose count clears the threshold, in table order."""
    return [
        machine
        for machine in _MACHINES
        if counts[machine] >= MINIMUM_ARCH_NAME_MATCHES
    ]


def _decline(
    claimants: list[str], counts: Mapping[str, int], identifiers: int
) -> str:
    """Why nothing was established -- one of three genuinely different findings.

    Separate prose per branch rather than one sentence covering all three,
    because this text is what reaches the operator when the cascade declines and
    each branch sends them somewhere else. "Not a string section" sends them to
    the offsets that carved it; "two architectures both cleared the threshold"
    sends them to the possibility of a foreign blob and tells them which two;
    "matched, but under the bar" tells them the token was probably a coincidence
    and hands them the count so they can judge that themselves.
    """
    if len(claimants) > 1:
        return _mixture_note(claimants, counts)
    if not identifiers:
        return _NO_IDENTIFIERS
    matched = {name: count for name, count in counts.items() if count}
    if not matched:
        return _NOTHING_NAMED
    return _below_threshold_note(matched)


def _mixture_note(claimants: list[str], counts: Mapping[str, int]) -> str:
    """The decline for two or more architectures clearing the threshold."""
    detail = ", ".join(f"{name}={counts[name]}" for name in claimants)
    return (
        f"type names exclusive to more than one architecture clear the "
        f"threshold in this string section ({detail}), so it is a mixture "
        f"rather than one kernel's BTF -- a module or eBPF blob from "
        f"another build, or two blobs carved as one -- and this rung "
        f"publishes nothing rather than the first of them"
    )


def _below_threshold_note(matched: Mapping[str, int]) -> str:
    """The decline for architecture-exclusive names that fall short of the bar."""
    detail = ", ".join(f"{name}={count}" for name, count in sorted(matched.items()))
    return (
        f"the only architecture-exclusive type names here fall short of the "
        f"{MINIMUM_ARCH_NAME_MATCHES}-identifier threshold ({detail}), which is "
        f"the count a single shared UAPI header can produce on any port, so "
        f"they are treated as coincidence rather than as an architecture"
    )
