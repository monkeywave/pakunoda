"""Read a BTF string section's type names as an architecture claim.

A vmlinux BTF names the types compiled into that kernel, so its string section is a census
of the port that built: ``arm64_ftr_reg`` exists only because ``arch/arm64`` was compiled.
This answers where the banner names no architecture (Android release strings often do not).

Tokens are chosen to leak nothing across ports. Plausible ones do leak: ``s390_`` and
``riscv_`` match members of the KVM UAPI union (``include/uapi/linux/kvm.h``) on every port,
``opal_`` matches the TCG Opal drive code (``block/sed-opal.c``), and ``ccw_`` matches fbdev
rotation helpers. A token must also fix the pointer width, not just the family, so there is
no x86-32 token (``__ia32_`` and ``kernel_vm86_regs`` occur in x86-64 kernels via
``CONFIG_IA32_EMULATION``) and no MIPS one (``mips_``, ``octeon_`` and similar do not
separate ``mips`` from ``mips64``); this rung abstains on those images by design.

Matching is anchored at the first character of whole NUL-delimited bare identifiers, so
``alarmtimer`` never counts as ``arm`` and no bare ``x86`` or ``x86_`` token exists
(``x86_prev_mask`` occurs on aarch64). Every architecture reaching
`MINIMUM_ARCH_NAME_MATCHES` is a claimant; two or more abstain rather than first-wins, the
`evidence.resolve_architecture` rule one level down, since a foreign BTF blob in page cache
is possible.

Pure over `bytes`: locating the section is a scanner's job. Never raises; a buffer with no
identifiers scores zero everywhere and abstains with a reason.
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

    *why* lives on the rule, so a token cannot be added without the argument for it: the
    file whose compilation is the only way the prefix can appear.
    """

    #: Matched against the start of a whole identifier, never as a substring.
    prefix: bytes
    #: The ``uname -m`` spelling this prefix establishes; `machine.read_machine` turns it
    #: into an architecture and knows which ports this build models.
    machine: str
    #: Why the prefix cannot appear in another port's kernel.
    why: str


#: The token table. Each *why* names the source whose compilation is the only way the
#: prefix can appear. x86-32 and MIPS are absent by design (see the module docstring).
_ARCH_NAME_RULES: tuple[_NameRule, ...] = (
    _NameRule(
        b"arm64_",
        "aarch64",
        "arch/arm64 internal types -- arm64_cpu_capabilities, arm64_ftr_reg, "
        "arm64_ftr_bits -- compiled only under CONFIG_ARM64",
    ),
    _NameRule(
        b"aarch64_",
        "aarch64",
        "the A64 instruction encoder, aarch64_insn_* in arch/arm64/lib and "
        "arch/arm64/kernel/insn.c",
    ),
    _NameRule(
        b"_aarch64_",
        "aarch64",
        "struct _aarch64_ctx, the arm64 signal-frame record header in "
        "arch/arm64/include/uapi/asm/sigcontext.h",
    ),
    _NameRule(
        b"__arm64_",
        "aarch64",
        "the arm64 syscall-wrapper mangling __arm64_sys_* and "
        "__arm64_compat_sys_* from arch/arm64/include/asm/syscall_wrapper.h; "
        "x86-64 spells the same wrappers __x64_",
    ),
    _NameRule(
        b"kvm_nvhe_",
        "aarch64",
        "the nVHE hypervisor objects in arch/arm64/kvm/hyp/nvhe, which exist on no other port",
    ),
    _NameRule(
        b"__x64_",
        "x86_64",
        "the x86-64 syscall-wrapper mangling __x64_sys_* from "
        "arch/x86/include/asm/syscall_wrapper.h, emitted only under "
        "CONFIG_X86_64",
    ),
    _NameRule(
        b"x86_64_",
        "x86_64",
        "x86_64_start_kernel and x86_64_start_reservations in "
        "arch/x86/kernel/head64.c, built only under CONFIG_X86_64",
    ),
    _NameRule(
        b"riscv_isa",
        "riscv",
        "the ISA-extension bitmap in arch/riscv/kernel/cpufeature.c",
    ),
    _NameRule(
        b"riscv_cpuinfo",
        "riscv",
        "struct riscv_cpuinfo in arch/riscv/kernel/cpu.c",
    ),
    _NameRule(
        b"riscv_pmu",
        "riscv",
        "the RISC-V perf drivers in drivers/perf/riscv_pmu*.c",
    ),
    _NameRule(
        b"sbi_",
        "riscv",
        "the RISC-V Supervisor Binary Interface, arch/riscv/kernel/sbi.c; the "
        "anchor keeps it clear of riscv_sbi, the KVM UAPI member that made "
        "the bare riscv_ token unusable",
    ),
    _NameRule(
        b"lowcore",
        "s390",
        "struct lowcore, the s390 per-CPU prefix page in arch/s390/include/asm/lowcore.h",
    ),
    _NameRule(
        b"sclp_",
        "s390",
        "the Service-Call Logical Processor console and driver core in drivers/s390/char",
    ),
    _NameRule(
        b"zcrypt",
        "s390",
        "the s390 cryptographic coprocessor stack, drivers/s390/crypto",
    ),
    _NameRule(
        b"qdio_",
        "s390",
        "Queued Direct I/O, drivers/s390/cio/qdio*.c",
    ),
    _NameRule(
        b"dasd_",
        "s390",
        "the s390 Direct Access Storage Device driver, drivers/s390/block",
    ),
    _NameRule(
        b"ppc_",
        "powerpc",
        "arch/powerpc machine-description internals -- ppc_md, ppc_pci_io; "
        "the anchor keeps it clear of cppc_ and acpi_processor_ppc_*, which "
        "are ACPI collaborative processor performance control on x86",
    ),
    _NameRule(
        b"kvmppc_",
        "powerpc",
        "the PowerPC KVM implementation, arch/powerpc/kvm",
    ),
    _NameRule(
        b"pnv_",
        "powerpc",
        "the PowerNV bare-metal platform, arch/powerpc/platforms/powernv",
    ),
    _NameRule(
        b"pseries_",
        "powerpc",
        "the pSeries logical-partition platform, arch/powerpc/platforms/pseries",
    ),
    _NameRule(
        b"xive_",
        "powerpc",
        "the POWER9 XIVE interrupt controller, arch/powerpc/sysdev/xive",
    ),
)

#: How many matching identifiers an architecture needs before it may speak: strictly above
#: a whole leaked UAPI block (the five ``s390_*`` KVM members) or the seven ``ccw_`` fbdev
#: helpers, far below the hundreds a real kernel yields. A second line of defence; the
#: table itself is chosen to leak nothing.
MINIMUM_ARCH_NAME_MATCHES = 8

#: The architectures the table can name, in evidence order, derived from the rules.
_MACHINES: tuple[str, ...] = tuple(dict.fromkeys(rule.machine for rule in _ARCH_NAME_RULES))

#: One `bytes.startswith` tuple per architecture, so the sweep makes one call per
#: (identifier, architecture) pair rather than one per (identifier, token).
_PREFIXES_BY_MACHINE: Mapping[str, tuple[bytes, ...]] = MappingProxyType(
    {
        machine: tuple(rule.prefix for rule in _ARCH_NAME_RULES if rule.machine == machine)
        for machine in _MACHINES
    }
)

#: A whole bare C identifier, used with `fullmatch`, so a DATASEC name such as
#: ``.data..percpu`` or a format string is not a candidate at all.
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

    Shaped like `machine.MachineReading`. `machine` is a ``uname -m`` spelling, left for
    `machine.read_machine` to map to a modelled port or a by-name decline.
    """

    #: The architecture the names established, as a ``uname -m`` token, or None
    #: when they established none. None is never a stand-in for "probably x86".
    machine: str | None
    #: Matching identifiers per architecture in the table, zeroes included.
    counts: Mapping[str, int]
    #: Distinct bare identifiers the section held, matched or not.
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

    A set, so a repeated name cannot out-vote distinct ones.
    """
    return {name for name in strings.split(b"\x00") if name and _IDENTIFIER.fullmatch(name)}


def _count_matches(identifiers: set[bytes]) -> dict[str, int]:
    """Matching identifiers per architecture, zeroes included.

    A published zero shows the tokens were tested and found nothing.
    """
    counts = dict.fromkeys(_MACHINES, 0)
    for identifier in identifiers:
        for machine, prefixes in _PREFIXES_BY_MACHINE.items():
            if identifier.startswith(prefixes):
                counts[machine] += 1
    return counts


def read_btf_name_arch(strings: bytes) -> BtfNameReading:
    """Read one BTF string section's type names as an architecture.

    *strings* is the section itself (the ``str_len`` bytes at ``hdr_len + str_off``), not
    the whole BTF blob. Never raises and never guesses: anything unresolved abstains with
    the reason in `BtfNameReading.note`.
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
    return [machine for machine in _MACHINES if counts[machine] >= MINIMUM_ARCH_NAME_MATCHES]


def _decline(claimants: list[str], counts: Mapping[str, int], identifiers: int) -> str:
    """Why nothing was established -- one of three genuinely different findings.

    A mixture, not a string section at all, nothing matched, or matches under the bar:
    separate prose, because each sends the operator somewhere different.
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
