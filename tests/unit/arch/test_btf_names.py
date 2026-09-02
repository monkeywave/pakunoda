"""Tests for reading a BTF string section's type names as an architecture.

The cases below are not invented. Every false-positive fixture is a name that
was *measured* in a kernel of the wrong architecture: `test_measured_cross_arch_
contaminants_name_nothing` is the five `s390_*` KVM UAPI members, the two
`riscv_*` ones, `opal_dev`, `ccw_bmove` and `x86_prev_mask`, each of which was
found in an image whose architecture it does not name. The token table was
chosen so that none of them is in it, and this file is what stops one being
added back.

The other half of the file is the abstention contract. This rung must decline in
four distinguishable ways -- nothing was read, the section names no port, two
ports both cleared the bar, one port cleared nothing -- because that prose is
what reaches the operator when the cascade declines, and the four send them to
four different places.
"""

from __future__ import annotations

import pytest

from pakunoda.arch.btf_names import (
    _ARCH_NAME_RULES,
    _NO_IDENTIFIERS,
    _NOTHING_NAMED,
    MINIMUM_ARCH_NAME_MATCHES,
    read_btf_name_arch,
)
from pakunoda.arch.claims import (
    _NO_BTF_STRING_SECTION,
    BTF_NAMES_RUNG,
    claim_from_btf_type_names,
)
from pakunoda.arch.evidence import ArchSupport, ClaimStrength
from pakunoda.arch.machine import read_machine
from pakunoda.arch.registry import AARCH64, X86_64


def section(*names: str) -> bytes:
    """A BTF string section holding *names*.

    The leading NUL is not decoration: BTF string offset 0 is the empty string
    by specification, so every real section begins with one. Matching
    `tests/fixtures/generate_fixtures.py`, whose literals have the same shape.
    """
    return b"\x00" + b"".join(name.encode() + b"\x00" for name in names)


def repeat(prefix: str, count: int) -> tuple[str, ...]:
    """*count* distinct identifiers sharing *prefix*."""
    return tuple(f"{prefix}{index}" for index in range(count))


#: Names measured in a kernel of the wrong architecture. Each pair is (name, the
#: architecture whose kernel it was found in), and the comment is the subsystem
#: that produced it -- the reason it is not the architecture it reads as.
MEASURED_CONTAMINANTS: tuple[str, ...] = (
    # include/uapi/linux/kvm.h, present verbatim in both measured images.
    "s390_sieic",
    "s390_stsi",
    "s390_tsch",
    "s390_ucontrol",
    "s390_reset_flags",
    "riscv_csr",
    "riscv_sbi",
    # block/sed-opal.c: the TCG Opal drive spec, not PowerNV firmware.
    "opal_dev",
    # drivers/video/fbdev/core/fbcon_ccw.c, not s390 channel I/O.
    "ccw_bmove",
    "ccw_cursor",
    # Measured in the *aarch64* kernel, which is why no bare `x86_` token ships.
    "x86_prev_mask",
    "parse_solaris_x86",
    # Measured in the *x86_64* kernel, which is why vm86 is not an x86-32 token.
    "kernel_vm86_regs",
)


def test_aarch64_names_resolve_to_aarch64() -> None:
    names = (
        "arm64_ftr_reg",
        "arm64_cpu_capabilities",
        "arm64_ftr_bits",
        "aarch64_insn_gen_branch_imm",
        "aarch64_insn_encoding_class",
        "_aarch64_ctx",
        "__arm64_sys_openat",
        "kvm_nvhe_init_params",
        "task_struct",
        "mm_struct",
    )
    reading = read_btf_name_arch(section(*names))

    assert reading.machine == "aarch64"
    assert reading.resolved
    assert reading.counts["aarch64"] == 8
    assert reading.counts["x86_64"] == 0
    assert reading.note is None


def test_x86_64_names_resolve_to_x86_64() -> None:
    names = (
        *repeat("__x64_sys_call_", 7),
        "x86_64_start_kernel",
        "task_struct",
    )
    reading = read_btf_name_arch(section(*names))

    assert reading.machine == "x86_64"
    assert reading.counts["x86_64"] == MINIMUM_ARCH_NAME_MATCHES
    assert reading.counts["aarch64"] == 0


def test_two_architectures_over_the_threshold_abstain() -> None:
    """A mixture publishes nothing, never the first of the two.

    `evidence.resolve_architecture` declines on a top-strength tie rather than
    picking by declaration order; this is the same rule one level down, and it
    is what a dump holding a second, foreign BTF blob needs.
    """
    reading = read_btf_name_arch(
        section(*repeat("arm64_a", 10), *repeat("__x64_sys_b", 10))
    )

    assert reading.machine is None
    assert reading.counts["aarch64"] == 10
    assert reading.counts["x86_64"] == 10
    assert reading.note is not None
    assert "aarch64=10" in reading.note
    assert "x86_64=10" in reading.note


def test_below_the_threshold_abstains_and_reports_the_count() -> None:
    short = MINIMUM_ARCH_NAME_MATCHES - 1
    reading = read_btf_name_arch(section(*repeat("arm64_a", short)))

    assert reading.machine is None
    assert reading.counts["aarch64"] == short
    assert reading.note is not None
    assert f"aarch64={short}" in reading.note
    assert str(MINIMUM_ARCH_NAME_MATCHES) in reading.note


def test_exactly_the_threshold_speaks() -> None:
    """The bound is inclusive, and it is pinned so a later edit cannot slide it."""
    reading = read_btf_name_arch(
        section(*repeat("arm64_a", MINIMUM_ARCH_NAME_MATCHES))
    )

    assert reading.machine == "aarch64"


def test_a_token_inside_a_larger_identifier_does_not_match() -> None:
    """Matching is anchored at the identifier's first character.

    The Pixel 7 image holds 1,055 identifiers containing ``arm`` and the x86-64
    image 270 containing ``x86``, almost none of them architecture evidence, so
    an unanchored test would answer on `alarmtimer_fired` alone.
    """
    names = (
        "foo_arm64_thing",
        "my_aarch64_helper",
        "alarmtimer_fired",
        "__io_disarm_linked_timeout",
        "swarm_init",
        "not___x64_sys_read",
        "acpi_processor_ppc_init",
        "cppc_cpudata",
    )
    reading = read_btf_name_arch(section(*names))

    assert reading.machine is None
    assert all(count == 0 for count in reading.counts.values())
    assert reading.note == _NOTHING_NAMED


def test_measured_cross_arch_contaminants_name_nothing() -> None:
    """Every name here was found in a kernel of the wrong architecture."""
    reading = read_btf_name_arch(section(*MEASURED_CONTAMINANTS))

    assert reading.machine is None
    assert all(count == 0 for count in reading.counts.values())
    assert reading.identifiers == len(MEASURED_CONTAMINANTS)


def test_mips_and_x86_32_are_deliberate_gaps() -> None:
    """Neither family has a token that states its pointer width, so both decline.

    A documented, measured gap rather than an oversight -- see the module
    docstring. If a later change adds tokens for either, this test is the one
    that must be rewritten with the argument for them.
    """
    names = (
        *repeat("mips_a", 10),
        "cpuinfo_mips",
        "octeon_ethernet",
        "loongson_cpu",
        *repeat("cpuinfo_x86_", 10),
        "desc_struct",
        "x86_hw_tss",
        *repeat("__ia32_sys_b", 10),
    )
    reading = read_btf_name_arch(section(*names))

    assert reading.machine is None
    assert all(count == 0 for count in reading.counts.values())


def test_an_empty_buffer_abstains_rather_than_raising() -> None:
    reading = read_btf_name_arch(b"")

    assert reading.machine is None
    assert reading.identifiers == 0
    assert reading.note == _NO_IDENTIFIERS


def test_garbage_bytes_abstain_rather_than_raising() -> None:
    reading = read_btf_name_arch(bytes(range(1, 32)) * 40)

    assert reading.machine is None
    assert reading.identifiers == 0
    assert reading.note == _NO_IDENTIFIERS


def test_non_identifier_strings_are_not_counted() -> None:
    """A section carries more than type names, and only whole identifiers count."""
    reading = read_btf_name_arch(
        section(".data..percpu", "struct arm64_ftr_reg", "9lives", "arm64_ftr_reg")
    )

    assert reading.identifiers == 1
    assert reading.counts["aarch64"] == 1


def test_a_repeated_name_counts_once() -> None:
    """The counts are over distinct names, which is the unit they were measured in."""
    reading = read_btf_name_arch(section(*(("arm64_ftr_reg",) * 20)))

    assert reading.identifiers == 1
    assert reading.counts["aarch64"] == 1
    assert reading.machine is None


def test_evidence_publishes_every_architecture_including_the_zeroes() -> None:
    """A published zero is what makes the conflict rule auditable."""
    reading = read_btf_name_arch(section(*repeat("arm64_a", 9)))

    assert "btf_names.aarch64=9" in reading.evidence
    assert "btf_names.x86_64=0" in reading.evidence
    assert "btf_names.riscv=0" in reading.evidence
    assert "btf_names.s390=0" in reading.evidence
    assert "btf_names.powerpc=0" in reading.evidence
    assert "btf_names.identifiers=9" in reading.evidence
    assert f"btf_names.threshold={MINIMUM_ARCH_NAME_MATCHES}" in reading.evidence


@pytest.mark.parametrize(
    ("prefix", "machine"),
    [("riscv_pmu_", "riscv"), ("sclp_", "s390"), ("kvmppc_", "powerpc")],
)
def test_unmodelled_ports_are_named_rather_than_unknown(
    prefix: str, machine: str
) -> None:
    """The reading names the port; `read_machine` decides this build models it."""
    reading = read_btf_name_arch(section(*repeat(prefix, 10)))

    assert reading.machine == machine
    assert read_machine(machine).support is ArchSupport.UNIMPLEMENTED


def test_every_token_names_a_port_read_machine_resolves() -> None:
    """Guards a sixth entry: a token whose machine spelling nothing recognises.

    `claim_from_btf_type_names` would abstain on such a token rather than
    publish an empty claim, but abstaining is not what a new table entry is for.
    """
    for rule in _ARCH_NAME_RULES:
        reading = read_machine(rule.machine)
        assert reading.arch is not None or (
            reading.support is ArchSupport.UNIMPLEMENTED
        ), rule


def test_claim_from_aarch64_names_is_strong_and_names_the_arch() -> None:
    claim = claim_from_btf_type_names(section(*repeat("arm64_a", 10)))

    assert claim.rung == BTF_NAMES_RUNG
    assert claim.strength is ClaimStrength.STRONG
    assert claim.arch is AARCH64
    assert claim.machine == "aarch64"
    assert claim.pointer_size == 8
    assert claim.speaks
    assert "btf_names.aarch64=10" in claim.evidence


def test_claim_from_x86_64_names_names_the_arch() -> None:
    claim = claim_from_btf_type_names(section(*repeat("__x64_sys_a", 10)))

    assert claim.arch is X86_64
    assert claim.support is ArchSupport.COMPLETE


def test_claim_without_a_string_section_abstains_by_name() -> None:
    """None is 'nothing was read', a different finding from 'nothing was found'."""
    claim = claim_from_btf_type_names(None)

    assert not claim.speaks
    assert claim.rung == BTF_NAMES_RUNG
    assert claim.strength is ClaimStrength.STRONG
    assert claim.abstention == _NO_BTF_STRING_SECTION


def test_claim_carries_the_readings_reason_for_declining() -> None:
    claim = claim_from_btf_type_names(
        section(*repeat("arm64_a", 10), *repeat("__x64_sys_b", 10))
    )

    assert not claim.speaks
    assert claim.abstention is not None
    assert "aarch64=10" in claim.abstention
    assert claim.arch is None


def test_claim_for_an_unmodelled_port_declines_by_name() -> None:
    """A claim that names a port with no definition still speaks -- see `machine`."""
    claim = claim_from_btf_type_names(section(*repeat("dasd_a", 10)))

    assert claim.speaks
    assert claim.arch is None
    assert claim.machine == "s390"
    assert claim.support is ArchSupport.UNIMPLEMENTED
