"""The BTF ``.data..percpu`` DATASEC as a symbol source (step 5.4e).

`runqueues` is in `VOL3_REQUIRED_SYMBOLS`, is not `EXPORT_SYMBOL`'d, and is a
data symbol, so on a kernel built with ``CONFIG_KALLSYMS=n`` neither kallsyms
nor the ``__ksymtab`` carve can reach it. The BTF DATASEC can: it is compiled
from the kernel's own debug info and names every per-CPU variable the build
has, with its offset from the start of the section -- which is exactly how a
dwarf2json ground-truth ISF addresses one.

These tests pin the four decisions the wiring makes: what it adopts, what it
refuses to overwrite, what class it stamps so step 5.9 does not delete the lot,
and the one kernel shape where section-relative offsets would contradict the
table's own frame and are therefore declined.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.core.symbol_invariants import AddressClass
from pakunoda.parsers.btf.parser import BTFDataSec
from pakunoda.pipeline import (
    BTF_PERCPU_ADOPTED_KEY,
    BTF_PERCPU_PROVENANCE,
    PERCPU_DATASEC_NAME,
    PipelineResult,
    _merge_percpu_datasec,
    _percpu_datasec,
)

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

#: The measured `.data..percpu` geometry of the stripped target vmlinux:
#: `__per_cpu_start` is zero, `__per_cpu_end` is `0x2cf28`, and the DATASEC
#: size is 184,104 -- the same number. The offsets are the ground-truth ISF's
#: own values, unrebased.
_SECTION_SIZE = 0x2CF28
_TARGET_VARIABLES = {
    "current_task": 0x1AD00,
    "runqueues": 0x2BC40,
    "cpu_number": 0x159E0,
    "cpu_tss_rw": 0x6000,
    "gdt_page": 0xB000,
    "this_cpu_off": 0x159E8,
}


def _datasec(
    variables: dict[str, int] | None = None, size: int = _SECTION_SIZE
) -> BTFDataSec:
    return BTFDataSec(
        name=PERCPU_DATASEC_NAME,
        size=size,
        variables=dict(_TARGET_VARIABLES if variables is None else variables),
    )


#: The target build's own section, and the default every case takes unless it
#: says otherwise. A real instance rather than a sentinel because ``None`` is
#: itself a value under test here -- "this BTF carries no such DATASEC" -- and
#: so cannot double as "unspecified". Shared across cases: nothing reads a
#: DATASEC except to copy out of it.
_TARGET_SECTION = _datasec()


def _merge(
    symbols: dict[str, int],
    datasec: BTFDataSec | None = _TARGET_SECTION,
    arch: ArchDefinition = X86_64,
) -> tuple[PipelineResult, dict[str, int], dict[str, AddressClass]]:
    result = PipelineResult(kernel_version="6.1.128")
    classes: dict[str, AddressClass] = {}
    _merge_percpu_datasec(result, arch, symbols, classes, datasec)
    return result, symbols, classes


class TestSelectingTheSection:
    """Only ``.data..percpu``, and only from a table that has DATASECs."""

    def test_the_percpu_section_is_found_by_name(self) -> None:
        class _Table:
            datasecs = {PERCPU_DATASEC_NAME: _datasec(), ".bss": _datasec({}, 8)}

        section = _percpu_datasec(_Table())
        assert section is not None
        assert section.name == PERCPU_DATASEC_NAME

    def test_a_table_without_the_section_answers_none(self) -> None:
        class _Table:
            datasecs = {".bss": _datasec({}, 8)}

        assert _percpu_datasec(_Table()) is None

    def test_a_table_with_no_datasecs_at_all_answers_none(self) -> None:
        """A `ResearchTypeTable` on the Mode C leg has no such attribute."""

        class _ResearchTable:
            pass

        assert _percpu_datasec(_ResearchTable()) is None
        assert _percpu_datasec(None) is None


class TestAdoption:
    """Gap-fill only, and `runqueues` is the name that makes it worth doing."""

    def test_an_empty_table_takes_every_variable(self) -> None:
        result, symbols, _ = _merge({})

        assert symbols == _TARGET_VARIABLES
        assert symbols["runqueues"] == 0x2BC40
        assert result.metadata[BTF_PERCPU_ADOPTED_KEY]["provenance"] == (
            BTF_PERCPU_PROVENANCE
        )
        assert result.metadata[BTF_PERCPU_ADOPTED_KEY]["section_size"] == _SECTION_SIZE

    def test_kallsyms_keeps_its_own_answer(self) -> None:
        """The invariant that keeps this from moving any kallsyms-present dump."""
        _, symbols, classes = _merge({"current_task": 0xDEAD, "runqueues": 0xBEEF})

        assert symbols["current_task"] == 0xDEAD
        assert symbols["runqueues"] == 0xBEEF
        assert "current_task" not in classes
        assert "runqueues" not in classes

    def test_a_wholly_redundant_section_is_still_recorded(self) -> None:
        """Present-and-redundant is a different state from absent."""
        result, _, _ = _merge(dict(_TARGET_VARIABLES))

        record = result.metadata[BTF_PERCPU_ADOPTED_KEY]
        assert record["symbols"] == []
        assert record["variables"] == len(_TARGET_VARIABLES)

    def test_no_section_records_nothing(self) -> None:
        result, symbols, _ = _merge({}, datasec=None)

        assert symbols == {}
        assert BTF_PERCPU_ADOPTED_KEY not in result.metadata

    def test_an_empty_section_records_nothing(self) -> None:
        result, symbols, _ = _merge({}, datasec=_datasec({}))

        assert symbols == {}
        assert BTF_PERCPU_ADOPTED_KEY not in result.metadata


class TestClassStamping:
    """Every adopted name is PERCPU_OFFSET, or step 5.9 deletes all of them."""

    def test_adopted_names_are_classed_percpu(self) -> None:
        _, _, classes = _merge({})

        assert set(classes) == set(_TARGET_VARIABLES)
        assert set(classes.values()) == {AddressClass.PERCPU_OFFSET}


class TestFrameGuard:
    """A section not linked at zero declines rather than mixing two frames."""

    def test_a_kernel_va_per_cpu_start_declines_the_whole_tier(self) -> None:
        """Every aarch64 profile in the corpus, and x86_64 6.14 and 6.19.

        There `__per_cpu_start` is a real kernel VA, so a variable's value in
        the profile is that base plus the DATASEC offset. BTF cannot supply the
        base, and adopting the bare offsets beside a table that states one
        would leave the profile carrying two frames for one section.
        """
        result, merged, classes = _merge(
            {"__per_cpu_start": 0xFFFF_8000_8299_0000}, arch=AARCH64
        )

        assert merged == {"__per_cpu_start": 0xFFFF_8000_8299_0000}
        assert classes == {}
        assert BTF_PERCPU_ADOPTED_KEY not in result.metadata

    def test_a_zero_per_cpu_start_adopts(self) -> None:
        """x86_64 3.10 through 6.8: the section is linked at zero and says so."""
        _, symbols, classes = _merge({"__per_cpu_start": 0})

        assert symbols["runqueues"] == 0x2BC40
        assert classes["runqueues"] is AddressClass.PERCPU_OFFSET

    def test_an_absent_per_cpu_start_adopts(self) -> None:
        """`CONFIG_KALLSYMS_ALL=n`: nothing contradicts the offsets.

        Absence is not evidence of a base, and this is the regime the tier
        exists for -- declining here would leave `runqueues` unreachable on the
        one kernel shape where BTF is its only source.
        """
        _, symbols, _ = _merge({"init_task": 0xFFFF_FFFF_8261_2940})

        assert symbols["runqueues"] == 0x2BC40
