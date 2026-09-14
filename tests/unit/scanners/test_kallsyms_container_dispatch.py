"""Which reader `_forward_container_plan` *chooses*.

Kept apart from test_kallsyms_self_relative_table.py and
test_kallsyms_forward_address_table.py, which are about which reader is
*correct*. Both questions used to have one answer, because the dispatcher
discovered the container by handing the table to a reader and watching it
decline -- so a test of the choice was indistinguishable from a test of the
decode. `_classify_forward_container` separates them: the container is decided
before any reader runs, and the plan it returns names both the shape and the
readers that shape selects. These tests pin what comes out of that. Every
reader is replaced by a recorder here, so nothing below depends on any of them
being right.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from typing import TYPE_CHECKING, Any, get_args

import pytest

from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.kallsyms_scanner import (
    _CONCLUSIVE_EVIDENCE,
    CONTAINER_BACKWARD_ABSOLUTE_U64,
    CONTAINER_FORWARD_ABSOLUTE_U32,
    CONTAINER_FORWARD_BASE_RELATIVE,
    CONTAINER_FORWARD_SELF_RELATIVE,
    EVIDENCE_ANCHOR_AGREEMENT,
    EVIDENCE_BIJECTION,
    EVIDENCE_SINGLE_WORD,
    AddressTableReading,
    ClassificationEvidence,
    ContainerPlan,
    ContainerShape,
    KallsymsScanner,
    ResolvedBase,
    TableAnchors,
    _shape_is_forward,
)
from tests.fixtures.generate_fixtures import (
    ABI_X86_32,
    ABI_X86_64,
    # Imported at runtime, not only for typing: the exhaustiveness test below
    # enumerates its members with `get_args`, which needs the real object.
    SyntheticContainerShape,
    synthetic_kallsyms_container,
    # The non-zero filler either side of a placed container is load-bearing
    # (see this helper's docstring), so the placement is imported from beside
    # the builder rather than reproduced here with the padding subtly wrong.
    write_kallsyms_container_dump,
)
from tests.unit.scanners.test_kallsyms_self_relative_table import (
    KERNEL_VERSION,
    NUM_SYMS,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition
    from tests.fixtures.generate_fixtures import KallsymsContainer

#: Distinguishable answers, so a test can name *which* reader produced the
#: result rather than only that some reader did. Each name carries the
#: container its reader stands for: the second was once bare
#: ``FORWARD_READING``, which is also what
#: `test_kallsyms_candidate_address_rung.py` called a constant standing for
#: something else.
FORWARD_SELF_RELATIVE_READING: AddressTableReading = (
    [0x1000],
    ResolvedBase(
        None, "self_relative_recorder", "link",
        container=CONTAINER_FORWARD_SELF_RELATIVE,
    ),
)
FORWARD_BASE_RELATIVE_READING: AddressTableReading = (
    [0x2000],
    ResolvedBase(
        0x2000, "forward_recorder", "runtime",
        container=CONTAINER_FORWARD_BASE_RELATIVE,
    ),
)
FORWARD_ABSOLUTE_U32_READING: AddressTableReading = (
    [0x3000],
    ResolvedBase(
        None, "absolute_u32_recorder", "link",
        container=CONTAINER_FORWARD_ABSOLUTE_U32,
    ),
)
#: What the pre-6.2 backward reader would answer, in a container none of the
#: forward readers can produce -- so a test can say which rung answered.
BACKWARD_READING: AddressTableReading = (
    [0x4000],
    ResolvedBase(
        None, "backward_recorder", "runtime",
        container=CONTAINER_BACKWARD_ABSOLUTE_U64,
    ),
)

#: The logger the scanner warns on. Named from the module under test rather
#: than spelled as a string, so a module rename cannot leave a caplog filter
#: silently matching nothing.
_SCANNER_LOGGER = KallsymsScanner.__module__


class _Recorder:
    """A stand-in reader that answers a fixed way and remembers being asked.

    Takes ``*args, **kwargs`` because each reader now has its own explicit
    signature and the plan binds them separately -- which is the point of
    `ContainerPlan`, and the reason a recorder cannot state one shared
    parameter list any more. What it records is the keywords, which is where
    every argument that varies between the readers lives.
    """

    def __init__(self, answer: AddressTableReading | None) -> None:
        self._answer = answer
        self.calls: list[dict[str, Any]] = []

    def __call__(self, *_args: Any, **kwargs: Any) -> AddressTableReading | None:
        self.calls.append(kwargs)
        return self._answer


def _plan(
    tmp_path: Path,
    container: KallsymsContainer,
    *,
    forward: _Recorder,
    self_relative: _Recorder,
    absolute_u32: _Recorder | None = None,
    arch: ArchDefinition | None = None,
) -> tuple[Any, AddressTableReading | None]:
    """Classify *container* with every reader recorded, then run the plan.

    Returns the plan beside what it read, because the two are what the
    dispatch now separates: the shape is decided before a reader runs, and a
    reader declining does not retract it.
    """
    path = write_kallsyms_container_dump(tmp_path, container)
    with MemoryDump(path) as dump:
        scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
        scanner._read_forward_address_table = forward  # type: ignore[method-assign]
        scanner._read_self_relative_address_table = (  # type: ignore[method-assign]
            self_relative
        )
        if absolute_u32 is not None:
            scanner._read_forward_absolute_u32_address_table = (  # type: ignore[method-assign]
                absolute_u32
            )
        plan = scanner._forward_container_plan(
            dump,
            token_index_phys=container.token_index_phys,
            num_syms=NUM_SYMS,
            arch=arch or X86_64Arch(),
            markers_estimated_num_syms=0,
            # The whole decoded list, in address order, as the real dispatcher
            # passes it: the absolute-u32 arm identifies its container by
            # indexing this in parallel with the address array, so a one-symbol
            # stand-in would make that arm unreachable for the wrong reason.
            all_decoded=list(container.decoded),
            num_syms_phys=container.num_syms_phys,
            names_phys=container.names_phys,
            token_table_phys=container.token_table_phys,
        )
        return plan, scanner._read_address_table_after_index(plan)


class TestThePlanFollowsTheClassification:
    """The classification picks the readers; they are no longer picked by
    elimination."""

    def test_a_self_relative_container_wins_before_the_forward_reader_is_asked(
        self, tmp_path: Path
    ) -> None:
        """The behaviour change, in one line: on a 7.0 container the
        self-relative reader now runs first, and the forward reader is not
        consulted at all when it succeeds.

        Previously the forward reader ran first on every container and the
        self-relative one was reached only after it declined. Nothing about
        which container this is changed -- only which reader is asked first.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, shape="forward_self_relative"
        )
        forward = _Recorder(None)
        self_relative = _Recorder(FORWARD_SELF_RELATIVE_READING)

        plan, result = _plan(
            tmp_path, container, forward=forward, self_relative=self_relative
        )

        assert plan.shape == CONTAINER_FORWARD_SELF_RELATIVE
        assert result == FORWARD_SELF_RELATIVE_READING
        assert forward.calls == []
        assert len(self_relative.calls) == 1

    def test_a_self_relative_container_whose_reader_declines_reaches_the_forward_one(
        self, tmp_path: Path
    ) -> None:
        """No strategy became unreachable: precedence changed, the set did not.

        A classification is a statement about the bytes, not a commitment to an
        answer. When the reader it selects declines anyway, the container still
        goes to the full forward reader with all four of its strategies, so
        every table that decoded before this dispatch existed still decodes.
        That fallback is the second entry of the `readers` tuple, not a rung
        the caller adds.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, shape="forward_self_relative"
        )
        forward = _Recorder(FORWARD_BASE_RELATIVE_READING)
        self_relative = _Recorder(None)

        plan, result = _plan(
            tmp_path, container, forward=forward, self_relative=self_relative
        )

        assert result == FORWARD_BASE_RELATIVE_READING
        # The shape is what the bytes said; a reader declining does not retract
        # it, which is exactly what makes the R160 warning possible.
        assert plan.shape == CONTAINER_FORWARD_SELF_RELATIVE
        assert len(self_relative.calls) == 1
        assert len(forward.calls) == 1

    def test_a_base_relative_container_never_consults_the_self_relative_reader(
        self, tmp_path: Path
    ) -> None:
        """Skipping it is a no-op, not a shortcut.

        The self-relative reader's own first gate reads the same word at the
        same offset and declines on exactly the words a `forward_base_relative`
        classification accepts, so the call this plan no longer contains could
        only ever have returned None. `TestTheClassifier` in the sibling suite
        pins that equality directly; this pins that the plan relies on it.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, shape="forward_base_relative"
        )
        forward = _Recorder(FORWARD_BASE_RELATIVE_READING)
        self_relative = _Recorder(FORWARD_SELF_RELATIVE_READING)

        plan, result = _plan(
            tmp_path, container, forward=forward, self_relative=self_relative
        )

        assert result == FORWARD_BASE_RELATIVE_READING
        assert plan.shape == CONTAINER_FORWARD_BASE_RELATIVE
        assert self_relative.calls == []
        assert len(forward.calls) == 1

    def test_an_absolute_u32_container_is_read_before_the_forward_reader(
        self, tmp_path: Path
    ) -> None:
        """R160's arm, and the only one with no corpus image behind it.

        It is tried *before* the self-relative bijection, and this container is
        why: it carries a real `kallsyms_seqs_of_names` after its array, as a
        genuine `!CONFIG_64BIT && !CONFIG_RELOCATABLE` 7.0 image does, so the
        self-relative arm would claim it if it ran first.
        `TestTheTwoSevenZeroArmsAreOrderedByStrictness` below pins why running
        the absolute arm first cannot cost the self-relative one anything.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, shape="forward_absolute_u32", abi=ABI_X86_32
        )
        forward = _Recorder(None)
        self_relative = _Recorder(FORWARD_SELF_RELATIVE_READING)
        absolute_u32 = _Recorder(FORWARD_ABSOLUTE_U32_READING)

        plan, result = _plan(
            tmp_path, container,
            forward=forward,
            self_relative=self_relative,
            absolute_u32=absolute_u32,
            arch=X86_32Arch(),
        )

        assert plan.shape == CONTAINER_FORWARD_ABSOLUTE_U32
        assert result == FORWARD_ABSOLUTE_U32_READING
        assert self_relative.calls == []
        assert forward.calls == []
        # The decode the classifier already paid for rides into the reader, as
        # it does on the self-relative arm.
        assert len(absolute_u32.calls[0]["values"]) == NUM_SYMS

    def test_an_absolute_u32_container_whose_reader_declines_reaches_the_forward_one(
        self, tmp_path: Path
    ) -> None:
        """Same fallback chain as the self-relative arm, for the same reason."""
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, shape="forward_absolute_u32", abi=ABI_X86_32
        )
        forward = _Recorder(FORWARD_BASE_RELATIVE_READING)
        self_relative = _Recorder(None)
        absolute_u32 = _Recorder(None)

        _plan_, result = _plan(
            tmp_path, container,
            forward=forward,
            self_relative=self_relative,
            absolute_u32=absolute_u32,
            arch=X86_32Arch(),
        )

        assert result == FORWARD_BASE_RELATIVE_READING
        assert len(absolute_u32.calls) == 1
        assert len(forward.calls) == 1

    def test_an_unrecognised_container_names_no_shape_and_gets_the_forward_reader(
        self, tmp_path: Path
    ) -> None:
        """`shape is None` is what keeps strategies 3 and 4 reachable, and it is
        also what tells `_read_address_table_for_candidate` that the backward
        fallback is still allowed."""
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, shape="forward_base_relative"
        )
        # A container whose `token_index_phys` never resolved: no array was
        # located, so nothing was classified.
        path = write_kallsyms_container_dump(tmp_path, container)
        with MemoryDump(path) as dump:
            scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
            plan = scanner._forward_container_plan(
                dump,
                token_index_phys=0,
                num_syms=NUM_SYMS,
                arch=X86_64Arch(),
                markers_estimated_num_syms=0,
                all_decoded=list(container.decoded),
                num_syms_phys=container.num_syms_phys,
                names_phys=container.names_phys,
                token_table_phys=container.token_table_phys,
            )

        assert plan.shape is None
        assert plan.readers == ()
        assert plan.read() is None


class TestTheTwoSevenZeroArmsAreOrderedByStrictness:
    """Why `forward_absolute_u32` is classified before `forward_self_relative`.

    Both are 7.0 containers, both keep `kallsyms_seqs_of_names` where 6.4 keeps
    `kallsyms_relative_base`, and both are reached only when no acceptable base
    word sits there. So the order between them is not arbitrary -- it decides
    which reader a 32-bit 7.0 image gets, and R160 shipped with it wrong.

    The three tests below are the asymmetry argument, measured rather than
    asserted: the absolute gate refuses a self-relative container, the
    self-relative gate does *not* refuse an absolute one, and so the absolute
    arm has to run first. Nothing here replaces a reader; these are the
    detector gates themselves.
    """

    @staticmethod
    def _thirty_two_bit(shape: SyntheticContainerShape) -> KallsymsContainer:
        """One container of *shape* on a 32-bit ABI.

        32-bit for both, because `_forward_absolute_u32_values`' first gate is
        ``arch.pointer_size == 4`` and a 64-bit self-relative container would
        be refused by that gate rather than by the ones under test -- which
        would make this suite pass for a reason that proves nothing.
        """
        return synthetic_kallsyms_container(
            num_syms=NUM_SYMS, shape=shape, abi=ABI_X86_32
        )

    @staticmethod
    def _detect(
        tmp_path: Path, container: KallsymsContainer
    ) -> tuple[list[int] | None, list[int] | None]:
        """Run both detector gates over *container*: ``(absolute, self)``."""
        path = write_kallsyms_container_dump(tmp_path, container)
        arch = X86_32Arch()
        with MemoryDump(path) as dump:
            scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
            absolute = scanner._forward_absolute_u32_values(
                dump,
                offsets_phys=container.offsets_phys,
                num_syms=NUM_SYMS,
                arch=arch,
                all_decoded=list(container.decoded),
                anchors_phys=TableAnchors(
                    num_syms=container.num_syms_phys,
                    names=container.names_phys,
                    token_table=container.token_table_phys,
                    token_index=container.token_index_phys,
                ).as_symbol_offsets(),
            )
            self_relative = scanner._self_relative_offsets(
                dump, container.offsets_phys, NUM_SYMS, arch
            )
        return absolute, self_relative

    def test_the_absolute_arm_refuses_a_self_relative_container(
        self, tmp_path: Path
    ) -> None:
        """Running it first therefore cannot steal a 7.0 self-relative table.

        The raw `u32` words of a self-relative array are distances from their
        own slots, not addresses, so they fail either the non-decreasing gate
        (once any of them is negative and reads as 0xFF..) or
        `_mostly_in_kernel` (while they are all small and image-sized). The
        residue -- every entry negative -- dies on
        `_forward_absolute_phys_agrees`, because the self-relative encoding
        subtracts a different ``4 * j`` at each index and two anchors therefore
        imply two different constants.
        """
        absolute, self_relative = self._detect(
            tmp_path, self._thirty_two_bit("forward_self_relative")
        )

        assert absolute is None
        # The container really is one the self-relative gate claims, so the
        # refusal above is the absolute gate discriminating rather than both
        # gates declining on some unrelated defect in the fixture.
        assert self_relative is not None

    def test_the_self_relative_arm_does_not_refuse_an_absolute_container(
        self, tmp_path: Path
    ) -> None:
        """The bug R160 shipped with, pinned so the order cannot drift back.

        Adding ``4 * j`` to a sorted array leaves it sorted, the span stays
        image-sized, and the `kallsyms_seqs_of_names` after it is a real
        bijection whichever container wrote it -- so every gate inside
        `_self_relative_offsets` is satisfied by an absolute-`u32` array read
        as `i32`. Tried first, it claimed the container and R160's reader was
        unreachable on the only shape it exists for.
        """
        absolute, self_relative = self._detect(
            tmp_path, self._thirty_two_bit("forward_absolute_u32")
        )

        assert absolute is not None
        assert self_relative is not None

    def test_the_absolute_arm_claims_that_container_and_decodes_it(
        self, tmp_path: Path
    ) -> None:
        """The end the two gates above argue to, with the real readers in place.

        No recorder here: the plan is classified and read for real, so this
        also shows the fixture no longer needs the zeroed-seqs workaround to
        reach R160's reader.
        """
        container = self._thirty_two_bit("forward_absolute_u32")
        path = write_kallsyms_container_dump(tmp_path, container)
        with MemoryDump(path) as dump:
            scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
            plan = scanner._forward_container_plan(
                dump,
                token_index_phys=container.token_index_phys,
                num_syms=NUM_SYMS,
                arch=X86_32Arch(),
                markers_estimated_num_syms=0,
                all_decoded=list(container.decoded),
                num_syms_phys=container.num_syms_phys,
                names_phys=container.names_phys,
                token_table_phys=container.token_table_phys,
            )
            reading = plan.read()

        assert plan.shape == CONTAINER_FORWARD_ABSOLUTE_U32
        assert reading is not None
        resolved, base = reading
        assert base.container == CONTAINER_FORWARD_ABSOLUTE_U32
        assert base.strategy == "forward_absolute_u32"
        by_name = {name: resolved[index]
                   for index, (_, name) in enumerate(container.decoded)}
        for name, address in container.symbols.items():
            assert by_name[name] == address, name


class TestARecognisedForwardShapeDoesNotFallBackToTheBackwardReader:
    """R160: the silence that used to follow a forward container nobody read.

    `_read_address_table_for_candidate` asks the forward container first and
    the pre-6.2 backward table second. That second rung reads
    ``num_syms_offset - table_size`` -- the other side of `kallsyms_num_syms`
    from where a forward container keeps its array -- so once the classifier
    has *positively identified* a forward shape, anything the backward reader
    returns is a false positive rather than a rescue. Before R160 that
    combination produced no table and no word about it either.

    "Positively identified" is narrower than "forward", and the third test
    below is what pins the difference. The gate reads `ContainerPlan.evidence`
    against `_CONCLUSIVE_EVIDENCE`: `forward_self_relative` is
    recognised by an exhaustive bijection and `forward_absolute_u32` by anchor
    agreement, but `forward_base_relative` is recognised by a *single* word
    passing `_is_acceptable_base`, and `.rodata` on a pre-6.2 image is full of
    words that do. Suppressing on that one would let a cheap misclassification
    destroy a candidate the backward reader decodes correctly, which is a
    worse trade than the one the suppression was introduced to make.
    """

    @staticmethod
    def _candidate(
        tmp_path: Path,
        container: KallsymsContainer,
        *,
        backward: _Recorder,
    ) -> AddressTableReading | None:
        """Drive the whole candidate rung with every reader recorded."""
        path = write_kallsyms_container_dump(tmp_path, container)
        declining = _Recorder(None)
        with MemoryDump(path) as dump:
            scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
            scanner._read_forward_address_table = declining  # type: ignore[method-assign]
            scanner._read_self_relative_address_table = (  # type: ignore[method-assign]
                declining
            )
            scanner._read_address_table = backward  # type: ignore[method-assign]
            return scanner._read_address_table_for_candidate(
                dump,
                token_index_phys=container.token_index_phys,
                num_syms=NUM_SYMS,
                num_syms_phys=container.num_syms_phys,
                names_phys=container.names_phys,
                token_table_phys=container.token_table_phys,
                markers_estimated_num_syms=0,
                all_decoded=list(container.decoded),
                arch=X86_64Arch(),
                backward=None,
            )

    def test_the_backward_reader_is_never_asked_and_the_shape_is_named(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, shape="forward_self_relative"
        )
        backward = _Recorder(BACKWARD_READING)

        with caplog.at_level(logging.WARNING, logger=_SCANNER_LOGGER):
            result = self._candidate(tmp_path, container, backward=backward)

        assert result is None
        assert backward.calls == []
        warnings = [
            record.getMessage() for record in caplog.records
            if record.levelno == logging.WARNING
        ]
        assert any(CONTAINER_FORWARD_SELF_RELATIVE in text for text in warnings), (
            warnings
        )

    def test_an_unrecognised_container_still_falls_through_silently(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The stop is on *recognition*, not on the forward reader declining.

        A container the classifier names no shape for is the ordinary pre-6.4
        case -- the backward table is where the addresses actually are -- so it
        must still reach the backward reader, and must not warn. Zeroing the
        `kallsyms_relative_base` word is how the sibling suite produces that
        state: `_is_acceptable_base` rejects the linker's literal zero, and no
        other arm claims the container either.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, shape="forward_base_relative"
        )
        assert container.relative_base_phys is not None
        at = container.relative_base_phys - container.num_syms_phys
        body = bytearray(container.data)
        body[at:at + 8] = bytes(8)
        zeroed = replace(container, data=bytes(body))
        backward = _Recorder(BACKWARD_READING)

        with caplog.at_level(logging.WARNING, logger=_SCANNER_LOGGER):
            result = self._candidate(tmp_path, zeroed, backward=backward)

        assert result == BACKWARD_READING
        assert len(backward.calls) == 1
        assert [r for r in caplog.records if r.levelno == logging.WARNING] == []

    def test_a_base_relative_classification_still_reaches_the_backward_reader(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The narrowing, and the reason the suppression is not "is forward".

        This container *is* classified `forward_base_relative` -- its
        `kallsyms_relative_base` word is intact and acceptable, unlike the
        zeroed one above -- and its forward reader still declines. Under the
        original R160 gate that combination returned None and warned. It must
        not: all the classification cost was one pointer-sized word at
        ``offsets_phys + align(num_syms * 4, ptr)`` passing
        `_is_acceptable_base`, and on a genuine pre-6.2 image that offset is
        arbitrary `.rodata`, where kernel pointers are ordinary. A candidate
        whose address table really is behind `kallsyms_num_syms` must not be
        thrown away on a one-word coincidence, so this shape falls through as
        it did before R160.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, shape="forward_base_relative"
        )
        backward = _Recorder(BACKWARD_READING)

        with caplog.at_level(logging.WARNING, logger=_SCANNER_LOGGER):
            result = self._candidate(tmp_path, container, backward=backward)

        assert result == BACKWARD_READING
        assert len(backward.calls) == 1
        assert [r for r in caplog.records if r.levelno == logging.WARNING] == []


class TestOnlyConclusiveEvidenceSuppressesTheFallback:
    """`_CONCLUSIVE_EVIDENCE`, the narrowed gate itself.

    The strength of a recognition is carried on the plan, not derived from the
    shape it named: what a classification *cost* is a property of the
    classification. It is also contingent -- were a later rung to earn
    `forward_base_relative` by anchor agreement instead of by one word, the
    answer would flip while the shape stayed identical -- which is exactly what
    a table keyed on shape cannot express.
    """

    def test_every_evidence_strength_is_accounted_for(self) -> None:
        """No member of the `Literal` is silently neither in nor out."""
        strengths = set(get_args(ClassificationEvidence))
        assert strengths == {
            EVIDENCE_SINGLE_WORD, EVIDENCE_BIJECTION, EVIDENCE_ANCHOR_AGREEMENT,
        }
        assert strengths >= _CONCLUSIVE_EVIDENCE

    def test_only_the_two_seven_zero_recognitions_suppress_the_fallback(self) -> None:
        """`single_word` is absent, and that absence is the whole content.

        One word is all a `forward_base_relative` recognition costs; the other
        two stand behind an exhaustive bijection and an anchor agreement
        respectively, which is what makes them worth a candidate.
        """
        assert {
            EVIDENCE_BIJECTION, EVIDENCE_ANCHOR_AGREEMENT,
        } == _CONCLUSIVE_EVIDENCE
        assert EVIDENCE_SINGLE_WORD not in _CONCLUSIVE_EVIDENCE
        # An unrecognised container carries no evidence at all, so the gate
        # reads False on it without a `shape is not None` guard beside it.
        assert None not in _CONCLUSIVE_EVIDENCE

    def test_each_classification_carries_the_evidence_that_earned_it(
        self, tmp_path: Path
    ) -> None:
        """The field is set beside the gate that earned it, not inferred later."""
        earned: dict[str, ClassificationEvidence | None] = {
            "forward_base_relative": EVIDENCE_SINGLE_WORD,
            "forward_self_relative": EVIDENCE_BIJECTION,
        }
        for shape, evidence in earned.items():
            container = synthetic_kallsyms_container(
                num_syms=NUM_SYMS,
                shape=shape,  # type: ignore[arg-type]
            )
            plan, _ = _plan(
                tmp_path, container,
                forward=_Recorder(None), self_relative=_Recorder(None),
            )
            assert plan.shape == shape
            assert plan.evidence == evidence, shape

    def test_the_absolute_u32_classification_carries_anchor_agreement(
        self, tmp_path: Path
    ) -> None:
        """Split out because its container is 32-bit; see the sibling suite."""
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, shape="forward_absolute_u32", abi=ABI_X86_32
        )
        plan, _ = _plan(
            tmp_path, container,
            forward=_Recorder(None), self_relative=_Recorder(None),
            absolute_u32=_Recorder(None), arch=X86_32Arch(),
        )
        assert plan.shape == CONTAINER_FORWARD_ABSOLUTE_U32
        assert plan.evidence == EVIDENCE_ANCHOR_AGREEMENT


class TestAPlanIsAForwardClassificationOrNothing:
    """`ContainerPlan.__post_init__`, the production caller of `_shape_is_forward`.

    Only `_classify_forward_container` ever builds a plan, so a plan naming a
    shape whose address array lives *before* `kallsyms_num_syms` is a
    construction error rather than a container. Checking it here is what keeps
    the exhaustive `match` on a path production runs.
    """

    def test_a_backward_shape_is_refused(self) -> None:
        with pytest.raises(ValueError, match="forward container only"):
            ContainerPlan(
                shape=CONTAINER_BACKWARD_ABSOLUTE_U64,
                evidence=EVIDENCE_BIJECTION,
            )

    def test_every_forward_shape_is_accepted(self) -> None:
        for shape in get_args(ContainerShape):
            if not _shape_is_forward(shape):
                continue
            assert ContainerPlan(
                shape=shape, evidence=EVIDENCE_SINGLE_WORD
            ).shape == shape

    def test_a_shape_and_its_evidence_are_one_decision(self) -> None:
        """Neither half may be supplied without the other.

        The gate downstream reads `evidence` alone, so a named shape carrying
        no evidence would read as "not worth a candidate" for a reason nobody
        chose, and evidence without a shape would claim a recognition that
        never happened.
        """
        with pytest.raises(ValueError, match="one decision"):
            ContainerPlan(shape=CONTAINER_FORWARD_SELF_RELATIVE)
        with pytest.raises(ValueError, match="one decision"):
            ContainerPlan(shape=None, evidence=EVIDENCE_BIJECTION)

    def test_a_shape_outside_the_literal_is_refused_at_runtime(self) -> None:
        """The runtime half of `_assert_never`, reached through the constructor
        rather than by calling the predicate directly."""
        with pytest.raises(AssertionError, match="unhandled container shape"):
            ContainerPlan(
                shape="sideways_base_relative",  # type: ignore[arg-type]
                evidence=EVIDENCE_BIJECTION,
            )


class TestEveryShapeHasASide:
    """`_shape_is_forward` must answer for every `ContainerShape`, not most.

    Its `match` ends in `_assert_never`, so a seventh member added without an
    arm is already a `mypy` error at that call. This is the runtime half of the
    same claim, for the same reason the project keeps both: `mypy src/` is a
    separate command from `pytest`, and a shape can be added in a session where
    only one of them is run.

    The question is about *position* -- which side of `kallsyms_num_syms` the
    address array lives on. How strongly a classification was earned is a
    different question, answered by `ClassificationEvidence` and pinned by the
    suite above, because it is a property of the classification rather than of
    the shape.
    """

    def test_every_literal_member_is_classified(self) -> None:
        shapes = get_args(ContainerShape)
        assert len(shapes) == 6
        for shape in shapes:
            # A bool, and not an exception: the point is that each member has
            # an arm, whichever side it names.
            assert isinstance(_shape_is_forward(shape), bool), shape

    def test_the_three_forward_shapes_are_the_ones_read_after_token_index(
        self,
    ) -> None:
        forward = {
            shape for shape in get_args(ContainerShape) if _shape_is_forward(shape)
        }
        assert forward == {
            CONTAINER_FORWARD_BASE_RELATIVE,
            CONTAINER_FORWARD_SELF_RELATIVE,
            CONTAINER_FORWARD_ABSOLUTE_U32,
        }

    def test_a_shape_outside_the_literal_is_refused_at_runtime(self) -> None:
        """The runtime half of `_assert_never`, for a shape read back out of
        `ScanResult.metadata` rather than written in this module."""
        with pytest.raises(AssertionError, match="unhandled container shape"):
            _shape_is_forward("sideways_base_relative")  # type: ignore[arg-type]


class TestTheFixtureBuilderDispatchIsExhaustive:
    """`synthetic_kallsyms_container` must not build a shape it was not asked for.

    The builder used to choose its element width, its offset arithmetic and its
    trailer with three separate `if`/`elif` ladders over
    `SyntheticContainerShape`, each ending in an implicit `else`. A fourth
    member added to that `Literal` type-checked clean and fell into all three
    `else` arms at once, so the fixture built a `forward_base_relative`
    container *under the new shape's name* -- and any test asserting only that
    a decode recognised something passed for the wrong reason.

    That is not a hypothetical failure mode for this builder. `R160`'s
    absolute-`u32` reader first passed its own suite only because this same
    file wrote a run of zeroes where `kallsyms_seqs_of_names` belongs. And the
    shape it guards, `forward_absolute_u32`, is synthetic-only -- no corpus
    image reaches that reader -- so this fixture is the *entire* evidence base
    for it.

    The primary guard is `mypy`: the dispatch is now one `match` ending in
    `_assert_never_shape`, and a new member makes that call an `arg-type`
    error. This class is the runtime half, kept for the same reason the
    scanner keeps both -- `mypy src/` and `pytest` are separate commands, and a
    shape can be added in a session that runs only one.
    """

    def test_an_unknown_shape_raises_rather_than_building_a_base_relative_one(
        self,
    ) -> None:
        with pytest.raises(
            AssertionError, match="unhandled synthetic container shape"
        ):
            synthetic_kallsyms_container(
                num_syms=NUM_SYMS,
                shape="forward_made_up_shape",  # type: ignore[arg-type]
            )

    def test_each_declared_shape_builds_a_container_that_is_that_shape(
        self,
    ) -> None:
        """Every member reaches an arm of its own, and no two share one.

        `relative_base_phys` is the discriminator the builder itself exposes:
        the two 7.0 containers have no `kallsyms_relative_base` at all and put
        `kallsyms_seqs_of_names` in those bytes, while the 6.4 container is
        defined by having one. A member falling through to the wrong arm shows
        up here as the wrong answer, not as a silent pass.
        """
        shapes = get_args(SyntheticContainerShape)
        assert len(shapes) == 3

        built: dict[str, KallsymsContainer] = {}
        for shape in shapes:
            # Only a 32-bit ABI can hold the absolute-u32 container: its
            # entries are whole kernel VAs stored in four bytes.
            abi = (
                ABI_X86_32 if shape == CONTAINER_FORWARD_ABSOLUTE_U32
                else ABI_X86_64
            )
            built[shape] = synthetic_kallsyms_container(
                num_syms=NUM_SYMS, shape=shape, abi=abi,
            )
            assert built[shape].shape == shape

        assert built[CONTAINER_FORWARD_BASE_RELATIVE].relative_base_phys is not None
        assert built[CONTAINER_FORWARD_SELF_RELATIVE].relative_base_phys is None
        assert built[CONTAINER_FORWARD_ABSOLUTE_U32].relative_base_phys is None
