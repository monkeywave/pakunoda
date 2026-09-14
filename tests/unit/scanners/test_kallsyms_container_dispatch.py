"""Which reader `_read_address_table_after_index` *chooses*.

Kept apart from test_kallsyms_self_relative_table.py and
test_kallsyms_forward_address_table.py, which are about which reader is
*correct*. Both questions used to have one answer, because the dispatcher
discovered the container by handing the table to a reader and watching it
decline -- so a test of the choice was indistinguishable from a test of the
decode. `_classify_forward_container` separates them: the verdict is reached
before either reader runs, and these three tests pin what the dispatcher does
with it. Both readers are replaced by recorders here, so nothing below depends
on either one being right.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.kallsyms_scanner import (
    CONTAINER_FORWARD_BASE_RELATIVE,
    CONTAINER_FORWARD_SELF_RELATIVE,
    FORWARD_BASE_RELATIVE,
    FORWARD_SELF_RELATIVE,
    AddressTableReading,
    ForwardTableContext,
    KallsymsScanner,
    ResolvedBase,
)
from tests.fixtures.generate_fixtures import (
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

    from tests.fixtures.generate_fixtures import KallsymsContainer

#: Distinguishable answers, so a test can name *which* reader produced the
#: result rather than only that some reader did. Both names carry the container
#: their reader stands for: the second was once bare ``FORWARD_READING``, which
#: is also what `test_kallsyms_candidate_address_rung.py` called a constant
#: standing for something else.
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


class _Recorder:
    """A stand-in reader that answers a fixed way and remembers being asked."""

    def __init__(self, answer: AddressTableReading | None) -> None:
        self._answer = answer
        self.contexts: list[ForwardTableContext] = []

    def __call__(self, ctx: ForwardTableContext) -> AddressTableReading | None:
        self.contexts.append(ctx)
        return self._answer


def _dispatch(
    tmp_path: Path,
    container: KallsymsContainer,
    *,
    forward: _Recorder,
    self_relative: _Recorder,
) -> AddressTableReading | None:
    """Drive the dispatcher over *container* with both readers recorded."""
    path = write_kallsyms_container_dump(tmp_path, container)
    with MemoryDump(path) as dump:
        scanner = KallsymsScanner(kernel_version=KERNEL_VERSION)
        scanner._read_forward_address_table = forward  # type: ignore[method-assign]
        scanner._read_self_relative_address_table = (  # type: ignore[method-assign]
            self_relative
        )
        return scanner._read_address_table_after_index(
            dump,
            token_index_phys=container.token_index_phys,
            num_syms=NUM_SYMS,
            arch=X86_64Arch(),
            markers_estimated_num_syms=0,
            all_decoded=[("T", "_text")],
            num_syms_phys=container.num_syms_phys,
            names_phys=container.names_phys,
            token_table_phys=container.token_table_phys,
        )


class TestTheDispatchFollowsTheVerdict:
    """The verdict picks the reader; it is no longer picked by elimination."""

    def test_a_self_relative_verdict_wins_before_the_forward_reader_is_asked(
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
            num_syms=NUM_SYMS, self_relative=True
        )
        forward = _Recorder(None)
        self_relative = _Recorder(FORWARD_SELF_RELATIVE_READING)

        result = _dispatch(
            tmp_path, container, forward=forward, self_relative=self_relative
        )

        assert result == FORWARD_SELF_RELATIVE_READING
        assert forward.contexts == []
        assert len(self_relative.contexts) == 1
        assert self_relative.contexts[0].verdict == FORWARD_SELF_RELATIVE

    def test_a_self_relative_verdict_whose_reader_declines_reaches_the_forward_one(
        self, tmp_path: Path
    ) -> None:
        """No strategy became unreachable: precedence changed, the set did not.

        A verdict is a statement about the bytes, not a commitment to an
        answer. When the reader it selects declines anyway, the container still
        goes to the full forward reader with all four of its strategies, so
        every table that decoded before this dispatch existed still decodes.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=True
        )
        forward = _Recorder(FORWARD_BASE_RELATIVE_READING)
        self_relative = _Recorder(None)

        result = _dispatch(
            tmp_path, container, forward=forward, self_relative=self_relative
        )

        assert result == FORWARD_BASE_RELATIVE_READING
        assert len(self_relative.contexts) == 1
        assert len(forward.contexts) == 1

    def test_a_base_relative_verdict_never_consults_the_self_relative_reader(
        self, tmp_path: Path
    ) -> None:
        """Skipping it is a no-op, not a shortcut.

        The self-relative reader's own first gate reads the same word at the
        same offset and declines on exactly the words a `base_relative` verdict
        accepts, so the call this dispatch no longer makes could only ever have
        returned None. `TestTheClassifier` in the sibling suite pins that
        equality directly; this pins that the dispatcher relies on it.
        """
        container = synthetic_kallsyms_container(
            num_syms=NUM_SYMS, self_relative=False
        )
        forward = _Recorder(FORWARD_BASE_RELATIVE_READING)
        self_relative = _Recorder(FORWARD_SELF_RELATIVE_READING)

        result = _dispatch(
            tmp_path, container, forward=forward, self_relative=self_relative
        )

        assert result == FORWARD_BASE_RELATIVE_READING
        assert self_relative.contexts == []
        assert len(forward.contexts) == 1
        assert forward.contexts[0].verdict == FORWARD_BASE_RELATIVE
