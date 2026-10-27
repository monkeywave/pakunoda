"""Two ``linux_banner`` copies of one release and the table that vouches for one (N5-22).

Shared by the banner-copy suites (`core.translate.image_delta_agreements`,
`scanners.linux_banner_scanner.choose_banner_copy`,
`profile_selector.settle_banner_copy`). Every symbol sits a fixed distance
past ``linux_banner``, as in one kernel image, so a copy's own delta places
each of them that distance past the copy. Dumps are built with the shared
`tests.conftest.raw_dump` fixture.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.core.translate import RUNNING_IDLE_COMM
from tests.conftest import banner_result

if TYPE_CHECKING:
    from pakunoda.core.scan_result import ScanResult

RELEASE = "6.8.5-301.fc40.x86_64"
OTHER_RELEASE = "6.8.4-200.fc40.x86_64"
BANNER_VA = 0xFFFF_FFFF_8200_0000
INIT_TASK_OFF = 0x4000
UTS_OFF = 0x6000
PROC_BANNER_OFF = 0x7000
#: ``task_struct.comm`` as BTF would give it.
COMM_OFFSET = 0x100
#: Where a window-only (no ``comm`` offset) check finds another CPU's idle comm.
WINDOW_COMM_OFF = 0x900
SYMBOLS = {
    "linux_banner": BANNER_VA,
    "init_task": BANNER_VA + INIT_TASK_OFF,
    "init_uts_ns": BANNER_VA + UTS_OFF,
    "linux_proc_banner": BANNER_VA + PROC_BANNER_OFF,
}
#: Two page-aligned copies: the earlier one is the never-booted image's.
STALE = 0x1000
RUNNING = 0x10000
#: A third page-aligned copy, for an ambiguous pair or another release.
THIRD = 0x18000
#: Big enough for every copy's ``init_task`` window.
DUMP_SIZE = 0x20000
STALE_TEXT = f"Linux version {RELEASE} (stale) #1\n".encode()
RUNNING_TEXT = f"Linux version {RELEASE} (running) #1\n".encode()


def banner_copy(offset: int, data: bytes = RUNNING_TEXT, release: str = RELEASE) -> ScanResult:
    """A ``linux_banner`` scan hit of *release* at *offset*."""
    return banner_result(offset=offset, version=release, data=data)


def comm_at(
    copy: int, comm: bytes = RUNNING_IDLE_COMM, offset: int = COMM_OFFSET
) -> dict[int, bytes]:
    """*comm* at *offset* into the ``init_task`` *copy*'s delta places."""
    return {copy + INIT_TASK_OFF + offset: comm}


def releases_at(copy: int) -> dict[int, bytes]:
    """The release at the ``init_uts_ns`` and ``linux_proc_banner`` *copy*'s delta places."""
    return {copy + UTS_OFF: RELEASE.encode(), copy + PROC_BANNER_OFF: RELEASE.encode()}
