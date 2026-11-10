"""The KASLR frame and translation facts the data-symbol synthesis works in."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts


@dataclass(frozen=True)
class _KaslrFrame:
    """The link frame and the running kernel's frame, for one KASLR shift.

    Both directions mask, so a tagged AArch64 pointer survives either one.
    """

    arch: ArchDefinition
    shift: int

    def reshift(self, deshifted_va: int) -> int:
        """Convert a de-shifted ISF address back into the runtime frame.

        The inverse of `deshift`: the symbol table holds de-shifted addresses
        while every derivation walks live memory, so cross-checks need one frame.
        """
        return self.arch.mask_pointer(self.arch.reshift_va(deshifted_va, self.shift))

    def deshift(self, runtime_va: int) -> int:
        """Convert a runtime VA to the de-shifted ISF base VA, masked.

        `deshift_va` leaves a non-kernel VA alone (and returns the value untouched
        at shift 0); the outer `mask_pointer` strips a tag either way.
        """
        return self.arch.mask_pointer(self.arch.deshift_va(runtime_va, self.shift))


@dataclass(frozen=True)
class TranslationFacts:
    """What the dump's translation is keyed on, as the pipeline already knows it."""

    vmcoreinfo: VMCoreinfoFacts | None = None
    inferred_va_bits: int | None = None
    kernel_version: str | None = None


def _settled_release(kernel_version: str | None, vmcoreinfo: VMCoreinfoFacts | None) -> str | None:
    """The release the translation is keyed on: the explicit one, else the note's.

    An empty ``osrelease`` is no release at all -- "" would key the generation
    table on a string that matches no version.
    """
    if kernel_version is None and vmcoreinfo is not None:
        return vmcoreinfo.osrelease or None
    return kernel_version
