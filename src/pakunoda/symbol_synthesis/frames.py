"""The KASLR frame and translation facts the data-symbol synthesis works in.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts


@dataclass(frozen=True)
class _KaslrFrame:
    """The link frame and the running kernel's frame, for one KASLR shift.

    The one place both directions live, shared by `synthesize_data_symbols`
    and `recover_proc_net_symbols`. Both mask, so a tagged AArch64 pointer
    survives either direction.
    """

    arch: ArchDefinition
    shift: int

    def reshift(self, deshifted_va: int) -> int:
        """Convert a de-shifted ISF address back into the runtime frame.

        The inverse of `deshift`, and needed for exactly one reason: the
        symbol table the recoveries are handed holds de-shifted addresses while
        every derivation walks live memory, so a cross-check between them
        has to happen in one frame. Comparing the two frames directly would
        make agreement impossible on a KASLR dump and vacuous without one.
        """
        return self.arch.mask_pointer(self.arch.reshift_va(deshifted_va, self.shift))

    def deshift(self, runtime_va: int) -> int:
        """Convert runtime VA to de-shifted ISF base VA.

        Delegates so the de-shift arithmetic exists once in the codebase. The
        outer `mask_pointer` is what makes the delegation behaviour-identical:
        at shift 0 `deshift_va` returns the value untouched, where this used to
        mask it, and masking is idempotent on every architecture that defines
        one. `deshift_va` additionally leaves a non-kernel-VA alone, which is a
        no-op on the pointer-derived call sites -- `_read_ptr` already gates on
        `is_kernel_va` -- and on the scanner-derived ones it can only avoid
        pushing an already-suspect value further out of range.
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
