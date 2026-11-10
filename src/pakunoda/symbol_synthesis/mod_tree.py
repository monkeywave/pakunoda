"""The ``mod_tree`` recovery step and the published module window."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar

from pakunoda.recovery.mod_tree import recover_mod_tree
from pakunoda.recovery.module_symbols import read_loaded_modules

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.translate import VirtualTranslator
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.module_symbols import ModuleRegion
    from pakunoda.symbol_synthesis.context import _LateInputs
    from pakunoda.symbol_synthesis.readers import _VaReader
    from pakunoda.symbol_synthesis.reporting import _Publication

from pakunoda._logging import synthesis_logger as logger
from pakunoda.symbol_synthesis.config_gate import applicable_missing
from pakunoda.symbol_synthesis.static_objects import _record_static_routes, _StaticObjectInputs
from pakunoda.symbol_synthesis.symbol_sets import MOD_TREE

#: Recorded when a table lacking ``mod_tree`` meets BTF without its root.
#:
#: ``mod_tree`` is demanded, so it may not go missing in silence: BTF that
#: defines no `struct mod_tree_root` describes a build with no module latch
#: tree, and that is the reason. Never recorded when the table already names
#: ``mod_tree`` -- the step is gap-only.
MOD_TREE_NOT_APPLICABLE_WARNING = (
    "'mod_tree' was not recovered: BTF defines no struct mod_tree_root "
    "(CONFIG_MODULES=n or no latch tree)"
)


def _loaded_module_regions(
    head: int | None,
    btf_table: BTFTypeTable,
    reader: _VaReader,
) -> tuple[ModuleRegion, ...] | None:
    """The modules on the ring at runtime *head*, or None when it cannot be walked."""
    if head is None:
        return None
    regions = read_loaded_modules(
        head,
        btf_table=btf_table,
        read_ptr_at_va=reader.ptr,
        read_bytes_at_va=reader.raw,
        read_u32_at_va=reader.u32,
    )
    if isinstance(regions, str):
        logger.debug("mod_tree: no module seeds: %s", regions)
        return None
    return regions


def _modules_head_va(
    recovered: int | str,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> int | None:
    """``modules``' runtime VA: the synthesis's own answer, else the table's."""
    if isinstance(recovered, int):
        return recovered
    listed = None if symbols is None else symbols.get("modules")
    return None if listed is None else reshift(listed)


def published_module_window(vmcoreinfo: VMCoreinfoFacts | None) -> tuple[int, int] | None:
    """``[MODULES_VADDR, VMALLOC_END)`` as vmcoreinfo states it, inclusive, or None.

    The image-stated counterpart of `ArchDefinition.module_va_range`, built the
    way `core.translate` joins the same two ranges: module space and vmalloc
    are one page-table-mapped span. Both are required -- `MODULES_END` alone
    is not a ceiling on arm64, where modules may be placed above it.
    """
    if vmcoreinfo is None:
        return None
    modules, vmalloc = vmcoreinfo.modules_range, vmcoreinfo.vmalloc_range
    if modules is None or vmalloc is None:
        return None
    return (modules[0], vmalloc[1] - 1)


def _recover_mod_tree_step(
    inputs: _StaticObjectInputs,
    modules: Sequence[ModuleRegion] | None,
    module_range: tuple[int, int] | None,
    out: _Publication,
    metadata_sink: dict[str, Any] | None,
) -> None:
    """Publish `mod_tree` by its code and latch-tree routes, or file the refusal."""
    runtime_va, reason = recover_mod_tree(
        btf_table=inputs.btf_table,
        reads=inputs.reader,
        bodies=inputs.bodies,
        modules=modules,
        data_window=inputs.data_window,
        module_range=module_range,
    )
    out.one(MOD_TREE, runtime_va, reason)
    if runtime_va is not None:
        _record_static_routes({MOD_TREE: "recovery.mod_tree"}, metadata_sink)


@dataclass(frozen=True)
class ModTreeStep:
    """`mod_tree`, right after the `modules` head that seeds its latch-tree route.

    Not sought where BTF lacks `struct mod_tree_root` or the table already
    names it; either way the name is accounted for here, so the backstop's
    generic sweep never reaches it. *present* is the static-object gap view
    (`_Gaps.static`). *translator* is the walking one. *modules_head* is what
    the ``modules`` step returned: the runtime head, or why there is none.
    """

    name: ClassVar[str] = "mod_tree"
    inputs: _StaticObjectInputs
    arch: ArchDefinition
    translator: VirtualTranslator
    release: str | None
    vmcoreinfo: VMCoreinfoFacts | None
    symbols: Mapping[str, int] | None
    reshift: Callable[[int], int]
    present: Collection[str] | None
    modules_head: int | str

    @classmethod
    def bind(cls, ctx: _LateInputs) -> ModTreeStep:
        """Bind gap-only, through the static-object view, to the ``modules`` answer."""
        phases, run = ctx.phases, ctx.run
        return cls(
            phases.reads.static,
            run.arch,
            phases.walking.translator,
            phases.image.release,
            run.request.facts.vmcoreinfo,
            run.symbols,
            run.frame.reshift,
            run.request.gaps.static(),
            ctx.modules_head,
        )

    def run(self, out: _Publication) -> None:
        """Recover; refuse aloud when inapplicable, excuse when the table names it."""
        if applicable_missing({MOD_TREE}, self.inputs.btf_table, self.present):
            _recover_mod_tree_step(
                self.inputs,
                self._loaded_modules(),
                self._module_range(),
                out,
                out.metadata,
            )
        elif self.present is None or MOD_TREE not in self.present:
            # Demanded, so inapplicable is said aloud; only the optional
            # families stay silent when BTF excuses them.
            out.reporter.refuse(MOD_TREE, MOD_TREE_NOT_APPLICABLE_WARNING)
        else:
            out.reporter.excuse(MOD_TREE)

    def _loaded_modules(self) -> tuple[ModuleRegion, ...] | None:
        """The modules on the ring at the synthesis's (or the table's) head."""
        return _loaded_module_regions(
            _modules_head_va(self.modules_head, self.symbols, self.reshift),
            self.inputs.btf_table,
            self.inputs.reader,
        )

    def _module_range(self) -> tuple[int, int] | None:
        """The architecture's module window, else the one vmcoreinfo publishes."""
        return self.arch.module_va_range(
            va_bits=self.translator.va_bits, kernel_version=self.release
        ) or published_module_window(self.vmcoreinfo)
