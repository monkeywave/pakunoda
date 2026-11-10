"""The optional static objects and their routes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar

from pakunoda.recovery.ftrace_mod_maps import (
    FTRACE_MOD_MAPS_NO_BODY_WARNING,
    recover_ftrace_mod_maps,
)
from pakunoda.recovery.ftrace_ops import recover_ftrace_pair
from pakunoda.recovery.notifier_heads import (
    KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING,
    recover_keyboard_notifier_list,
)
from pakunoda.recovery.prog_idr import recover_prog_idr
from pakunoda.recovery.sched_classes import recover_sched_classes
from pakunoda.recovery.tty_drivers import TTY_DRIVERS_NO_BODY_WARNING, recover_tty_drivers

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping

    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.swept_bodies import SweptBodies
    from pakunoda.symbol_synthesis.context import _LateInputs
    from pakunoda.symbol_synthesis.post_merge import PostMergeContext
    from pakunoda.symbol_synthesis.readers import _VaReader
    from pakunoda.symbol_synthesis.reporting import _Publication

from pakunoda._logging import synthesis_logger as logger
from pakunoda.symbol_synthesis.config_gate import static_objects_missing
from pakunoda.symbol_synthesis.families import family
from pakunoda.symbol_synthesis.symbol_sets import (
    FTRACE_MOD_MAPS,
    KEYBOARD_NOTIFIER_LIST,
    PROG_IDR,
    TTY_DRIVERS,
)
from pakunoda.symbol_synthesis.windows import _data_window

#: `PipelineResult.metadata` key naming the route behind every static object a
#: synthesis or tier published, and marking `PAKUNODA_SYS_CALL_TABLE_END` as
#: a Pakunoda marker rather than a kernel symbol. Written only on a publication.
STATIC_OBJECT_PROVENANCE_KEY = "static_object_provenance"


@dataclass(frozen=True)
class _StaticObjectInputs:
    """What every static-object recovery reads, all in the runtime frame."""

    btf_table: BTFTypeTable
    reader: _VaReader
    bodies: SweptBodies | None
    is_text: Callable[[int], bool]
    data_window: tuple[int, int] | None
    init_task_va: int


_Found = tuple[dict[str, int], dict[str, str]]


#: ``(family key, route label, recovery)``; the names are `families.family`'s.
_Route = tuple[str, str, "Callable[[_StaticObjectInputs], _Found]"]


def _single(name: str, runtime_va: int | None, reason: str) -> _Found:
    """One recovery's ``(va | None, reason)`` as the ``(found, refused)`` pair."""
    if runtime_va is None:
        return {}, {name: reason}
    if reason:
        logger.info(reason)
    return {name: runtime_va}, {}


def _prog_idr_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_prog_idr`: the data-window scan and, under ALL=n, its code."""
    return _single(
        PROG_IDR,
        *recover_prog_idr(
            btf_table=inputs.btf_table,
            reads=inputs.reader,
            data_window=inputs.data_window,
            bodies=inputs.bodies,
        ),
    )


def _keyboard_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_keyboard_notifier_list` over the exported wrappers."""
    if inputs.bodies is None:
        return _single(KEYBOARD_NOTIFIER_LIST, None, KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING)
    return _single(
        KEYBOARD_NOTIFIER_LIST,
        *recover_keyboard_notifier_list(
            bodies=inputs.bodies,
            reads=inputs.reader,
            btf_table=inputs.btf_table,
            is_text=inputs.is_text,
        ),
    )


def _tty_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_tty_drivers` over the exported ``tty_register_driver``."""
    if inputs.bodies is None:
        return _single(TTY_DRIVERS, None, TTY_DRIVERS_NO_BODY_WARNING)
    return _single(
        TTY_DRIVERS,
        *recover_tty_drivers(
            bodies=inputs.bodies,
            reads=inputs.reader,
            btf_table=inputs.btf_table,
        ),
    )


def _ftrace_mod_maps_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_ftrace_mod_maps` over the two text walkers of the list."""
    if inputs.bodies is None:
        return _single(FTRACE_MOD_MAPS, None, FTRACE_MOD_MAPS_NO_BODY_WARNING)
    return _single(
        FTRACE_MOD_MAPS,
        *recover_ftrace_mod_maps(
            bodies=inputs.bodies,
            reads=inputs.reader,
            btf_table=inputs.btf_table,
        ),
    )


def _ftrace_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_ftrace_pair`: both names or neither."""
    return recover_ftrace_pair(
        btf_table=inputs.btf_table,
        reads=inputs.reader,
        bodies=inputs.bodies,
        word_bytes=inputs.reader.arch.pointer_size,
    )


def _sched_route(inputs: _StaticObjectInputs) -> _Found:
    """`recover_sched_classes` from the task ring and the class layout."""
    return recover_sched_classes(
        btf_table=inputs.btf_table,
        reads=inputs.reader,
        init_task_va=inputs.init_task_va,
        is_text=inputs.is_text,
    )


#: ``(family key, route label, recovery)``, run in this order. A family runs
#: only when one of its names is wanted, and only wanted names are kept from it.
_STATIC_OBJECT_ROUTES: tuple[_Route, ...] = (
    (PROG_IDR, "recovery.prog_idr", _prog_idr_route),
    (KEYBOARD_NOTIFIER_LIST, "recovery.notifier_heads", _keyboard_route),
    (TTY_DRIVERS, "recovery.tty_drivers", _tty_route),
    (FTRACE_MOD_MAPS, "recovery.ftrace_mod_maps", _ftrace_mod_maps_route),
    ("ftrace_ops", "recovery.ftrace_ops", _ftrace_route),
    ("sched_classes", "recovery.sched_classes", _sched_route),
)

#: The family keys `StaticObjectsStep` publishes, in route order.
STATIC_OBJECT_ROUTE_FAMILIES: tuple[str, ...] = tuple(key for key, _, _ in _STATIC_OBJECT_ROUTES)

#: Each route's family names, resolved once and in route order, so
#: `resolve_static_objects` does not rescan `families.FAMILIES` per call.
_STATIC_OBJECT_ROUTE_NAMES: tuple[frozenset[str], ...] = tuple(
    family(key).names for key in STATIC_OBJECT_ROUTE_FAMILIES
)


@dataclass(frozen=True)
class StaticObjectOutcome:
    """The static-object routes' answer: runtime VAs, refusals, and the route behind each VA."""

    found: dict[str, int]
    refusals: dict[str, str]
    routes: dict[str, str]


def resolve_static_objects(
    inputs: _StaticObjectInputs,
    wanted: Collection[str],
) -> StaticObjectOutcome:
    """Run every route with a *wanted* name; keep *wanted* names only (gap-only)."""
    found: dict[str, int] = {}
    refusals: dict[str, str] = {}
    routes: dict[str, str] = {}
    wanted_names = set(wanted)
    for names, (_, label, route) in zip(
        _STATIC_OBJECT_ROUTE_NAMES, _STATIC_OBJECT_ROUTES, strict=True
    ):
        if names.isdisjoint(wanted_names):
            continue
        hits, misses = route(inputs)
        found.update({n: va for n, va in hits.items() if n in wanted_names})
        refusals.update({n: why for n, why in misses.items() if n in wanted_names})
        routes.update({n: label for n in hits if n in wanted_names})
    return StaticObjectOutcome(found, refusals, routes)


def _record_static_routes(
    routes: Mapping[str, Mapping[str, Any] | str],
    metadata_sink: dict[str, Any] | None,
) -> None:
    """Merge *routes* into `STATIC_OBJECT_PROVENANCE_KEY`; nothing when empty."""
    if not routes or metadata_sink is None:
        return
    record = metadata_sink.setdefault(STATIC_OBJECT_PROVENANCE_KEY, {})
    record.update(
        {name: route if isinstance(route, str) else dict(route) for name, route in routes.items()}
    )


def _recover_static_objects_step(
    inputs: _StaticObjectInputs,
    out: _Publication,
    *,
    present: Collection[str] | None,
    metadata_sink: dict[str, Any] | None,
) -> None:
    """Publish the static objects the table lacks; nothing at all when it lacks none."""
    wanted = static_objects_missing(inputs.btf_table, present)
    if not wanted:
        return
    outcome = resolve_static_objects(inputs, wanted)
    out.adopt(outcome.found, outcome.refusals)
    _record_static_routes(outcome.routes, metadata_sink)


@dataclass(frozen=True)
class StaticObjectRecovery:
    """The post-merge tier's answer: de-shifted symbols, refusals and routes."""

    symbols: dict[str, int]
    refusals: dict[str, str]
    routes: dict[str, str]


def recover_static_objects(
    context: PostMergeContext,
    btf_table: BTFTypeTable,
    symbols: Mapping[str, int],
    *,
    wanted: Collection[str],
) -> StaticObjectRecovery:
    """The static-object routes outside the synthesis, for an already-merged table.

    Reads through the run's shared *context* (`post_merge_context`) and decides
    exactly as the synthesis step does (`resolve_static_objects`). The caller
    gates on `static_objects_missing`.
    """
    arch, translator = context.reader.arch, context.translator
    inputs = _StaticObjectInputs(
        btf_table,
        context.reader,
        context.bodies,
        context.is_text,
        _data_window(
            symbols, arch, context.frame.shift, translator.translate, context.init_task_va
        ),
        context.init_task_va,
    )
    outcome = resolve_static_objects(inputs, wanted)
    return StaticObjectRecovery(
        arch.deshift_symbols(outcome.found, context.frame.shift),
        outcome.refusals,
        outcome.routes,
    )


@dataclass(frozen=True)
class StaticObjectsStep:
    """The optional static objects, gap-only.

    *present* is the static-object gap view (`_Gaps.static`); the routes each
    object took go to the publication's metadata sink.
    """

    name: ClassVar[str] = "static_objects"
    inputs: _StaticObjectInputs
    present: Collection[str] | None

    @classmethod
    def bind(cls, ctx: _LateInputs) -> StaticObjectsStep:
        """Bind to the static-object inputs and their gap view."""
        phases = ctx.phases
        return cls(phases.reads.static, ctx.run.request.gaps.static())

    def run(self, out: _Publication) -> None:
        """Publish the static objects the table lacks."""
        _recover_static_objects_step(
            self.inputs,
            out,
            present=self.present,
            metadata_sink=out.metadata,
        )
