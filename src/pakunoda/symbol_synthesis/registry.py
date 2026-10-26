"""The gap-fill step protocols of the data-symbol synthesis (R251).

Every write the synthesis makes -- to the result, the refusal and warning
sinks and the metadata sink -- and every log line happens in
`synthesis.SYNTHESIS_ORDER`, which `pakunoda.symbol_synthesis.synthesis`
assembles. Its gap-fill entries are single-sourced: the per-phase tuples of
step classes there are what `bind_steps` binds and what `step_names` names,
so a gap-fill step's class is the one source of both its name and its place.
The anchor-step names (`synthesis._IMAGE_STEPS`,
`synthesis._MODULE_HEAD_STEPS`) are declared beside the explicit calls that
run those steps, and `test_every_step_of_the_synthesis_runs_in_synthesis_order`
pins that the two agree. Names in angle brackets are phases that publish
nothing of their own (translation, the walker build, the shared readers, the
backstop). The order cannot live here: every step module imports this one.

A `GapFillStep` holds only the inputs that exist when it is bound; anything an
earlier step produces is read inside ``run``. Its ``run`` calls the recovery by
its global name in the step's own module, so a test that patches that name
still reaches it -- a registry must never hold a reference to the function,
and neither may a step's ``bind``. Steps that hand values on (the anchor
steps) are called explicitly instead, so the data flow stays visible in their
signatures.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar, Protocol, TypeVar

if TYPE_CHECKING:
    from collections.abc import Iterable

    from pakunoda.symbol_synthesis.reporting import _Publication

_Context = TypeVar("_Context", contravariant=True)


class GapFillStep(Protocol):
    """A recovery that only publishes through *out* and hands nothing on."""

    name: ClassVar[str]

    def run(self, out: _Publication) -> None:
        """Publish or refuse this step's symbols through *out*."""


class GapFillStepClass(Protocol[_Context]):
    """A gap-fill step's class: its registry name, and how it binds from a *_Context*."""

    @property
    def name(self) -> str:
        """The step's entry in `synthesis.SYNTHESIS_ORDER`."""

    def bind(self, ctx: _Context) -> GapFillStep:
        """Build the step from *ctx*, with exactly the inputs that exist when it is bound."""


def bind_steps(
    classes: Iterable[GapFillStepClass[_Context]],
    ctx: _Context,
) -> tuple[GapFillStep, ...]:
    """Bind every class in *classes* from *ctx*, all before any of them runs."""
    return tuple(cls.bind(ctx) for cls in classes)


def step_names(classes: Iterable[GapFillStepClass[_Context]]) -> tuple[str, ...]:
    """The registry names of *classes*, in the order given."""
    return tuple(cls.name for cls in classes)


def run_steps(steps: Iterable[GapFillStep], out: _Publication) -> None:
    """Run *steps* in the order given, each publishing through *out*."""
    for step in steps:
        step.run(out)
