"""The step protocols of the data-symbol synthesis.

Every write the synthesis makes -- to the result, the refusal and warning
sinks and the metadata sink -- and every log line happens in
`synthesis.SYNTHESIS_ORDER`, which `pakunoda.symbol_synthesis.synthesis`
derives from its one `STEP_SPECS` table: each row names a step (its class, or
the registry name of a bare recovery function) and the phase it runs in. Names
in angle brackets are phases that publish nothing of their own (translation,
the walker build, the shared readers, the backstop). The order cannot live
here: every step module imports this one.

A `Step` holds only the inputs that exist when it is bound; anything an
earlier step produces is either part of the context it binds from or read
inside ``run``. Its ``run`` calls the recovery by its global name in the
step's own module, so a test that patches that name still reaches it -- a
registry must never hold a reference to the function, and neither may a
step's ``bind``. A gap-fill step (`GapFillStep`) only publishes; an anchor
step's ``run`` also returns what a later phase binds from (``modules`` its
head, ``swapper_pg_dir`` its anchors), so
the synthesis calls those explicitly and the data flow stays visible.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar, Protocol, TypeAlias, TypeVar

if TYPE_CHECKING:
    from collections.abc import Iterable

    from pakunoda.symbol_synthesis.reporting import _Publication

_Context = TypeVar("_Context", contravariant=True)
_Result = TypeVar("_Result", covariant=True)


class Step(Protocol[_Result]):
    """A bound recovery: publishes through *out* and hands a *_Result* on."""

    name: ClassVar[str]

    def run(self, out: _Publication) -> _Result:
        """Publish or refuse this step's symbols through *out*; what later phases read."""


class StepClass(Protocol[_Context, _Result]):
    """A step's class: its registry name, and how it binds from a *_Context*."""

    @property
    def name(self) -> str:
        """The step's entry in `synthesis.SYNTHESIS_ORDER`."""

    def bind(self, ctx: _Context) -> Step[_Result]:
        """Build the step from *ctx*, with exactly the inputs that exist when it is bound."""


#: A step that only publishes through *out* and hands nothing on.
GapFillStep: TypeAlias = Step[None]

#: A gap-fill step's class, bound from a *_Context*.
GapFillStepClass: TypeAlias = StepClass[_Context, None]


def bind_steps(
    classes: Iterable[GapFillStepClass[_Context]],
    ctx: _Context,
) -> tuple[GapFillStep, ...]:
    """Bind every class in *classes* from *ctx*, all before any of them runs."""
    return tuple(cls.bind(ctx) for cls in classes)


def run_steps(steps: Iterable[GapFillStep], out: _Publication) -> None:
    """Run *steps* in the order given, each publishing through *out*."""
    for step in steps:
        step.run(out)
