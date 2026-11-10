"""Validation checks: the public extension point for vetting an ISF document.

A check is any object with a ``name`` and a ``run(context)`` method that yields
`Finding`s. `pakunoda.isf.validate` runs every registered check by default,
after the built-in ones; the pipeline's own validation does not consult the
registry. Built-in checks reserve the ``isf.`` name prefix. This module imports
only the standard library, so a plugin can import it without pulling in the
extraction pipeline.

Usage::

    from pakunoda.checks import Finding, Severity, check, register_check

    @check("site.init-task")
    def init_task_present(ctx):
        if "init_task" not in ctx.symbols:
            yield Finding("site.init-task", Severity.ERROR, "init_task missing")
    register_check(init_task_present)
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from functools import cached_property
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "Check",
    "CheckContext",
    "Finding",
    "Severity",
    "check",
    "register_check",
    "registered_checks",
    "run_checks",
    "unregister_check",
]

#: Name prefix reserved for the checks Pakunoda ships.
RESERVED_PREFIX = "isf."


class Severity(Enum):
    """How serious a finding is: an ERROR fails validation, a WARNING does not."""

    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True)
class Finding:
    """One problem a check reports; ``details`` is free-form and ignored by equality."""

    check: str
    severity: Severity
    message: str
    details: Mapping[str, object] = field(default_factory=dict, hash=False, compare=False)


@dataclass(frozen=True)
class CheckContext:
    """What a check sees: the ISF document and, when known, the architecture name."""

    isf: Mapping[str, Any]
    arch: str | None = None

    @cached_property
    def symbols(self) -> Mapping[str, Mapping[str, Any]]:
        """The ISF ``symbols`` section (empty when absent)."""
        return self.isf.get("symbols", {})  # type: ignore[no-any-return]

    @cached_property
    def user_types(self) -> Mapping[str, Mapping[str, Any]]:
        """The ISF ``user_types`` section (empty when absent)."""
        return self.isf.get("user_types", {})  # type: ignore[no-any-return]

    @cached_property
    def base_types(self) -> Mapping[str, Mapping[str, Any]]:
        """The ISF ``base_types`` section (empty when absent)."""
        return self.isf.get("base_types", {})  # type: ignore[no-any-return]

    @cached_property
    def symbol_addresses(self) -> Mapping[str, int]:
        """Symbol name to address, for symbols whose ``address`` is an int.

        A malformed entry (not a mapping) or one without an integer address is
        dropped. Same rule as `pakunoda.core.symbol_invariants.isf_symbol_addresses`,
        restated here because this module imports only the standard library.
        """
        return {
            name: entry["address"]
            for name, entry in self.symbols.items()
            if isinstance(entry, Mapping) and isinstance(entry.get("address"), int)
        }


@runtime_checkable
class Check(Protocol):
    """A named validation step over a `CheckContext`."""

    @property
    def name(self) -> str: ...

    def run(self, context: CheckContext) -> Iterable[Finding]: ...


CheckFunction = Callable[[CheckContext], Iterable[Finding]]


@dataclass(frozen=True)
class _FunctionCheck:
    """A `Check` backed by a plain function."""

    name: str
    function: CheckFunction

    def run(self, context: CheckContext) -> Iterable[Finding]:
        return self.function(context)


def check(name: str) -> Callable[[CheckFunction], Check]:
    """Decorate a function (yielding or returning findings) into a `Check` named *name*."""

    def wrap(function: CheckFunction) -> Check:
        return _FunctionCheck(name, function)

    return wrap


_registry: dict[str, Check] = {}
_registry_lock = threading.Lock()


def register_check(check: Check, *, replace: bool = False) -> None:
    """Add *check* to the registry that `pakunoda.isf.validate` runs by default.

    Args:
        check: Any object with a ``name`` and a ``run(context)`` method.
        replace: Overwrite a check already registered under the same name.

    Raises:
        TypeError: *check* is not a `Check`.
        ValueError: The name starts with the reserved ``isf.`` prefix, or is
            already registered and *replace* is False.
    """
    if not isinstance(check, Check):
        raise TypeError(f"{check!r} is not a Check (needs .name and .run)")
    if check.name.startswith(RESERVED_PREFIX):
        raise ValueError(f"Check names starting with {RESERVED_PREFIX!r} are reserved")
    with _registry_lock:
        if check.name in _registry and not replace:
            raise ValueError(f"A check named {check.name!r} is already registered")
        _registry[check.name] = check


def unregister_check(name: str) -> None:
    """Remove the check named *name*; KeyError if none is registered."""
    with _registry_lock:
        del _registry[name]


def registered_checks() -> tuple[Check, ...]:
    """Snapshot of the registered checks, in registration order."""
    with _registry_lock:
        return tuple(_registry.values())


def run_checks(checks: Iterable[Check], context: CheckContext) -> list[Finding]:
    """Run *checks* in order against *context* and collect their findings.

    A check that raises, or yields something other than a `Finding`, becomes one
    ERROR finding naming it, so a broken check never stops the others.
    """
    findings: list[Finding] = []
    for each in checks:
        findings.extend(_run_one(each, context))
    return findings


def _run_one(each: Check, context: CheckContext) -> list[Finding]:
    """Collect one check's findings, turning any exception into an ERROR finding."""
    try:
        results = list(each.run(context))
        for item in results:
            if not isinstance(item, Finding):
                raise TypeError(f"yielded {type(item).__name__}, not Finding")
        return results
    except Exception as exc:  # noqa: BLE001 - a broken check must not stop the others
        message = f"Check '{each.name}' could not run: {type(exc).__name__}: {exc}"
        return [Finding(each.name, Severity.ERROR, message)]
