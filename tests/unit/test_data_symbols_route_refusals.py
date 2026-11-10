"""The body-less static-object routes refuse with their own warning, unchanged."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pakunoda.recovery.fingerprints import NEVER_ASSIGNED_SIGNATURES
from pakunoda.recovery.ftrace_mod_maps import FTRACE_MOD_MAPS_NO_BODY_WARNING
from pakunoda.recovery.notifier_heads import KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING
from pakunoda.recovery.tty_drivers import TTY_DRIVERS_NO_BODY_WARNING
from pakunoda.symbol_synthesis.static_objects import (
    _ftrace_mod_maps_route,
    _keyboard_route,
    _tty_route,
)
from pakunoda.symbol_synthesis.symbol_sets import (
    FTRACE_MOD_MAPS,
    KEYBOARD_NOTIFIER_LIST,
    TTY_DRIVERS,
)
from pakunoda.symbol_synthesis.table_end import _SYS_CALL_TABLE_NEVER_ASSIGNED_ROWS


@pytest.mark.parametrize(
    ("route", "name", "warning"),
    [
        (_keyboard_route, KEYBOARD_NOTIFIER_LIST, KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING),
        (_tty_route, TTY_DRIVERS, TTY_DRIVERS_NO_BODY_WARNING),
        (_ftrace_mod_maps_route, FTRACE_MOD_MAPS, FTRACE_MOD_MAPS_NO_BODY_WARNING),
    ],
)
def test_no_bodies_refuses_with_the_route_warning(route, name, warning) -> None:  # type: ignore[no-untyped-def]
    assert route(SimpleNamespace(bodies=None)) == ({}, {name: warning})


def test_sys_call_table_rows_are_the_never_assigned_filter() -> None:
    expected = tuple(r for r in NEVER_ASSIGNED_SIGNATURES if r.symbol == "sys_call_table")
    assert expected == _SYS_CALL_TABLE_NEVER_ASSIGNED_ROWS
    assert expected
