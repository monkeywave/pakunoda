"""The body-less static-object routes refuse with their own warning, unchanged."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pakunoda import data_symbols as ds


@pytest.mark.parametrize(
    ("route", "name", "warning"),
    [
        (ds._keyboard_route, ds.KEYBOARD_NOTIFIER_LIST, ds.KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING),
        (ds._tty_route, ds.TTY_DRIVERS, ds.TTY_DRIVERS_NO_BODY_WARNING),
        (ds._ftrace_mod_maps_route, ds.FTRACE_MOD_MAPS, ds.FTRACE_MOD_MAPS_NO_BODY_WARNING),
    ],
)
def test_no_bodies_refuses_with_the_route_warning(route, name, warning) -> None:  # type: ignore[no-untyped-def]
    assert route(SimpleNamespace(bodies=None)) == ({}, {name: warning})


def test_sys_call_table_rows_are_the_never_assigned_filter() -> None:
    expected = tuple(r for r in ds.NEVER_ASSIGNED_SIGNATURES if r.symbol == "sys_call_table")
    assert expected == ds._SYS_CALL_TABLE_NEVER_ASSIGNED_ROWS
    assert expected
