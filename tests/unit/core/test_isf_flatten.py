"""Tests for anonymous-aggregate flattening of ISF type definitions.

The synthetic cases pin the semantics; the real-profile cases pin this
implementation against Volatility 3's own ``_reduce_fields``, which is the
behaviour it exists to mirror. The latter need the Volatility fork and the
acquired profiles, so they are gated on PAKUNODA_TEST_DUMP like other
real-artifact tests.
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
from typing import Any

import pytest

from pakunoda.core.isf_flatten import anonymous_type_name, flatten_isf_fields

ACQUIRED = (
    pathlib.Path(__file__).resolve().parents[3] / "experiments" / "dumps" / "acquired"
)
NESTED_PROFILE = ACQUIRED / "ubuntu-18.04_4.15.0-213-generic.isf.json"
FLAT_PROFILE = ACQUIRED / "debian-10_4.19.0-27-amd64.isf.json"


def _struct(fields: dict[str, Any], size: int = 64) -> dict[str, Any]:
    return {"kind": "struct", "size": size, "fields": fields}


def _named(offset: int, type_name: str = "int") -> dict[str, Any]:
    return {"offset": offset, "type": {"kind": "base", "name": type_name}}


def _anon(offset: int, type_name: str) -> dict[str, Any]:
    return {
        "offset": offset,
        "anonymous": True,
        "type": {"kind": "struct", "name": type_name},
    }


class TestAnonymousTypeName:
    """The shared definition of "hoisted through rather than reported"."""

    def test_it_names_the_type_an_anonymous_member_points_at(self) -> None:
        assert anonymous_type_name(_anon(64, "inner")) == "inner"

    def test_a_named_member_names_nothing(self) -> None:
        """Only the ``anonymous`` flag makes a member hoistable."""
        assert anonymous_type_name(_named(0)) is None

    @pytest.mark.parametrize(
        "member",
        [
            {"offset": 0, "anonymous": True},
            {"offset": 0, "anonymous": True, "type": "not a descriptor"},
            {"offset": 0, "anonymous": True, "type": {"kind": "base"}},
            "not a member at all",
        ],
    )
    def test_a_malformed_member_names_nothing(self, member: Any) -> None:
        """Malformed input is not an anonymous aggregate, and never raises."""
        assert anonymous_type_name(member) is None


class TestFlattenIsfFields:
    def test_flat_struct_is_returned_unchanged(self) -> None:
        types = {"outer": _struct({"a": _named(0), "b": _named(8)})}
        assert flatten_isf_fields(types, "outer") == {
            "a": _named(0),
            "b": _named(8),
        }

    def test_anonymous_member_is_hoisted_at_absolute_offset(self) -> None:
        types = {
            "outer": _struct({"head": _named(0), "_anon": _anon(64, "inner")}),
            "inner": _struct({"comm": _named(1648), "pid": _named(1224)}),
        }
        flat = flatten_isf_fields(types, "outer")

        assert set(flat) == {"head", "comm", "pid"}
        assert flat["comm"]["offset"] == 64 + 1648
        assert flat["pid"]["offset"] == 64 + 1224
        assert "_anon" not in flat

    def test_nesting_is_resolved_to_any_depth(self) -> None:
        types = {
            "outer": _struct({"_a": _anon(16, "mid")}),
            "mid": _struct({"_b": _anon(32, "inner")}),
            "inner": _struct({"deep": _named(4)}),
        }
        assert flatten_isf_fields(types, "outer")["deep"]["offset"] == 16 + 32 + 4

    def test_named_aggregate_member_is_not_hoisted(self) -> None:
        """Only members flagged anonymous are flattened, as Volatility does."""
        types = {
            "outer": _struct(
                {"thread": {"offset": 8, "type": {"kind": "struct", "name": "inner"}}}
            ),
            "inner": _struct({"sp": _named(0)}),
        }
        flat = flatten_isf_fields(types, "outer")

        assert set(flat) == {"thread"}
        assert flat["thread"]["offset"] == 8

    def test_member_attributes_are_preserved(self) -> None:
        types = {
            "outer": _struct({"_a": _anon(8, "inner")}),
            "inner": _struct(
                {
                    "flags": {
                        "offset": 4,
                        "type": {
                            "kind": "bitfield",
                            "bit_length": 1,
                            "bit_position": 0,
                            "type": {"kind": "base", "name": "int"},
                        },
                    }
                }
            ),
        }
        flags = flatten_isf_fields(types, "outer")["flags"]

        assert flags["offset"] == 12
        assert flags["type"]["kind"] == "bitfield"
        assert flags["type"]["bit_length"] == 1

    def test_missing_offset_defaults_to_zero(self) -> None:
        """Volatility uses ``.get("offset", 0)``; absent means zero, not error."""
        types = {"outer": _struct({"a": {"type": {"kind": "base", "name": "int"}}})}
        assert flatten_isf_fields(types, "outer")["a"]["offset"] == 0

    def test_depth_limit_stops_runaway_recursion(self) -> None:
        """A self-referential anonymous member terminates and is kept.

        At the depth limit the member is reported rather than dropped, so a
        malformed profile degrades to "cannot resolve this" instead of
        silently losing fields.
        """
        types = {"loop": _struct({"_a": _anon(8, "loop")})}
        flat = flatten_isf_fields(types, "loop", max_depth=3)

        assert set(flat) == {"_a"}
        assert flat["_a"]["offset"] == 8 * 4  # descended three levels, then stopped

    def test_dangling_anonymous_subtype_is_kept_as_a_member(self) -> None:
        """An unresolvable anonymous type is reported rather than dropped."""
        types = {"outer": _struct({"_a": _anon(8, "absent")})}
        assert set(flatten_isf_fields(types, "outer")) == {"_a"}

    @pytest.mark.parametrize("struct_name", ["absent", ""])
    def test_missing_struct_returns_empty(self, struct_name: str) -> None:
        assert flatten_isf_fields({"outer": _struct({})}, struct_name) == {}

    def test_malformed_struct_returns_empty(self) -> None:
        assert flatten_isf_fields({"outer": "not a dict"}, "outer") == {}
        assert flatten_isf_fields({"outer": {"kind": "struct"}}, "outer") == {}


@pytest.mark.skipif(
    not os.environ.get("PAKUNODA_TEST_DUMP"),
    reason="PAKUNODA_TEST_DUMP not set — skipping real-profile parity tests",
)
class TestParityWithVolatility:
    """Pin this implementation against Volatility 3's own flattening.

    If Volatility changes ``_reduce_fields``, or a future ISF format version
    alters the semantics, these fail rather than silently diverging.
    """

    @staticmethod
    def _vol3_profile(path: pathlib.Path) -> Any:
        experiments = str(path.resolve().parents[2])
        if experiments not in sys.path:
            sys.path.insert(0, experiments)
        try:
            from isf_flatten import Vol3ProfileUnavailableError, load_profile
        except ImportError:
            pytest.skip("experiments/isf_flatten.py not importable")
        try:
            return load_profile(str(path.resolve()))
        except Vol3ProfileUnavailableError as exc:
            pytest.skip(str(exc))

    @pytest.mark.parametrize("profile_path", [NESTED_PROFILE, FLAT_PROFILE])
    def test_agrees_with_volatility_on_every_struct(self, profile_path: pathlib.Path) -> None:
        if not profile_path.exists():
            pytest.skip(f"{profile_path.name} not available")
        vol3 = self._vol3_profile(profile_path)
        user_types = json.loads(profile_path.read_text())["user_types"]

        mismatched = []
        for name in user_types:
            expected = vol3.flat_offsets(name)
            if expected is None:
                continue
            actual = {
                field: member["offset"]
                for field, member in flatten_isf_fields(user_types, name).items()
            }
            if actual != expected:
                mismatched.append(name)

        assert not mismatched, f"diverged from Volatility on: {mismatched[:10]}"

    def test_hoists_the_known_nested_task_struct(self) -> None:
        """The Ubuntu 18.04 donor nests 186 members inside one anonymous field."""
        if not NESTED_PROFILE.exists():
            pytest.skip(f"{NESTED_PROFILE.name} not available")
        user_types = json.loads(NESTED_PROFILE.read_text())["user_types"]

        raw = user_types["task_struct"]["fields"]
        flat = flatten_isf_fields(user_types, "task_struct")

        assert len(raw) == 4
        assert "comm" not in raw
        assert len(flat) == 189
        assert flat["comm"]["offset"] == 1712
