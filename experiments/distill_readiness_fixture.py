"""Distil a real Pakunoda ISF down to what `document_plugin_readiness` actually reads.

The acceptance evidence for the readiness report is a profile Pakunoda
generated from a real Debian 6.12 x86_64 dump, against which all 31 Linux
Volatility plugins were measured to run cleanly. That profile is ~30 MB --
108k symbols and 12k types -- and checking it in to assert "zero BROKEN"
would put a thirty-megabyte blob in the repository to exercise a few hundred
lookups.

This script keeps only the lookups. Everything `core.vol3_contract` names --
each contract's symbols, the types it walks with the members it touches, the
enums it compares against -- is copied verbatim, along with the anonymous
aggregates Volatility hoists through and the banner the report reads the
kernel release out of. Nothing is synthesised: a field the real profile did
not carry is a field the fixture does not carry, which is the whole point.

Usage::

    python experiments/distill_readiness_fixture.py <full.isf.json> [-o PATH]

The default output is ``tests/fixtures/isf/debian_6_12_readiness.json``. Two
more fixtures beside it were made the same way, with ``-o``, for the other two
measured regimes -- ``ubuntu_24_04_arm64_readiness.json`` (kernel 6.8, aarch64)
and ``centos_7_readiness.json`` (kernel 3.10, pre-BTF). All three are read by
``tests/unit/test_isf_plugin_readiness.py``, and each reproduces its full
profile's verdict table exactly; that is the property that makes distilling
legitimate rather than merely convenient.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "src"))

from pakunoda.core.isf_flatten import anonymous_type_name  # noqa: E402
from pakunoda.core.vol3_contract import (  # noqa: E402
    PLUGIN_CONTRACTS,
    contract_symbol_names,
)

FIXTURE_PATH = _REPO_ROOT / "tests" / "fixtures" / "isf" / "debian_6_12_readiness.json"

#: Symbols kept regardless of whether a contract names them. The banner is how
#: the report learns the kernel release and the architecture; ISF 6.2.0 closes
#: ``metadata`` to additional keys, so there is nowhere else to read them from.
_ALWAYS_KEEP_SYMBOLS = ("linux_banner",)


def contract_type_names() -> set[str]:
    """Every user-type spelling any contract might look up."""
    return {
        name
        for contract in PLUGIN_CONTRACTS.values()
        for requirement in contract.types
        for name in requirement.alternatives
    }


def contract_enum_names() -> set[str]:
    """Every enum any contract resolves by name."""
    return {
        requirement.name
        for contract in PLUGIN_CONTRACTS.values()
        for requirement in contract.enums
    }


def wanted_symbol_names() -> set[str]:
    """Every symbol any contract dereferences, plus the banner."""
    return set(_ALWAYS_KEEP_SYMBOLS) | set(contract_symbol_names())


def _anonymous_targets(definition: Any) -> set[str]:
    """Named types reached through this definition's anonymous members.

    `core.isf_flatten` hoists an anonymous aggregate's fields into its parent,
    so dropping the aggregate would change which members the report can see --
    on a real profile that is most of ``task_struct``.
    """
    fields = definition.get("fields") if isinstance(definition, dict) else None
    if not isinstance(fields, dict):
        return set()
    return {
        name
        for member in fields.values()
        if (name := anonymous_type_name(member)) is not None
    }


def _closure(user_types: dict[str, Any], roots: set[str]) -> dict[str, Any]:
    """The named roots plus every anonymous aggregate reachable from them."""
    kept: dict[str, Any] = {}
    pending = [name for name in roots if name in user_types]
    while pending:
        name = pending.pop()
        if name in kept:
            continue
        definition = user_types[name]
        kept[name] = definition
        pending.extend(
            target for target in _anonymous_targets(definition) if target in user_types
        )
    return kept


def distil(isf: dict[str, Any]) -> dict[str, Any]:
    """The parts of *isf* the readiness report reads, and nothing else."""
    symbols = isf.get("symbols") or {}
    user_types = isf.get("user_types") or {}
    enums = isf.get("enums") or {}
    wanted_enums = contract_enum_names()
    return {
        "metadata": isf.get("metadata", {}),
        "base_types": isf.get("base_types", {}),
        "user_types": _closure(user_types, contract_type_names()),
        "enums": {name: enums[name] for name in sorted(wanted_enums) if name in enums},
        "symbols": {
            name: symbols[name]
            for name in sorted(wanted_symbol_names())
            if name in symbols
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("isf", type=Path, help="the full ISF to distil")
    parser.add_argument("-o", "--output", type=Path, default=FIXTURE_PATH)
    args = parser.parse_args()

    fixture = distil(json.loads(args.isf.read_text(encoding="utf-8")))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(fixture, indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"{args.output}: {len(fixture['symbols'])} symbols, "
        f"{len(fixture['user_types'])} types, {len(fixture['enums'])} enums, "
        f"{args.output.stat().st_size / 1024:.0f} KB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
