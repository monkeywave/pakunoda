"""The three symbols Volatility's ``sockstat`` needs, against the real dump.

Gated on ``PAKUNODA_TEST_DUMP``::

    PAKUNODA_TEST_DUMP=1 pytest tests/research/test_socket_symbols_real_dump.py -v

``debian-12_6.1.0-28-arm64`` is built ``CONFIG_KALLSYMS_ALL=n``, so its symbol
table carries text and no data. All three of these are data symbols, and
Volatility fetches all three unconditionally: ``socket_file_ops`` and
``sockfs_dentry_operations`` on consecutive lines of ``sockstat.py``, and
``net_namespace_list`` for every socket it then finds. Recovering only the
first moves the ``Unknown symbol`` message one line down; that was measured,
not predicted, and it is why this file asserts on three names.

Each is recovered by a different mechanism and each is checked against ground
truth byte for byte:

* ``socket_file_ops`` -- eleven ``sock_*`` function pointers at their BTF
  offsets, anchored by finding ``sock_read_iter``'s address in the 32 MiB past
  ``_etext``. One hit, ~0.03 s.
* ``sockfs_dentry_operations`` -- one member, ``d_dname``, pointing at the
  file-static ``sockfs_dname``, surrounded by 120 bytes of NULL.
* ``net_namespace_list`` -- no search at all: ``init_net`` is on the ring, so
  the sentinel is the one node reached by walking it that is kernel-image
  resident rather than slab.

Measured 2026-08-09 on this dump; ground truth is the paired dwarf2json ISF.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import PLUGIN_REQUIRED_SYMBOLS
from pakunoda.pipeline import SYNTHESIZED_SYMBOLS_KEY, Pipeline, PipelineResult

pytestmark = pytest.mark.real_dump

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DUMP = _PROJECT_ROOT / "experiments/dumps/acquired/debian-12_6.1.0-28-arm64.lime"
_GT_ISF = _PROJECT_ROOT / (
    "experiments/dumps/acquired/debian-12_6.1.0-28-arm64.gt.isf.json"
)

#: Ground truth for this dump, so a regression names the wrong address rather
#: than only reporting that two files stopped agreeing.
_EXPECTED = {
    "socket_file_ops": 0xFFFF_8000_08D0_1F80,
    "sockfs_dentry_operations": 0xFFFF_8000_08D0_2280,
    "net_namespace_list": 0xFFFF_8000_0999_8038,
}


@pytest.fixture(scope="module")
def result() -> PipelineResult:
    if not _DUMP.exists():
        pytest.skip(f"dump not present: {_DUMP}")
    return Pipeline().run(_DUMP, PakunodaConfig())


@pytest.fixture(scope="module")
def emitted(result: PipelineResult) -> dict[str, int]:
    assert result.isf_json is not None
    return {
        name: entry["address"]
        for name, entry in result.isf_json["symbols"].items()
    }


@pytest.fixture(scope="module")
def ground_truth() -> dict[str, int]:
    if not _GT_ISF.exists():
        pytest.skip(f"ground truth not present: {_GT_ISF}")
    symbols = json.loads(_GT_ISF.read_text())["symbols"]
    return {name: entry["address"] for name, entry in symbols.items()}


@pytest.mark.parametrize("name", sorted(_EXPECTED))
class TestRecoveredSymbols:
    def test_is_emitted(self, name: str, emitted: dict[str, int]) -> None:
        assert name in emitted, f"{name} absent from the emitted profile"

    def test_matches_ground_truth(
        self, name: str, emitted: dict[str, int], ground_truth: dict[str, int]
    ) -> None:
        assert emitted[name] == ground_truth[name]

    def test_matches_the_recorded_address(
        self, name: str, emitted: dict[str, int]
    ) -> None:
        assert emitted[name] == _EXPECTED[name]

    def test_came_from_memory_not_kallsyms(
        self, name: str, result: PipelineResult
    ) -> None:
        """The point of the exercise: kallsyms has none of these on this kernel.

        Asserted because an emitted address alone would also be satisfied by a
        future change that made kallsyms find them, which would silently retire
        the mechanism this file exists to test.
        """
        synthesized = result.metadata[SYNTHESIZED_SYMBOLS_KEY]
        assert synthesized[name] == _EXPECTED[name]


def test_no_disagreement_between_the_two_halves(result: PipelineResult) -> None:
    """Where kallsyms and memory-content recovery overlap they must agree.

    On this dump they do not overlap on the three names above, so this is not a
    tautology being dressed as a check -- it is the same assertion the corpus
    gate makes on the sixteen dumps where kallsyms *does* answer, running here
    over whatever else the two halves both produced.
    """
    disagreements = [w for w in result.warnings if "base disagreement" in w]
    assert disagreements == []


def test_sockstat_symbols_are_all_declared_required() -> None:
    """The preflight must name every symbol the plugin actually fetches.

    ``module_kset`` was typed for emission but missing from the required set,
    so its absence never reached the warning -- the same omission, repeated,
    is what let "socket_file_ops closes sockstat" stand unchallenged.
    """
    declared = {
        name for name, plugin in PLUGIN_REQUIRED_SYMBOLS.items()
        if plugin == "linux.sockstat"
    }
    assert declared == set(_EXPECTED)
