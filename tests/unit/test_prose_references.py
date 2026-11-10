"""Every dotted code reference in ``src/pakunoda`` prose must still exist.

Prose = docstrings (any bare string statement) and ``#`` comments. Candidates
are backticked dotted tokens (``a.b``, call parens dropped) and bare
``pakunoda.x.y``. Skipped: file names (``.py``/``.json``/...), instance roots
(``self.``, ``config.``, ``arch.``...), and roots that are neither a pakunoda
module (full path or suffix, e.g. ``provenance``) nor a top-level def. Also
skipped as homonyms: ``volatility3.``/``automagic.`` (Vol3 framework), tokens
that occur in a runtime string literal (output keys), and ``module.attr``
with a plain lowercase attr that is a kernel field on a kernel-symbol module
(``init_mm.pgd``) or an attribute of some pakunoda class (``clock.begin``).
A reference resolves if any module-prefix or top-level interpretation walks
through module members, imports, class members (incl. ``self.x`` and bases),
a class of that module, or a submodule of that package. ``RETIRED_MODULES``
never resolve. ``KNOWN_UNRESOLVED`` is a ratchet: it may only shrink.
"""

from __future__ import annotations

import pytest

from tests.unit import _prose_refs as refs

#: Stale references measured 2026-11-05. Fix the prose, then delete the entry.
KNOWN_UNRESOLVED: frozenset[tuple[str, str]] = frozenset()


@pytest.fixture(scope="module")
def checked() -> list[refs.ProseReference]:
    return list(refs.checked_references(refs.build_index()))


@pytest.fixture(scope="module")
def unresolved(checked: list[refs.ProseReference]) -> list[refs.ProseReference]:
    index = refs.build_index()
    return [found for found in checked if not refs.resolves(index, found.reference)]


def test_no_new_stale_prose_references(
    unresolved: list[refs.ProseReference],
) -> None:
    new = [
        f"src/pakunoda/{found.relative_file}:{found.line}: `{found.reference}`"
        for found in unresolved
        if (found.relative_file, found.reference) not in KNOWN_UNRESOLVED
    ]
    assert not new, "prose names code that does not exist:\n" + "\n".join(new)


def test_known_unresolved_only_shrinks(
    unresolved: list[refs.ProseReference],
) -> None:
    still_stale = {(found.relative_file, found.reference) for found in unresolved}
    fixed = sorted(KNOWN_UNRESOLVED - still_stale)
    assert not fixed, f"fixed or gone -- delete from KNOWN_UNRESOLVED: {fixed}"


def test_the_guard_checks_a_meaningful_number_of_references(
    checked: list[refs.ProseReference],
) -> None:
    assert len(checked) > 500


@pytest.mark.parametrize(
    "reference",
    [
        "synthesis_stage._seeks_hardware_tables",
        "pipeline_stages.provenance._donor_file_sha256",
        "core.vol3_contract.SYMBOL_REQUIREMENTS",
        "isf_validator._RELEASE_SCOPED",
        "PakunodaConfig.verify_data_symbol_recovery",
        "pakunoda.core.memory_dump.MemoryDump",
        "scanners.best_banner",
    ],
)
def test_live_references_resolve(reference: str) -> None:
    assert refs.resolves(refs.build_index(), reference)


@pytest.mark.parametrize(
    "reference",
    [
        "pipeline._no_such_helper",
        "core.memory_dump.NoSuchClass",
        "PakunodaConfig.no_such_field",
        "data_symbols._VaReader",
        "pipeline_stages.provenance._no_such_helper",
    ],
)
def test_stale_references_do_not_resolve(reference: str) -> None:
    assert not refs.resolves(refs.build_index(), reference)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("see `pipeline._merge(x)` here", ["pipeline._merge"]),
        ("see ``Pipeline.run``.", ["Pipeline.run"]),
        ("the file `core/isf_io.py`", []),
        ("the file `isf_io.py`", []),
        ("`self.store.add` and `0x1000`", []),
        ("bare pakunoda.core.translate here", ["pakunoda.core.translate"]),
    ],
)
def test_candidate_extraction(text: str, expected: list[str]) -> None:
    assert [ref for _, ref in refs.candidate_references(text)] == expected
