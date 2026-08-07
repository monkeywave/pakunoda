"""Guards that a non-memory-image cannot re-enter the evaluation corpus.

An Android emulator snapshot sat in ``experiments/dumps/acquired/`` for three
months and was reported as a covered corpus row. Two facts about it were
individually visible the whole time and neither was checked: its sidecar
``.meta.json`` recorded ``acquisition_tool: "emulator-snapshot"`` while every
real capture records ``avml``/``lime``/``lemon``, and its ISF recorded
``producer: {"name": "btf2json"}`` while every real profile records
``pakunoda``. It was retired on 2026-07-31 to
``experiments/dumps/acquired.bak/emulator_snapshot_2026-07-31/``.

These tests check the corpus by those two properties rather than by that one
dump's id, so the next such file is caught on the day it lands regardless of
what it is called. ``discover_dumps`` had no test coverage of any kind before
this file.

The module skips when the corpus is absent, so a checkout without the ~169 GB
of dumps (they ship via Zenodo, not git) still runs green in CI.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest
from pub_tables import (
    EXPECTED_COVERAGE_DUMPS,
    FOREIGN_PRODUCER_DUMPS,
    PAKUNODA_ISF_PRODUCER,
    UNTESTABLE_DUMPS,
    _is_untestable_dump,
)
from run_plugin_coverage import (
    PHYSICAL_ACQUISITION_TOOLS,
    DumpEntry,
    discover_dumps,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

ACQUIRED = REPO_ROOT / "experiments" / "dumps" / "acquired"
MANIFEST = REPO_ROOT / "experiments" / "dumps" / "manifest.json"
ACQUIRE_SCRIPT = REPO_ROOT / "experiments" / "dumps" / "acquire_dump.sh"

#: Every file a retired dump would leave behind in the live corpus directory.
RETIRED_SUFFIXES = (".raw", ".lime", ".isf.json", ".meta.json")

#: Applied per class rather than as a module-level ``pytestmark`` so that guards
#: needing only tracked files -- :class:`TestDryRunIsolation` -- still run on a
#: checkout without the ~169 GB of dumps, CI included.
requires_corpus = pytest.mark.skipif(
    not ACQUIRED.is_dir(),
    reason="corpus absent (experiments/dumps/ ships via Zenodo, not git)",
)


@pytest.fixture(scope="module")
def discovered() -> list[DumpEntry]:
    """Every dump ``discover_dumps`` finds in the real corpus directory."""
    return discover_dumps(ACQUIRED)


@pytest.fixture(scope="module")
def manifest_acquisition_tools() -> dict[str, str | None]:
    """``acquisition_tool`` per dump id from the tracked corpus manifest.

    Not every dump has a sidecar ``.meta.json`` -- ``arch_6.19.10-arch1-1`` has
    none and records ``meta_path: null`` -- so the manifest is the authoritative
    record for those. It is also the only one of the two that is tracked in git.
    """
    pairs = json.loads(MANIFEST.read_text(encoding="utf-8"))["pairs"]
    return {entry["id"]: entry.get("acquisition_tool") for entry in pairs}


def _isf_producer(isf_path: Path) -> str | None:
    """Return an ISF's ``metadata.producer.name`` without parsing the whole file.

    A corpus ISF is 10-60 MB and the whole set is ~600 MB, so a full
    ``json.loads`` per dump costs ~5.4 s and ~600 MB of peak RSS to read twenty
    short strings. A fixed-length prefix read is *not* a safe substitute:
    Pakunoda emits top-level keys sorted, so ``metadata`` follows the ``enums``
    block and lands past byte 650 000 (past 1 200 000 on the larger kernels).
    Only dwarf2json happens to put it first. So scan for the key, then decode
    just the object that follows it.
    """
    needle = b'"metadata"'
    with isf_path.open("rb") as handle:
        window = b""
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                return None
            window += chunk
            index = window.find(needle)
            if index != -1:
                # Ensure the value itself is inside the window before decoding.
                window += handle.read(1 << 12)
                tail = window[index + len(needle):].lstrip(b" \t\r\n:")
                try:
                    metadata, _ = json.JSONDecoder().raw_decode(
                        tail.decode("utf-8", errors="ignore")
                    )
                except ValueError:
                    return None
                producer = metadata.get("producer")
                return producer.get("name") if isinstance(producer, dict) else None
            # Keep a needle-length overlap so a split key is still found.
            window = window[-len(needle):]


@requires_corpus
class TestCorpusDenominator:
    """The published denominator must match what discovery actually finds."""

    def test_discovered_corpus_matches_the_published_denominator(
        self, discovered: list[DumpEntry]
    ) -> None:
        """A dump appearing or vanishing must not silently move the denominator.

        Holds both before the Android retirement (21 found - 1 excluded) and
        after it (20 found - 0 excluded), because the point is the agreement
        between discovery and ``EXPECTED_COVERAGE_DUMPS``, not either number.

        Reuses ``pub_tables._is_untestable_dump`` rather than testing membership
        inline, so this denominator and the published one cannot diverge if the
        exclusion rule ever stops being an exact id match.
        """
        testable = sum(
            1
            for entry in discovered
            if not _is_untestable_dump({"dump_id": entry.dump_id})
        )
        assert testable == EXPECTED_COVERAGE_DUMPS, (
            f"discovery found {testable} testable dumps but the paper reports "
            f"{EXPECTED_COVERAGE_DUMPS}; reconcile before measuring"
        )

    def test_retired_dumps_have_no_live_data_files(self) -> None:
        """An excluded dump must be gone from acquired/, not merely filtered.

        Leaving the file in place means the next fresh run rediscovers it,
        ``num_dumps`` becomes 21, and ``pub_tables`` raises on the mismatch --
        an error whose message points nowhere near the real cause.
        """
        for dump_id in UNTESTABLE_DUMPS:
            live = [
                path
                for path in (
                    ACQUIRED / f"{dump_id}{suffix}" for suffix in RETIRED_SUFFIXES
                )
                if path.exists()
            ]
            assert live == [], (
                f"{dump_id} is in UNTESTABLE_DUMPS but still has live files in "
                f"acquired/: {[p.name for p in live]}"
            )


@requires_corpus
class TestCorpusProvenance:
    """Every discovered dump must be a physical capture with its own ISF."""

    def test_no_discovered_dump_is_an_emulator_snapshot(
        self,
        discovered: list[DumpEntry],
        manifest_acquisition_tools: dict[str, str | None],
    ) -> None:
        """Catch the retired row by its actual defect, not by its name.

        A missing sidecar is not a free pass -- an earlier version of this test
        skipped a dump whose ``.meta.json`` was absent, which silently exempted
        one of the twenty. It falls back to the manifest instead, and a dump that
        neither source vouches for is an offender.
        """
        offenders = {}
        for entry in discovered:
            tool = entry.acquisition_tool or manifest_acquisition_tools.get(
                entry.dump_id
            )
            if tool not in PHYSICAL_ACQUISITION_TOOLS:
                offenders[entry.dump_id] = tool
        assert offenders == {}, (
            "dumps not acquired from physical memory are in the corpus: "
            f"{offenders}; expected one of {sorted(PHYSICAL_ACQUISITION_TOOLS)} "
            "from either the sidecar .meta.json or manifest.json"
        )

    def test_foreign_isf_producers_are_exactly_the_known_set(
        self, discovered: list[DumpEntry]
    ) -> None:
        """The check that would have caught the fabricated row on day one.

        Compares against :data:`FOREIGN_PRODUCER_DUMPS` as an exact mapping, so a
        new foreign-producer ISF fails, a *changed* producer fails, and repairing
        a known one also fails -- forcing that list to shrink rather than rot.

        Not marked ``slow``: CI runs ``-m "not slow"``, and a guard that does not
        run in CI is not a guard. ``_isf_producer`` keeps the whole sweep at
        ~0.01 s.
        """
        offenders = {}
        for entry in discovered:
            producer = _isf_producer(entry.isf_path)
            if producer != PAKUNODA_ISF_PRODUCER:
                offenders[entry.dump_id] = producer

        assert offenders == FOREIGN_PRODUCER_DUMPS, (
            "the set of corpus ISFs not produced by Pakunoda changed; these "
            "rows compare another tool's profile against ground truth under a "
            f"Pakunoda label.\n  found:    {offenders}\n"
            f"  expected: {dict(FOREIGN_PRODUCER_DUMPS)}"
        )


#: The ISF body ``acquire_dump.sh`` writes for a dry run's Stage 5f.
DRY_RUN_ISF_STUB = '{"dry_run": true}\n'

#: Suffixes a dry run stubs out under its artifact base, per stage.
DRY_RUN_STUB_SUFFIXES = (
    ".isf.json",
    ".meta.json",
    ".ps_at_dump.txt",
    ".vol3_pslist.txt",
)


def _dry_run_artifact_base(sandbox: Path) -> Path:
    """Report where ``acquire_dump.sh --dry-run`` would put its artifacts.

    Runs the script's own prologue -- everything up to the first ``mkdir`` --
    inside *sandbox* and echoes the resulting ``ARTIFACT_BASE``, rather than
    reimplementing its path rules here. A copy of those rules in a test is a copy
    that can agree with itself while the script drifts, which is how the
    contaminating write got in: the stub name was correct for the artifact and
    nobody asked which directory it landed in.

    The prologue is copied to ``<sandbox>/experiments/dumps/`` because the script
    derives ``REPO_ROOT`` from ``BASH_SOURCE``, so the returned path is under
    *sandbox*, never under the real corpus. Nothing is booted: the cut point is
    ahead of every stage function call.
    """
    text = ACQUIRE_SCRIPT.read_text(encoding="utf-8")
    marker = '\nmkdir -p "${ACQUIRED_DIR}"'
    assert marker in text, (
        "acquire_dump.sh no longer has the mkdir that terminates its prologue; "
        "this helper needs a new cut point"
    )
    probe = sandbox / "experiments" / "dumps" / "probe_prologue.sh"
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe.write_text(
        text[: text.index(marker)] + '\necho "${ARTIFACT_BASE}"\n', encoding="utf-8"
    )
    # The prologue validates that --image exists, so give it an empty file. It is
    # never opened: image use starts in Stage 3, past the cut.
    image = sandbox / "probe.img"
    image.touch()
    completed = subprocess.run(
        [
            "bash", str(probe),
            "--distro", "probe", "--kernel", "1.2.3",
            "--arch", "x86_64", "--image", str(image), "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return Path(completed.stdout.strip())


def _seed_stubs(base: Path) -> None:
    """Write the artifacts a dry run leaves behind, at *base*."""
    base.parent.mkdir(parents=True, exist_ok=True)
    for suffix in DRY_RUN_STUB_SUFFIXES:
        body = DRY_RUN_ISF_STUB if suffix.endswith(".json") else "DRY RUN\n"
        base.with_name(base.name + suffix).write_text(body, encoding="utf-8")


class TestDryRunIsolation:
    """``--dry-run`` must not be able to inject a profile into the corpus.

    Stage 5f used to write ``{"dry_run": true}`` to
    ``acquired/<vm_name>.isf.json`` -- the live evaluation corpus, under the
    exact name :func:`discover_dumps` pairs with ``<vm_name>.lime``. So a dry run
    either overwrote a real 20-60 MB profile with 19 bytes, or dropped a stub
    that silently became a corpus row as soon as that dump was captured.

    Unlike the retired emulator snapshot, a stub was *not* invisible to every
    gate: it carries no ``metadata`` key, so
    :func:`test_foreign_isf_producers_are_exactly_the_known_set` would flag its
    ``None`` producer. But that gate is ``requires_corpus``, hence skipped in CI
    and on any checkout without the ~129 GB of dumps -- so it would have caught
    this only on a developer machine, after the write had already happened.
    Preventing the write is the stronger layer, and it is the one that holds
    where the detecting gate does not run.

    The property asserted is *undiscoverability*, not a filename, so renaming the
    stub does not quietly satisfy it.
    """

    def test_dry_run_artifacts_land_outside_the_corpus_directory(
        self, tmp_path: Path
    ) -> None:
        """The directory itself must differ -- a nested one would not be enough.

        It happens to be enough today, since every scanner globs one level, but
        both ``discover_dumps`` and ``benchmark_timing`` take the directory from
        an argument and a future one may recurse.
        """
        base = _dry_run_artifact_base(tmp_path)
        corpus = tmp_path / "experiments" / "dumps" / "acquired"
        assert corpus not in base.parents and base.parent != corpus, (
            f"a dry run would write {base}.* into the evaluation corpus at "
            f"{corpus}"
        )

    def test_dry_run_stubs_are_not_discoverable_as_a_corpus_profile(
        self, tmp_path: Path
    ) -> None:
        """The property: a real dump plus a dry run yields no discovered pair.

        The dump is named after the dry run's own artifact base, which is the
        worst case -- the same ``--vm-name`` on both -- and it carries the legacy
        ``_lime`` stem too, because ``discover_dumps`` strips that suffix and
        tries a second candidate name.
        """
        base = _dry_run_artifact_base(tmp_path)
        corpus = tmp_path / "experiments" / "dumps" / "acquired"
        corpus.mkdir(parents=True, exist_ok=True)
        (corpus / f"{base.name}.lime").write_bytes(b"EMiL" + b"\0" * 128)
        (corpus / f"{base.name}_lime.lime").write_bytes(b"EMiL" + b"\0" * 128)
        _seed_stubs(base)

        assert discover_dumps(corpus) == [], (
            "a dry run produced something discover_dumps pairs with a dump"
        )

    @pytest.mark.parametrize("isf_stem", ["probe_1.2.3", "probe_1.2.3_lime"])
    def test_seeded_stub_inside_the_corpus_is_detected(
        self, tmp_path: Path, isf_stem: str
    ) -> None:
        """Positive control, so the test above cannot pass vacuously.

        Both parametrisations are names ``discover_dumps`` pairs with
        ``probe_1.2.3_lime.lime``: it tries ``<stem>`` and the ``_lime``-stripped
        ``<base_stem>``. That is why the fix moves the directory instead of
        renaming the stub -- a rename has two names to dodge, not one.
        """
        corpus = tmp_path / "acquired"
        corpus.mkdir()
        (corpus / "probe_1.2.3_lime.lime").write_bytes(b"EMiL" + b"\0" * 128)
        _seed_stubs(corpus / isf_stem)

        discovered = discover_dumps(corpus)
        assert [entry.isf_path.name for entry in discovered] == [
            f"{isf_stem}.isf.json"
        ]


#: Shell keywords that may precede a variable assignment. Without them the
#: tripwire counted only bare assignments, so a late
#: ``export ARTIFACT_BASE="${DUMPS_DIR}/acquired/${VM_NAME}"`` matched nothing,
#: left the count at 2 and defeated the dry-run redirect with the test still green.
_ASSIGNMENT_PREFIX = r"(?:(?:export|readonly|local|declare|typeset)(?:\s+-\w+)*\s+)?"


def _assignment_pattern(variable: str) -> str:
    """Match an assignment to *variable*, bare or behind a declaring keyword."""
    return rf"^\s*{_ASSIGNMENT_PREFIX}{variable}="


def _expansion_pattern(variable: str) -> str:
    """Match either spelling of a variable expansion: ``$VAR`` and ``${VAR}``.

    ``\\b`` on the unbraced form so ``$ACQUIRED_DIR_OLD`` is a different variable
    and not a hit for this one.
    """
    return rf"\$(?:\{{{variable}\}}|{variable}\b)"


@pytest.mark.parametrize(
    ("name", "pattern", "expected"),
    [
        ("ARTIFACT_BASE assignments", _assignment_pattern("ARTIFACT_BASE"), 2),
        ("ACQUIRED_DIR uses", _expansion_pattern("ACQUIRED_DIR"), 2),
    ],
)
def test_the_corpus_path_is_decided_in_exactly_one_place(
    name: str, pattern: str, expected: int,
) -> None:
    """The dry-run redirect only holds if nothing re-derives the base later.

    ``_dry_run_artifact_base`` evaluates the script's *prologue*, so a
    reassignment of ``ARTIFACT_BASE`` further down -- a ``--resume`` mode, a stage
    that recomputes it -- would sit past the cut and the helper would keep
    reporting the safe path while the real script wrote into ``acquired/``. This
    closes that specific blind spot structurally: two assignments (the dry and
    non-dry branches) and two ``ACQUIRED_DIR`` uses (that branch plus the
    ``mkdir``). A third of either is not necessarily a bug, but it is exactly the
    change that can silently defeat the redirect, so it must be looked at.

    Both patterns cover the spellings the same statement can be written in --
    ``export``/``readonly``/``declare``/``local`` before an assignment, ``$VAR`` as
    well as ``${VAR}`` for a use -- because a tripwire that only knows one spelling
    closes the blind spot for that spelling rather than structurally.
    """
    script = (
        Path(__file__).resolve().parents[3] / "experiments" / "dumps" / "acquire_dump.sh"
    ).read_text(encoding="utf-8")

    found = len(re.findall(pattern, script, flags=re.MULTILINE))

    assert found == expected, (
        f"{name}: found {found}, expected {expected}. If this is intentional, "
        f"confirm the dry-run redirect still covers every artifact path and "
        f"update this count."
    )


@pytest.mark.parametrize("line", [
    'ARTIFACT_BASE="${DRY_RUN_DIR}/${VM_NAME}"',
    '    ARTIFACT_BASE="${ACQUIRED_DIR}/${VM_NAME}"',
    'export ARTIFACT_BASE="${DUMPS_DIR}/acquired/${VM_NAME}"',
    'readonly ARTIFACT_BASE=/tmp/x',
    'declare -g ARTIFACT_BASE=/tmp/x',
    '  local ARTIFACT_BASE=/tmp/x',
])
def test_every_way_of_writing_the_assignment_is_counted(line: str) -> None:
    """Positive control for the tripwire above, one case per spelling.

    The ``export`` line is the one that was invisible: it is how somebody would
    naturally re-derive the base in a later stage, and the tripwire read it as no
    assignment at all.
    """
    assert re.search(_assignment_pattern("ARTIFACT_BASE"), line, flags=re.MULTILINE)


@pytest.mark.parametrize("line", [
    'local dump_file="${ARTIFACT_BASE}.lime"',
    'echo "base is $ARTIFACT_BASE"',
    '# See ARTIFACT_BASE for why.',
])
def test_a_use_of_the_variable_is_not_counted_as_an_assignment(line: str) -> None:
    """Otherwise the count would track how often the base is read, not set."""
    assert not re.search(_assignment_pattern("ARTIFACT_BASE"), line, flags=re.MULTILINE)


@pytest.mark.parametrize("line", [
    'ARTIFACT_BASE="${ACQUIRED_DIR}/${VM_NAME}"',
    'mkdir -p "$ACQUIRED_DIR"',
])
def test_both_spellings_of_a_use_are_counted(line: str) -> None:
    assert re.search(_expansion_pattern("ACQUIRED_DIR"), line)


@pytest.mark.parametrize("line", [
    'ACQUIRED_DIR="${DUMPS_DIR}/acquired"',
    'echo "$ACQUIRED_DIR_OLD"',
    '# of, ACQUIRED_DIR: the corpus scanners glob a single directory level.',
])
def test_a_different_variable_or_a_bare_mention_is_not_a_use(line: str) -> None:
    """``$ACQUIRED_DIR_OLD`` is another variable, and a comment expands nothing."""
    assert not re.search(_expansion_pattern("ACQUIRED_DIR"), line)
