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
BATCH_RUNNER = REPO_ROOT / "experiments" / "dumps" / "run_stream_c2.sh"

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
                tail = window[index + len(needle) :].lstrip(b" \t\r\n:")
                try:
                    metadata, _ = json.JSONDecoder().raw_decode(
                        tail.decode("utf-8", errors="ignore")
                    )
                except ValueError:
                    return None
                producer = metadata.get("producer")
                return producer.get("name") if isinstance(producer, dict) else None
            # Keep a needle-length overlap so a split key is still found.
            window = window[-len(needle) :]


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
            1 for entry in discovered if not _is_untestable_dump({"dump_id": entry.dump_id})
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
                for path in (ACQUIRED / f"{dump_id}{suffix}" for suffix in RETIRED_SUFFIXES)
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
            tool = entry.acquisition_tool or manifest_acquisition_tools.get(entry.dump_id)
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
    probe.write_text(text[: text.index(marker)] + '\necho "${ARTIFACT_BASE}"\n', encoding="utf-8")
    # The prologue validates that --image exists, so give it an empty file. It is
    # never opened: image use starts in Stage 3, past the cut.
    image = sandbox / "probe.img"
    image.touch()
    completed = subprocess.run(
        [
            "bash",
            str(probe),
            "--distro",
            "probe",
            "--kernel",
            "1.2.3",
            "--arch",
            "x86_64",
            "--image",
            str(image),
            "--dry-run",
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

    def test_dry_run_artifacts_land_outside_the_corpus_directory(self, tmp_path: Path) -> None:
        """The directory itself must differ -- a nested one would not be enough.

        It happens to be enough today, since every scanner globs one level, but
        both ``discover_dumps`` and ``benchmark_timing`` take the directory from
        an argument and a future one may recurse.
        """
        base = _dry_run_artifact_base(tmp_path)
        corpus = tmp_path / "experiments" / "dumps" / "acquired"
        assert corpus not in base.parents and base.parent != corpus, (
            f"a dry run would write {base}.* into the evaluation corpus at {corpus}"
        )

    def test_dry_run_stubs_are_not_discoverable_as_a_corpus_profile(self, tmp_path: Path) -> None:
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
    def test_seeded_stub_inside_the_corpus_is_detected(self, tmp_path: Path, isf_stem: str) -> None:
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
        assert [entry.isf_path.name for entry in discovered] == [f"{isf_stem}.isf.json"]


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
    name: str,
    pattern: str,
    expected: int,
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


@pytest.mark.parametrize(
    "line",
    [
        'ARTIFACT_BASE="${DRY_RUN_DIR}/${VM_NAME}"',
        '    ARTIFACT_BASE="${ACQUIRED_DIR}/${VM_NAME}"',
        'export ARTIFACT_BASE="${DUMPS_DIR}/acquired/${VM_NAME}"',
        "readonly ARTIFACT_BASE=/tmp/x",
        "declare -g ARTIFACT_BASE=/tmp/x",
        "  local ARTIFACT_BASE=/tmp/x",
    ],
)
def test_every_way_of_writing_the_assignment_is_counted(line: str) -> None:
    """Positive control for the tripwire above, one case per spelling.

    The ``export`` line is the one that was invisible: it is how somebody would
    naturally re-derive the base in a later stage, and the tripwire read it as no
    assignment at all.
    """
    assert re.search(_assignment_pattern("ARTIFACT_BASE"), line, flags=re.MULTILINE)


@pytest.mark.parametrize(
    "line",
    [
        'local dump_file="${ARTIFACT_BASE}.lime"',
        'echo "base is $ARTIFACT_BASE"',
        "# See ARTIFACT_BASE for why.",
    ],
)
def test_a_use_of_the_variable_is_not_counted_as_an_assignment(line: str) -> None:
    """Otherwise the count would track how often the base is read, not set."""
    assert not re.search(_assignment_pattern("ARTIFACT_BASE"), line, flags=re.MULTILINE)


@pytest.mark.parametrize(
    "line",
    [
        'ARTIFACT_BASE="${ACQUIRED_DIR}/${VM_NAME}"',
        'mkdir -p "$ACQUIRED_DIR"',
    ],
)
def test_both_spellings_of_a_use_are_counted(line: str) -> None:
    assert re.search(_expansion_pattern("ACQUIRED_DIR"), line)


@pytest.mark.parametrize(
    "line",
    [
        'ACQUIRED_DIR="${DUMPS_DIR}/acquired"',
        'echo "$ACQUIRED_DIR_OLD"',
        "# of, ACQUIRED_DIR: the corpus scanners glob a single directory level.",
    ],
)
def test_a_different_variable_or_a_bare_mention_is_not_a_use(line: str) -> None:
    """``$ACQUIRED_DIR_OLD`` is another variable, and a comment expands nothing."""
    assert not re.search(_expansion_pattern("ACQUIRED_DIR"), line)


# ---------------------------------------------------------------------------
# The artifact label must be checked against the guest's real kernel
# ---------------------------------------------------------------------------
# ``acquire_dump.sh`` names every artifact -- and fills meta.json's
# ``kernel_version`` -- from the ``--kernel`` argument alone. It never asked the
# guest. Cloud images ship security updates, so the guest boots something newer
# than the image name advertises and the run writes it under the requested
# label. That is how ``opensuse-tumbleweed_6.14.0-1-default`` came to contain
# ``Linux version 6.19.12-1-default``, and ``debian-12_6.1.0-28-arm64`` to
# contain ``6.1.0-44-cloud-arm64``. Nothing downstream can detect it: the dump,
# the ISF and the sidecar all agree on the wrong name.
#
# ``uname -r`` did appear in the script, but only inside in-guest
# package-install commands (``kernel-devel-$(uname -r)`` and friends), where it
# never reaches the artifact name. So a tripwire that merely greps for
# ``uname -r`` would have been green throughout the bug's whole lifetime. These
# guards instead require a *host-side capture* of the guest's kernel, a ``die``
# on mismatch, and the value reaching the sidecar.

#: Filler between the parts of one shell statement: any run of characters
#: crossing at most one line break. That absorbs redirections, quoting and
#: pipelines (``2>/dev/null | tr -d '\r\n'``) and tolerates the capture being
#: wrapped over two lines, while refusing to bridge the four-line gap between
#: ``local stage=...`` and the ``insmod ~/LiME/src/lime-$(uname -r).ko`` call --
#: an unbounded gap reads those two unrelated statements as one capture.
_SAME_STATEMENT = r"[^\n]{0,160}?\n?[^\n]{0,160}?"

#: A host-side statement that captures the guest's running kernel into a shell
#: variable: an assignment whose right-hand side runs ``uname -r`` through the
#: guest SSH helper.
_GUEST_KERNEL_CAPTURE = re.compile(
    rf"^[ \t]*{_ASSIGNMENT_PREFIX}"
    rf"([A-Za-z_][A-Za-z0-9_]*)="
    rf"{_SAME_STATEMENT}guest_ssh"
    rf"{_SAME_STATEMENT}uname[ \t]+-r",
    re.MULTILINE,
)

#: Marks a line as in-guest package installation rather than kernel detection.
#: These are the pre-existing ``uname -r`` sites, and they are exactly what the
#: naive tripwire would have mistaken for a fix.
_PACKAGE_INSTALL = re.compile(
    r"\b(?:apt-get|apt-cache|apt|dnf|yum|zypper|apk|pacman|debuginfo-install)\b"
    r"|\b(?:kernel-devel|kernel-debuginfo|kernel-default-debuginfo"
    r"|linux-image|linux-headers|dbgsym)\b"
)

#: A ``die`` and its double-quoted message, the message possibly spanning lines.
#: Capturing the message and not merely the word ``die`` is what makes the guard
#: below specific: the detection function also dies when SSH cannot be read at
#: all, and a bare ``\bdie\b`` search is satisfied by that one -- verified by
#: downgrading the mismatch branch to ``log``, which left the word ``die`` in the
#: function and the assertion green.
_DIE_MESSAGE = re.compile(r'\bdie\s+"((?:[^"\\]|\\.)*)"', re.DOTALL)


def _acquire_script() -> str:
    return ACQUIRE_SCRIPT.read_text(encoding="utf-8")


def _enclosing_function(script: str, index: int) -> tuple[str, str]:
    """Return the ``(name, body)`` of the shell function containing *index*.

    Anchoring on the enclosing function rather than on a hardcoded function name
    keeps these guards working if the check is renamed or moved, which is the
    point of a tripwire: it should survive refactoring and only fire when the
    *behaviour* goes away.
    """
    opens = list(
        re.finditer(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{", script[:index], flags=re.MULTILINE)
    )
    assert opens, "kernel capture is not inside a shell function"
    start = opens[-1]
    close = re.search(r"^\}", script[start.end() :], flags=re.MULTILINE)
    assert close, f"function {start.group(1)} is never closed"
    return start.group(1), script[start.end() : start.end() + close.start()]


def _kernel_capture() -> re.Match[str]:
    """The one host-side ``uname -r`` capture, asserted to be unambiguous."""
    matches = [
        m
        for m in _GUEST_KERNEL_CAPTURE.finditer(_acquire_script())
        if not _PACKAGE_INSTALL.search(m.group(0))
    ]
    assert len(matches) == 1, (
        f"expected exactly one host-side capture of the guest's `uname -r`, "
        f"found {len(matches)}: {[m.group(1) for m in matches]}. The artifact "
        f"label is only trustworthy if the guest's real kernel is read in one "
        f"place and compared there."
    )
    return matches[0]


def test_the_guest_running_kernel_is_detected_over_ssh() -> None:
    """(a) The script must read the guest's own ``uname -r``, not just trust ``--kernel``.

    The capture has to be host-side and stored in a variable; the pre-existing
    ``kernel-devel-$(uname -r)`` package lines are excluded precisely because
    their value never leaves the guest.
    """
    script = _acquire_script()
    detected = _kernel_capture().group(1)

    # The captured value must be read again somewhere, or detection is a no-op.
    uses = len(re.findall(_expansion_pattern(detected), script))
    assert uses >= 2, (
        f"{detected} is captured but expanded {uses} time(s); a detected kernel "
        f"that is never compared or recorded changes nothing."
    )


def test_a_kernel_mismatch_aborts_the_run() -> None:
    """(b) Mismatch must reach ``die``, with a documented escape hatch.

    Failing is the required default: this bug produced multiple mislabelled
    corpus rows precisely because a wrong answer was cheaper than an admitted
    failure. The run is also required to abort *before* the capture -- a dump
    takes 28-49 minutes under TCG, so a check placed after it discards the whole
    run instead of ~2 minutes of boot.
    """
    script = _acquire_script()
    match = _kernel_capture()
    name, body = _enclosing_function(script, match.start())
    detected = match.group(1)

    # The mismatch die is the one whose message names *both* versions. The other
    # die in this function -- SSH unreadable -- names neither, so requiring both
    # expansions in one message is what distinguishes them.
    mismatch = [
        m.group(1)
        for m in _DIE_MESSAGE.finditer(body)
        if re.search(_expansion_pattern("KERNEL"), m.group(1))
        and re.search(_expansion_pattern(detected), m.group(1))
    ]
    assert mismatch, (
        f"{name} has no die whose message reports both the requested $KERNEL and "
        f"the detected {detected}; either the mismatch branch does not abort, or "
        f"it aborts without telling the operator what to fix."
    )
    message = mismatch[0]
    assert "--kernel" in message, (
        "the abort message must name the flag to re-run with, because the script "
        "deliberately does not rename the artifacts itself"
    )
    assert "ALLOW_KERNEL_MISMATCH" in message, (
        "the abort message must document the escape hatch, or an operator who "
        "knowingly wants the requested name will edit the script instead"
    )
    assert re.search(_expansion_pattern("ALLOW_KERNEL_MISMATCH"), body), (
        f"{name} never reads ALLOW_KERNEL_MISMATCH, so the documented escape hatch does nothing."
    )

    # Ordering: the gate must be invoked before the capture stage in main().
    gate_call = script.rindex(f"\n    {name}\n")
    dump_call = script.rindex("\n    do_dump\n")
    assert gate_call < dump_call, (
        f"{name} is invoked after do_dump; a mismatch found there costs the "
        f"whole 28-49 minute capture."
    )


def test_the_sidecar_records_both_the_requested_and_the_detected_kernel() -> None:
    """(c) meta.json must gain ``kernel_version_detected`` and keep ``kernel_version``.

    Additive on purpose: ``kernel_version`` is read by ``update_manifest.py`` and
    the published tables, so it stays as the record of what was *requested*,
    while the new key records what actually ran.
    """
    script = _acquire_script()
    detected = _kernel_capture().group(1)

    assert '"kernel_version"' in script, (
        "kernel_version disappeared from the sidecar; other tooling reads it."
    )
    key = re.search(
        r'"kernel_version_detected"\s*:\s*(.{0,120})',
        script,
        flags=re.DOTALL,
    )
    assert key, "the .meta.json sidecar does not emit kernel_version_detected"
    assert "os.environ" in key.group(1), (
        "kernel_version_detected is not sourced from the environment, so it "
        "cannot be carrying the detected value"
    )
    assert re.search(rf"\b{detected}\b", key.group(1)), (
        f"kernel_version_detected does not read {detected}, the variable the "
        f"detection actually writes"
    )
    # ...and the value has to be exported into the python3 heredoc's environment.
    assert re.search(rf'^\s*{detected}="\$\{{{detected}\}}"', script, flags=re.MULTILINE), (
        f"{detected} is never passed through to the meta.json writer's environment"
    )


def test_the_batch_runner_no_longer_claims_the_kernel_is_auto_detected() -> None:
    """The false comment is what kept the bug invisible for the whole corpus.

    ``run_stream_c2.sh`` asserted the script "will detect and use the actual
    running kernel". It never did. A reader checking whether the label could
    drift found a comment saying it could not.
    """
    text = BATCH_RUNNER.read_text(encoding="utf-8")
    assert not re.search(r"detect\s+and\s+use\s+the\s+actual\s+running\s+kernel", text), (
        "run_stream_c2.sh still claims acquire_dump.sh adopts the guest's "
        "kernel; it aborts on mismatch and never renames artifacts."
    )


@pytest.mark.parametrize(
    "line",
    [
        "KERNEL_DETECTED=\"$(guest_ssh 'uname -r' 2>/dev/null | tr -d '\\r\\n')\"",
        "KERNEL_DETECTED=$(guest_ssh uname -r)",
        'local detected="$(guest_ssh "uname -r")"',
        'export GUEST_KVER="$( guest_ssh \'uname -r\' | tr -d "\\r" )"',
    ],
)
def test_a_host_side_capture_of_the_guest_kernel_is_recognised(line: str) -> None:
    """Positive control: the capture may be spelled several equivalent ways."""
    assert _GUEST_KERNEL_CAPTURE.search(line)


@pytest.mark.parametrize(
    "line",
    [
        # The pre-existing in-guest sites. None of these labels an artifact.
        "sudo dnf -y -q install kernel-devel-$(uname -r) dwarves || true",
        "sudo yum -y -q install kernel-debuginfo-$(uname -r) || {",
        'if ! apt-cache show "linux-image-$(uname -r)-dbg" >/dev/null 2>&1; then',
        "KVER=$(uname -r)",
        '            guest_ssh "sudo insmod ~/LiME/src/lime-\\$(uname -r).ko"',
    ],
)
def test_an_in_guest_package_line_is_not_a_kernel_detection(line: str) -> None:
    """Negative control -- these are why grepping for ``uname -r`` proves nothing.

    ``KVER=$(uname -r)`` runs inside a guest heredoc: it is an assignment, but
    there is no ``guest_ssh`` capturing it back, so the host never learns the
    value. The ``insmod`` line reaches the guest but assigns nothing.
    """
    match = _GUEST_KERNEL_CAPTURE.search(line)
    assert match is None or _PACKAGE_INSTALL.search(match.group(0))


def test_a_die_message_is_captured_whole_including_its_line_breaks() -> None:
    """Control for ``_DIE_MESSAGE``: one match per ``die``, message boundaries exact.

    A window-based reading (``die`` plus the next N characters) would let the
    unrelated SSH-failure die absorb the following ``log`` line, which mentions
    both kernel versions, and the mismatch guard above would pass without a
    mismatch branch existing at all.
    """
    snippet = (
        '    [[ -n "${KERNEL_DETECTED}" ]] || die "could not read uname -r"\n'
        '    log "  requested=${KERNEL} detected=${KERNEL_DETECTED}"\n'
        '    die "mismatch: ${KERNEL} vs ${KERNEL_DETECTED}.\n'
        'Re-run with --kernel ${KERNEL_DETECTED}."\n'
    )

    found = [m.group(1) for m in _DIE_MESSAGE.finditer(snippet)]

    assert found == [
        "could not read uname -r",
        "mismatch: ${KERNEL} vs ${KERNEL_DETECTED}.\nRe-run with --kernel ${KERNEL_DETECTED}.",
    ]


# ---------------------------------------------------------------------------
# Kernel debuginfo is only worth downloading when an ISF will be built
# ---------------------------------------------------------------------------
# Stage 5a installs the guest toolchain unconditionally, and ten of the eleven
# per-distro installers pull kernel debuginfo -- roughly 1 GB per run over a
# TCG-emulated NIC. Its only consumer is dwarf2json in Stage 5f, which
# ``--mode dump-only`` skips outright, so on a dump-only run the download is
# pure wall clock: on the fedora-40 run of 2026-08-07 Stage 5a was a large share
# of 48 minutes.
#
# The dangerous half of that fix is over-skipping. ``--tool lime`` compiles a
# kernel module *inside the guest*, so ``kernel-devel-$(uname -r)`` /
# ``linux-headers`` / ``gcc`` / ``make`` are required in every mode, debuginfo or
# not. A refactor that gates the whole installer instead of the debuginfo lines
# would not fail loudly; it would fail 40 minutes in, at ``insmod``, on one tool
# and one mode. The second guard below is there to make that unbuildable.
#
# These read reachability rather than text: each in-guest statement is resolved
# to whether it still runs when ``PAKUNODA_MODE=dump-only`` and when it is
# ``full``. That is what makes an *inverted* guard a failure and not just a
# missing one, and it holds under reindentation, renaming and reordering.

#: Installers known to pull kernel debuginfo, as of 2026-08-07. ``install_arch``
#: is the one exception and is deliberately absent: Arch ships no packaged debug
#: vmlinux, so it installs ``base-devel``/``linux-headers``/``go`` and warns.
_DEBUGINFO_INSTALLERS = frozenset(
    {
        "install_centos7",
        "install_el8",
        "install_debian",
        "install_ubuntu",
        "install_fedora",
        "install_el9",
        "install_opensuse",
        "install_alpine",
        "install_amzn2023",
        "install_oracle",
    }
)

#: One in-guest script: a ``guest_exec`` heredoc, opener anchored at command
#: position and terminator on its own line. The anchor is not decoration.
#: ``guest_exec``'s own usage comment contains an indented, commented-out
#: ``guest_exec <<'REMOTE'`` example whose ``#   REMOTE`` never closes it, so an
#: unanchored pattern matches from that comment through the *first real* closing
#: ``REMOTE`` -- swallowing ``install_centos7``'s opener and dropping it from the
#: inventory. Observed, not theorised.
_GUEST_HEREDOC = re.compile(
    r"^[ \t]*guest_exec[ \t]*<<'REMOTE'\n(.*?)\n[ \t]*REMOTE$",
    re.DOTALL | re.MULTILINE,
)

#: Opens a heredoc. Its body is literal payload -- repo files, apt sources -- so
#: the walker steps over it rather than reading ``if``/``fi`` out of it.
_HEREDOC_OPEN = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")

#: A shell keyword in command position: at the start of a statement or after a
#: separator. Matching position and not the bare word is what makes a one-line
#: ``if ! sudo fuser ...; then break; fi`` balance out instead of leaking an open
#: branch over the whole rest of the installer.
_BRANCH_KEYWORD = re.compile(
    r"(?:^|;|&&|\|\||\||\bthen\b|\belse\b|\bdo\b|\{)\s*(if|elif|else|fi)\b"
)

#: An in-guest test of the run mode, either polarity, braced or bare, quoted or
#: not. ``dump-only`` is the only mode that skips Stage 5f, so it is the only one
#: worth branching on -- ``isf-only`` needs debuginfo exactly as much as ``full``.
_MODE_TEST = re.compile(
    r"\[{1,2}\s*!?\s*\"?\$\{?PAKUNODA_MODE\}?\"?\s*(!?={1,2})\s*[\"']?dump-only"
)

#: A package-manager invocation that adds packages. Comments and heredoc payloads
#: cannot match: they carry no verb. ``zypper addrepo`` is excluded because
#: ``\badd\b`` does not match inside ``addrepo``.
_INSTALL_COMMAND = re.compile(
    r"\b(?:apt-get|apt|dnf|yum|zypper|apk|pacman)\b.*?"
    r"(?:\binstall\b|\bdebuginfo-install\b|\badd\b|\s-S[yu]*\b)",
    re.DOTALL,
)

#: Package names that exist only to carry DWARF for dwarf2json.
_DEBUGINFO_TARGET = re.compile(r"debuginfo|dbgsym|-dbg\b")

#: Packages the in-guest LiME build needs. Gating any of these on the mode
#: starves ``--tool lime``.
_BUILD_TOOL_TARGET = re.compile(
    r"\bkernel-devel|\blinux-headers\b|\blinux-lts-dev\b|\bbase-devel\b"
    r"|\bbuild-base\b|\bgcc\b|\bmake\b|\belfutils-libelf-devel\b"
)


def _branch_polarity(statement: str) -> tuple[tuple[bool, bool], tuple[bool, bool]]:
    """Reachability of an ``if``'s two branches as ``(dump_only, full)`` pairs.

    A branch on anything other than the mode is reported as reachable in both
    modes, which is the conservative answer: it makes an install that is only
    *conditionally* protected read as unprotected.
    """
    test = _MODE_TEST.search(statement)
    if test is None:
        return (True, True), (True, True)
    equals = "!" not in test.group(1)
    if re.search(r"\bif\s+!|\[\[?\s*!", statement):
        equals = not equals
    taken = (equals, not equals)
    return taken, (not equals, equals)


def _guest_statements(guest_script: str) -> list[tuple[int, str, bool, bool]]:
    """Split an in-guest script into ``(line, text, runs_dump_only, runs_full)``.

    Line continuations are joined, because the package list of an install often
    sits on the line after its verb (``dnf ... install ... \\`` then
    ``kernel-devel-$(uname -r)``) and a per-line reading would see neither a verb
    nor a package.
    """
    lines = guest_script.splitlines()
    frames: list[tuple[tuple[bool, bool], tuple[bool, bool]]] = []
    statements: list[tuple[int, str, bool, bool]] = []
    index = 0
    while index < len(lines):
        start = index
        text = lines[index]
        index += 1
        while text.rstrip().endswith("\\") and index < len(lines):
            text = f"{text.rstrip()[:-1]} {lines[index].strip()}"
            index += 1

        reach = (
            all(taken[0] for taken, _ in frames),
            all(taken[1] for taken, _ in frames),
        )
        statements.append((start + 1, text, *reach))

        opener = _HEREDOC_OPEN.search(text)
        if opener is not None:
            while index < len(lines) and lines[index].strip() != opener.group(1):
                statements.append((index + 1, lines[index], *reach))
                index += 1
            index += 1  # step over the delimiter itself
            continue

        for keyword in _BRANCH_KEYWORD.findall(text):
            if keyword == "if":
                frames.append(_branch_polarity(text))
            elif not frames:
                continue
            elif keyword == "elif":
                frames[-1] = ((True, True), (True, True))
            elif keyword == "else":
                taken, other = frames[-1]
                frames[-1] = (other, taken)
            else:
                frames.pop()
    return statements


def _installer_scripts(
    script: str | None = None,
) -> dict[str, list[tuple[int, str, bool, bool]]]:
    """Every ``install_*`` function's in-guest script, resolved per statement.

    Keyed on the enclosing function so a renamed or newly added distro installer
    is covered automatically rather than needing to be listed here.

    The heredoc is located first and the function attributed to it afterwards,
    never the reverse. Delimiting a function by its closing ``^}`` reads the
    flush-left ``}`` that ends an in-guest ``... || {`` block as the end of the
    function, truncating the body before ``REMOTE`` and dropping that installer
    from the inventory entirely -- silently, because an installer that is not
    read has nothing to complain about. That is not hypothetical: it is how the
    first version of these guards passed a mutation that deleted a guard.

    *script* overrides the file's contents, so that the failure above can itself
    be regression-tested.
    """
    script = _acquire_script() if script is None else script
    scripts: dict[str, list[tuple[int, str, bool, bool]]] = {}
    for heredoc in re.finditer(_GUEST_HEREDOC, script):
        preceding = list(
            re.finditer(r"^([A-Za-z_]\w*)\(\)\s*\{", script[: heredoc.start()], flags=re.MULTILINE)
        )
        assert preceding, "a guest heredoc appears outside any shell function"
        name = preceding[-1].group(1)
        if not name.startswith("install_"):
            continue
        base = script[: heredoc.start(1)].count("\n") + 1
        scripts.setdefault(name, []).extend(
            (base + line - 1, text, dump_only, full)
            for line, text, dump_only, full in _guest_statements(heredoc.group(1))
        )
    assert scripts, "no install_* function has a guest_exec <<'REMOTE' script"
    return scripts


def _installs(pattern: re.Pattern[str]) -> list[tuple[str, int, str, bool, bool]]:
    """Every in-guest install command whose package list matches *pattern*."""
    return [
        (name, line, text, dump_only, full)
        for name, statements in _installer_scripts().items()
        for line, text, dump_only, full in statements
        if _INSTALL_COMMAND.search(text) and pattern.search(text)
    ]


def test_kernel_debuginfo_is_not_downloaded_when_no_isf_will_be_built() -> None:
    """(a) Every debuginfo install must be unreachable under ``--mode dump-only``.

    ~1 GB per run, over TCG, for a file only Stage 5f reads -- and Stage 5f does
    not run.
    """
    found = _installs(_DEBUGINFO_TARGET)
    assert found, (
        "no in-guest debuginfo install was recognised at all; either the "
        "installers changed shape or _INSTALL_COMMAND stopped matching them, and "
        "this whole guard is now vacuous"
    )

    ungated = [f"{name}:{line}: {text.strip()}" for name, line, text, dump, _ in found if dump]
    assert not ungated, (
        "these debuginfo installs still run under --mode dump-only, which builds "
        "no ISF, so the download is dead weight:\n" + "\n".join(ungated)
    )


def test_debuginfo_is_still_installed_in_the_modes_that_build_an_isf() -> None:
    """The other half of (a): the guard must be a skip, not a removal.

    Written as reachability under ``full`` rather than as a text search so that
    an *inverted* guard fails here -- installing debuginfo only in the one mode
    that discards it would leave every ISF unbuildable while the skip guard above
    stayed green.
    """
    missing = [
        f"{name}:{line}: {text.strip()}"
        for name, line, text, _, full in _installs(_DEBUGINFO_TARGET)
        if not full
    ]
    assert not missing, (
        "these debuginfo installs no longer run under --mode full or isf-only, so "
        "dwarf2json has no DWARF to read and no ISF can be produced:\n" + "\n".join(missing)
    )


def test_build_tools_and_kernel_headers_are_never_gated_on_the_mode() -> None:
    """(b) ``--tool lime`` compiles a module in the guest in *every* mode.

    This is the expensive mistake the debuginfo skip invites: gate the installer
    rather than the debuginfo lines and ``dump-only`` + ``lime`` dies at
    ``insmod``, after the boot and the toolchain stage, on one tool only.
    """
    found = _installs(_BUILD_TOOL_TARGET)
    assert found, (
        "no in-guest build-tool install was recognised; _BUILD_TOOL_TARGET has "
        "drifted from the packages the installers actually name"
    )

    gated = [
        f"{name}:{line}: {text.strip()}"
        for name, line, text, dump_only, full in found
        if not (dump_only and full)
    ]
    assert not gated, (
        "these build-tool/kernel-header installs are conditional on the run mode; "
        "with --tool lime the guest compiles lime.ko and needs them in every "
        "mode:\n" + "\n".join(gated)
    )


def test_a_skipped_debuginfo_download_is_announced_in_the_log() -> None:
    """A missing ISF must be explainable from the run log alone.

    Without this the only trace of a dump-only run is an absent ``.isf.json``,
    which is indistinguishable from a dwarf2json failure.
    """
    silent = []
    for name, statements in _installer_scripts().items():
        if name not in _DEBUGINFO_INSTALLERS:
            continue
        announced = any(
            dump_only and re.search(r"\becho\b", text) and "dump-only" in text
            for _, text, dump_only, _ in statements
        )
        if not announced:
            silent.append(name)
    assert not silent, (
        f"{sorted(silent)} skip the debuginfo download without saying so in the "
        f"guest log, so an operator cannot tell why the ISF is missing"
    )

    host_log = _acquire_script()
    assert re.search(r'log\s+"[^"]*dump-only[^"]*debuginfo', host_log), (
        "Stage 5a never reports the skip host-side; the in-guest echo is buried "
        "in package-manager output"
    )


def test_the_installers_that_pull_debuginfo_are_exactly_the_known_set() -> None:
    """Pins the enumeration the guards above were written against.

    A new distro branch that pulls debuginfo is caught by the reachability guards
    automatically; this one fires when the *inventory* moves, which is when the
    comments here -- and ``install_arch`` being the sole exception -- stop being
    true.
    """
    scripts = _installer_scripts()
    pulling = {
        name
        for name, statements in scripts.items()
        if any(
            _INSTALL_COMMAND.search(text) and _DEBUGINFO_TARGET.search(text)
            for _, text, _, _ in statements
        )
    }
    assert pulling == set(_DEBUGINFO_INSTALLERS), (
        f"the set of installers pulling kernel debuginfo changed: "
        f"added {sorted(pulling - _DEBUGINFO_INSTALLERS)}, "
        f"gone {sorted(_DEBUGINFO_INSTALLERS - pulling)}"
    )
    assert "install_arch" in scripts and "install_arch" not in pulling, (
        "install_arch is documented as the one installer with no packaged debug "
        "vmlinux; that is no longer what the script does"
    )


def test_the_run_mode_reaches_the_guest_without_unquoting_a_heredoc() -> None:
    """The mode must travel as an environment variable, not by interpolation.

    Every ``guest_exec`` delimiter is quoted so that ``$(uname -r)`` expands in
    the guest. Unquoting one to reach ``${MODE}`` would expand it on the host
    instead and install packages for the *host's* kernel -- a silent, total
    failure of the toolchain stage.
    """
    script = _acquire_script()

    assert re.search(r"PAKUNODA_MODE='\$\{MODE\}'\s+bash\s+-s", script), (
        "guest_exec no longer exports PAKUNODA_MODE into the guest environment, "
        "so the in-guest mode guards read an empty string"
    )
    unquoted = re.findall(r"guest_exec\s*<<-?\s*[A-Za-z_]\w*", script)
    assert not unquoted, (
        f"{unquoted}: this guest_exec heredoc delimiter is unquoted, so every "
        f"$(uname -r) inside it expands on the host"
    )


@pytest.mark.parametrize(
    "statement, expected",
    [
        ('if [ "${PAKUNODA_MODE}" != dump-only ]; then', ((False, True), (True, False))),
        ('if [ "$PAKUNODA_MODE" = dump-only ]; then', ((True, False), (False, True))),
        ('if [[ "${PAKUNODA_MODE}" == "dump-only" ]]; then', ((True, False), (False, True))),
        ('if ! [ "${PAKUNODA_MODE}" = dump-only ]; then', ((False, True), (True, False))),
        ("if ! grep -q ddebs /etc/apt/sources.list.d/x.list; then", ((True, True), (True, True))),
    ],
)
def test_a_mode_branch_is_read_with_the_right_polarity(
    statement: str,
    expected: tuple[tuple[bool, bool], tuple[bool, bool]],
) -> None:
    """Control for the walker: polarity, and only mode tests count as gates.

    The last case is the one that matters most. Most ``if``s in these installers
    are ordinary feature probes, and reading them as mode gates would report
    perfectly good installs as skipped.
    """
    assert _branch_polarity(statement) == expected


def test_a_one_line_if_fi_does_not_leak_a_branch() -> None:
    """Control: ``install_debian`` opens and closes an ``if`` on one line.

    A walker that only counted line-leading ``if``/``fi`` would treat everything
    after that loop as conditional, and every later install would read as gated
    on nothing in particular -- the debuginfo guard would look satisfied without
    a guard existing.
    """
    script = (
        "for i in 1 2 3; do\n"
        "    if ! sudo fuser /var/lib/dpkg/lock-frontend; then break; fi\n"
        "done\n"
        "sudo apt-get install -y gcc\n"
    )

    resolved = {
        text.strip(): (dump_only, full) for _, text, dump_only, full in _guest_statements(script)
    }

    assert resolved["sudo apt-get install -y gcc"] == (True, True)


def test_a_heredoc_payload_is_not_read_as_shell() -> None:
    """Control: repo files land in the guest via nested heredocs.

    ``CentOS-Debuginfo.repo`` and ``ddebs.list`` are written with heredocs whose
    bodies must stay flush-left to remain valid; their lines are payload, and an
    ``fi``-looking word in one must not pop a real branch.
    """
    script = (
        'if [ "${PAKUNODA_MODE}" != dump-only ]; then\n'
        "    sudo tee /etc/yum.repos.d/CentOS-Debuginfo.repo >/dev/null <<'REPO'\n"
        "[base-debuginfo]\n"
        "fi\n"
        "REPO\n"
        "    sudo yum -y -q install kernel-debuginfo-$(uname -r)\n"
        "fi\n"
        "sudo yum -y -q install gcc make\n"
    )

    resolved = {
        text.strip(): (dump_only, full) for _, text, dump_only, full in _guest_statements(script)
    }

    assert resolved["sudo yum -y -q install kernel-debuginfo-$(uname -r)"] == (False, True)
    assert resolved["sudo yum -y -q install gcc make"] == (True, True)


def test_an_installer_whose_heredoc_closes_a_brace_group_is_still_read() -> None:
    """Control for the one way these guards were observed to go vacuous.

    Almost every installer contains ``... || {`` / flush-left ``}``. Bounding the
    function at its first column-0 ``}`` therefore ends it inside the heredoc, and
    the installer vanishes from the inventory instead of reporting an ungated
    install. Verified by re-running the guard-removal mutation against the earlier
    implementation: it went green.
    """
    script = (
        "install_example() {\n"
        "    guest_exec <<'REMOTE'\n"
        "set -e\n"
        "sudo dnf -y -q install gcc make kernel-devel-$(uname -r) || {\n"
        '    echo "WARN: build tools failed"\n'
        "}\n"
        'if [ "${PAKUNODA_MODE}" != dump-only ]; then\n'
        "    sudo dnf -y -q debuginfo-install kernel-$(uname -r)\n"
        "fi\n"
        "REMOTE\n"
        "}\n"
    )

    resolved = _installer_scripts(script)

    assert "install_example" in resolved, "the installer was dropped, not checked"
    reach = {
        text.strip(): (dump_only, full) for _, text, dump_only, full in resolved["install_example"]
    }
    assert reach["sudo dnf -y -q debuginfo-install kernel-$(uname -r)"] == (False, True)
    assert reach["sudo dnf -y -q install gcc make kernel-devel-$(uname -r) || {"] == (True, True)


def test_a_continued_install_keeps_its_package_list() -> None:
    """Control: the package that proves an install is a *build-tool* install is
    frequently on the continuation line, not the line with the verb.

    Read per line, ``dnf ... install \\`` matches no package and
    ``kernel-devel-$(uname -r) dwarves || true`` matches no verb, so the fedora
    and amzn2023 build-tool installs would both go unchecked.
    """
    script = (
        "sudo dnf -y -q install curl ca-certificates gcc make elfutils-libelf-devel \\\n"
        "    kernel-devel-$(uname -r) dwarves || true\n"
    )

    (statement,) = _guest_statements(script)

    assert _INSTALL_COMMAND.search(statement[1])
    assert _BUILD_TOOL_TARGET.search(statement[1])
    assert not _DEBUGINFO_TARGET.search(statement[1])
