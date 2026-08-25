#!/usr/bin/env python3
"""Derive the Volatility 3 symbol-type contract from a dwarf2json corpus.

`core.vol3_contract` claims that each symbol's ISF descriptor is what
dwarf2json emits across a 17-profile ground-truth corpus spanning kernels 3.10
to 6.14 on x86_64 and aarch64. This script is what makes that claim checkable:
it reads the corpus, records what each profile actually says about each symbol,
and reports where the contract disagrees.

Three modes, all reading the same observations:

``--report``
    Print the per-symbol consensus, grouped by descriptor, with the releases
    and architectures each spelling was seen on. This is how a new symbol's
    entry is authored.
``--write-fixture``
    Distil the observations into a small checked-in JSON file. The corpus is
    ~700 MB and lives outside the repository; the fixture is a few tens of
    kilobytes and travels with it, which is what lets the drift test run in CI.
``--check``
    Compare the contract against the fixture (or, with ``--from-corpus``,
    against the corpus itself) and exit non-zero on unaccepted drift.

Corpus admission has three rules, and the first two exist because of a
concrete mistake. An earlier derivation filtered only on
``metadata.producer.name == "dwarf2json"`` and admitted two *Pakunoda* outputs
that had inherited a donor profile's whole producer block. Those two profiles
type everything Pakunoda leaves untyped as ``void``, so every symbol they
covered picked up a spurious ``void`` variant -- and ``idt_table`` picked up
``gate_struct``, which is Pakunoda's own curated guess being read back in as if
it were ground truth. A derivation that reads its own output is not a
derivation. Hence:

1. the file is named ``*.gt.isf.json`` (the corpus convention for a profile
   built directly from vendor DWARF) or was named explicitly with ``--extra``,
2. ``metadata.producer.name`` is ``dwarf2json``,
3. the producer block carries no Pakunoda or donor provenance.

Architecture comes from *content*, never from the filename. That is not
fastidiousness: ``ubuntu-22.04_5.15.0-131-generic.gt.isf.json`` carries no
architecture in its name and is an **aarch64** profile. Trusting the filename
put it in the x86_64 group, which is what made ``vmemmap_base`` look like it
had a version boundary at 5.15 rather than a clean architecture split.

Usage::

    python experiments/derive_symbol_types.py --report
    python experiments/derive_symbol_types.py --write-fixture
    python experiments/derive_symbol_types.py --check
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from _shared import REPO_ROOT

from pakunoda.core.version_utils import Release, parse_kernel_version_full
from pakunoda.core.vol3_contract import (
    ARCH_AARCH64,
    ARCH_X86_64,
    SYMBOL_REQUIREMENTS,
    applicable_descriptors,
)

#: Where the ground-truth ISFs live. Outside the repository on purpose: the
#: corpus is ~700 MB of vendor-derived profiles.
DEFAULT_CORPUS = REPO_ROOT / "experiments" / "dumps" / "isf_backup_2026-08-03_pre_D1"

#: The 6.14 profile that pairs with the primary calibration dump. It lives
#: outside the corpus directory and is the newest kernel in the set, so it is
#: the only evidence for the 6.13 ``tk_data`` boundary.
DEFAULT_EXTRA = Path("~/Downloads/linux-6.14.0-37-generic-x86-64-vm.json")

#: The distilled, checked-in evidence. Small enough to travel with the repo.
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "isf" / "symbol_type_consensus.json"

#: Bumped when the fixture's shape changes, so a stale fixture fails loudly
#: instead of being misread.
FIXTURE_SCHEMA = 1

#: Only a file named this way is vendor DWARF rather than a Pakunoda emission.
GROUND_TRUTH_SUFFIX = ".gt.isf.json"

#: Producer-block keys that mark a profile as Pakunoda's own output. Restated
#: here rather than imported: `pipeline` imports half the package, and this
#: script must run against a corpus without loading the pipeline.
PAKUNODA_PROVENANCE_KEYS = ("donor_profile", "profile_mode")

#: Symbols whose presence identifies the architecture, checked in this order.
#: aarch64 first because its markers are unambiguous -- ``kimage_voffset`` is
#: the arm64 kernel's physical-to-virtual offset and exists nowhere else.
ARCH_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (ARCH_AARCH64, ("kimage_voffset", "__boot_cpu_mode")),
    (ARCH_X86_64, ("phys_base", "idt_table", "page_offset_base")),
)

#: Symbols where the contract deliberately does not spell what dwarf2json
#: spells, with the reason. Each of these is a decision, not an oversight, and
#: the drift check reports them separately rather than either failing on them
#: or hiding them.
ACCEPTED_DEVIATIONS: dict[str, str] = {
    "init_top_pgt": "Volatility reads only the address; a `pgd_t` the profile "
    "cannot define would fall through the emitter's resolve guard to void, "
    "which is strictly worse than `long unsigned int`.",
    "init_level4_pgt": "Same as init_top_pgt: the pre-4.13 spelling of the "
    "same DTB symbol.",
    "swapper_pg_dir": "Same as init_top_pgt: the aarch64 spelling of the same "
    "DTB symbol.",
    "taint_flags": "Count is 0, not the corpus mode. Volatility falls back to "
    "its own static TAINT_FLAGS table on an empty array, whereas an over-long "
    "count decodes garbage past the real end into the reported taint string.",
    "tk_core": "Anonymous before 6.13; dwarf2json names it by content hash, "
    "which is not portable. The pre-6.13 answer is a ShapeDescriptor that "
    "WI-3 will resolve.",
    "crash_notes": "Per-architecture element counts (92 x86_64, 106 aarch64) "
    "are both encoded; the flat map necessarily carries only the first.",
    "__per_cpu_offset": "Count is CPU_COUNT_SENTINEL, substituted per dump "
    "from BTF's cpumask size; the corpus counts range over 1..8192.",
    "linux_banner": "Count is 0; the emitter fills constant_data from the "
    "banner it measured in the dump.",
}


@dataclass(frozen=True)
class ProfileId:
    """One admitted corpus profile: where it came from and what it describes."""

    name: str
    release: Release
    arch: str


@dataclass(frozen=True)
class Observation:
    """One profile's answer for one symbol."""

    profile: ProfileId
    descriptor: dict[str, Any]


@dataclass(frozen=True)
class Drift:
    """A symbol whose corpus spelling no contract alternative covers."""

    symbol: str
    profile: ProfileId
    expected: tuple[dict[str, Any], ...]
    observed: dict[str, Any]

    def describe(self) -> str:
        """One line, naming the profile and both sides of the disagreement."""
        expected = (
            " | ".join(json.dumps(candidate, sort_keys=True) for candidate in self.expected)
            or "<none>"
        )
        return (
            f"{self.symbol} on {self.profile.name} "
            f"({'.'.join(str(part) for part in self.profile.release)} {self.profile.arch}): "
            f"contract={expected} corpus={json.dumps(self.observed, sort_keys=True)}"
        )


def producer_block(document: dict[str, Any]) -> dict[str, Any]:
    """The ISF's ``metadata.producer`` block, or an empty one."""
    metadata = document.get("metadata") or {}
    producer = metadata.get("producer") or {}
    return producer if isinstance(producer, dict) else {}


def is_ground_truth(path: Path, document: dict[str, Any], explicit: bool) -> bool:
    """Whether *document* is vendor DWARF rather than a Pakunoda emission.

    ``explicit`` waives only the filename convention, never the provenance
    checks -- naming a file on the command line says where it is, not what
    produced it.
    """
    if not explicit and not path.name.endswith(GROUND_TRUTH_SUFFIX):
        return False
    producer = producer_block(document)
    if producer.get("name") != "dwarf2json":
        return False
    if "pakunoda" in json.dumps(producer).lower():
        return False
    return not any(key in producer for key in PAKUNODA_PROVENANCE_KEYS)


def detect_arch(symbols: dict[str, Any]) -> str | None:
    """The architecture a profile describes, from its symbol table's contents.

    Returns ``None`` when no marker matches, which is how an unsupported
    architecture declines to be mislabelled as one of the two we know.
    """
    for arch, markers in ARCH_MARKERS:
        if any(marker in symbols for marker in markers):
            return arch
    return None


def release_of(name: str) -> Release:
    """The ``(major, minor)`` release a corpus filename encodes."""
    major, minor, _ = parse_kernel_version_full(_version_fragment(name))
    return (major, minor)


def _version_fragment(name: str) -> str:
    """The first ``X.Y.Z`` run in a corpus filename.

    Filenames lead with a distribution (``ubuntu-24.04_6.8.0-52-generic``), so
    the version cannot simply be read from the front -- ``24.04`` would win.
    """
    for part in name.replace("_", "-").split("-"):
        if part[:1].isdigit() and part.count(".") >= 2:
            return part
    return ""


def corpus_paths(corpus: Path, extra: tuple[Path, ...]) -> list[tuple[Path, bool]]:
    """Every candidate profile path, paired with whether it was named explicitly."""
    paths: list[tuple[Path, bool]] = [
        (path, False) for path in sorted(corpus.glob("*" + GROUND_TRUTH_SUFFIX))
    ]
    paths.extend((path.expanduser(), True) for path in extra)
    return paths


def load_profile(path: Path, explicit: bool) -> tuple[ProfileId, dict[str, Any]] | None:
    """Read one profile, or return ``None`` when it is not admissible evidence."""
    try:
        with path.open() as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return None
    if not is_ground_truth(path, document, explicit):
        return None
    symbols = document.get("symbols") or {}
    arch = detect_arch(symbols)
    release = release_of(path.name)
    if arch is None or release == (0, 0):
        return None
    return ProfileId(path.name, release, arch), symbols


def collect_observations(
    profiles: list[tuple[ProfileId, dict[str, Any]]], names: tuple[str, ...]
) -> dict[str, list[Observation]]:
    """Every profile's answer for every contract symbol it carries."""
    observations: dict[str, list[Observation]] = defaultdict(list)
    for profile, symbols in profiles:
        for name in names:
            entry = symbols.get(name)
            if not isinstance(entry, dict) or "type" not in entry:
                continue
            observations[name].append(Observation(profile, entry["type"]))
    return dict(observations)


def load_corpus(corpus: Path, extra: tuple[Path, ...]) -> list[tuple[ProfileId, dict[str, Any]]]:
    """Every admissible profile in *corpus*, plus the explicitly named extras."""
    loaded = (load_profile(path, explicit) for path, explicit in corpus_paths(corpus, extra))
    return [profile for profile in loaded if profile is not None]


# --------------------------------------------------------------------------
# Fixture
# --------------------------------------------------------------------------


def build_fixture(
    profiles: list[ProfileId], observations: dict[str, list[Observation]]
) -> dict[str, Any]:
    """Distil the observations into the checked-in evidence file.

    Identical descriptors are grouped and the profiles that carried them
    recorded by index, which is what keeps the fixture two orders of magnitude
    smaller than the corpus it summarises.
    """
    index = {profile.name: position for position, profile in enumerate(profiles)}
    symbols: dict[str, list[dict[str, Any]]] = {}
    for name, seen in sorted(observations.items()):
        grouped: dict[str, list[int]] = defaultdict(list)
        for observation in seen:
            grouped[json.dumps(observation.descriptor, sort_keys=True)].append(
                index[observation.profile.name]
            )
        symbols[name] = [
            {"type": json.loads(descriptor), "profiles": sorted(positions)}
            for descriptor, positions in sorted(grouped.items())
        ]
    return {
        "schema": FIXTURE_SCHEMA,
        "profiles": [
            {"name": profile.name, "release": list(profile.release), "arch": profile.arch}
            for profile in profiles
        ],
        "symbols": symbols,
    }


def read_fixture(path: Path) -> tuple[list[ProfileId], dict[str, list[Observation]]]:
    """Rehydrate the checked-in evidence into the same shape the corpus yields."""
    with path.open() as handle:
        document = json.load(handle)
    if document.get("schema") != FIXTURE_SCHEMA:
        raise ValueError(f"{path} is schema {document.get('schema')}, expected {FIXTURE_SCHEMA}")
    profiles = [
        ProfileId(entry["name"], (entry["release"][0], entry["release"][1]), entry["arch"])
        for entry in document["profiles"]
    ]
    observations: dict[str, list[Observation]] = {}
    for name, groups in document["symbols"].items():
        observations[name] = [
            Observation(profiles[position], group["type"])
            for group in groups
            for position in group["profiles"]
        ]
    return profiles, observations


# --------------------------------------------------------------------------
# Drift
# --------------------------------------------------------------------------


def find_drift(observations: dict[str, list[Observation]]) -> list[Drift]:
    """Every symbol the contract spells differently from the corpus.

    A spelling counts as covered when it matches *any* alternative whose scope
    reaches that profile -- not merely the first. That is what an alternative
    means: the emitter picks between them by asking which one the profile in
    hand can define, so a contract offering both ``pg_data_t`` and
    ``pglist_data`` is right on a kernel spelling either. What the check does
    catch is a spelling the contract does not offer at all, and a scope that
    excludes the release or architecture the corpus saw it on.

    Deviations the contract makes deliberately are excluded here rather than
    at the reporting layer, so ``--check``'s exit code means "the contract
    drifted", never "the contract still holds its documented positions".
    """
    drifts: list[Drift] = []
    for name, seen in sorted(observations.items()):
        if name in ACCEPTED_DEVIATIONS:
            continue
        for observation in seen:
            expected = applicable_descriptors(
                name, release=observation.profile.release, arch=observation.profile.arch
            )
            if observation.descriptor not in expected:
                drifts.append(Drift(name, observation.profile, expected, observation.descriptor))
    return drifts


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------


def format_report(
    profiles: list[ProfileId], observations: dict[str, list[Observation]]
) -> str:
    """The per-symbol consensus, grouped by descriptor, most common first."""
    lines = [f"# corpus: {len(profiles)} profiles"]
    for profile in profiles:
        release = ".".join(str(part) for part in profile.release)
        lines.append(f"#   {release:8s} {profile.arch:8s} {profile.name}")
    lines.append("")
    for name in SYMBOL_REQUIREMENTS:
        seen = observations.get(name)
        if not seen:
            lines.append(f"{name}: ABSENT-EVERYWHERE")
            continue
        grouped: dict[str, list[ProfileId]] = defaultdict(list)
        for observation in seen:
            grouped[json.dumps(observation.descriptor, sort_keys=True)].append(observation.profile)
        lines.append(f"{name}:  ({len(seen)}/{len(profiles)})")
        for descriptor, where in sorted(grouped.items(), key=lambda item: -len(item[1])):
            releases = sorted({".".join(str(p) for p in prof.release) for prof in where})
            arches = sorted({prof.arch for prof in where})
            lines.append(
                f"    {descriptor}   x{len(where)}  "
                f"[{','.join(releases)}] {','.join(arches)}"
            )
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Command-line arguments for the three modes."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--extra", type=Path, action="append", default=None)
    parser.add_argument("--fixture", type=Path, default=FIXTURE_PATH)
    parser.add_argument("--report", action="store_true", help="print the consensus")
    parser.add_argument("--write-fixture", action="store_true", help="refresh the fixture")
    parser.add_argument("--check", action="store_true", help="fail on unaccepted drift")
    parser.add_argument(
        "--from-corpus",
        action="store_true",
        help="check against the corpus rather than the checked-in fixture",
    )
    return parser.parse_args(argv)


def _evidence(args: argparse.Namespace) -> tuple[list[ProfileId], dict[str, list[Observation]]]:
    """The observations the requested mode should read."""
    if args.check and not args.from_corpus and not args.report and not args.write_fixture:
        return read_fixture(args.fixture)
    extra = tuple(args.extra) if args.extra is not None else (DEFAULT_EXTRA,)
    loaded = load_corpus(args.corpus, extra)
    if not loaded:
        raise SystemExit(f"no admissible ground-truth profiles under {args.corpus}")
    return [profile for profile, _ in loaded], collect_observations(
        loaded, tuple(SYMBOL_REQUIREMENTS)
    )


def main(argv: list[str] | None = None) -> int:
    """Run the requested mode; returns the process exit code."""
    args = parse_args(argv)
    if not (args.report or args.write_fixture or args.check):
        args.report = True

    profiles, observations = _evidence(args)

    if args.report:
        print(format_report(profiles, observations))

    if args.write_fixture:
        args.fixture.parent.mkdir(parents=True, exist_ok=True)
        args.fixture.write_text(
            json.dumps(build_fixture(profiles, observations), indent=1, sort_keys=True) + "\n"
        )
        print(f"wrote {args.fixture} ({args.fixture.stat().st_size} bytes)")

    if args.check:
        drifts = find_drift(observations)
        for drift in drifts:
            print(drift.describe(), file=sys.stderr)
        if drifts:
            print(f"{len(drifts)} unaccepted drift(s)", file=sys.stderr)
            return 1
        print(f"contract agrees with {len(profiles)} profiles "
              f"({len(ACCEPTED_DEVIATIONS)} documented deviations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
