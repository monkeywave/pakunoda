"""The donor-link-address frame gate, exercised on a real i386 image.

`donor_data_symbols.derive_donor_data_symbols` refuses to write a donor's
**link** addresses into a symbol table whose live kallsyms half is still in the
**runtime** frame. Volatility derives one displacement from ``linux_banner`` and
adds it to every symbol it loads, so a table holding both frames has one half
displaced twice -- silently, with the profile loading and ``pslist`` printing
wrong rows.

No image in the 30-row corpus reaches that branch. The only one where
`arch.resolve_kimage` genuinely declines -- ``victoria-v8`` -- runs at
relocation zero, where the two frames coincide and the gate is a no-op by
construction. The hazard therefore has to be *manufactured*, and it is
manufactured here on the one image that runs at a **non-zero** relocation with
a succeeding base read: ``debian32-memdump3.raw``, Debian 4.19.0-12-686 i386 at
`RELOCATION`, whose donor is the Volatility 2 profile shipped beside it.

`X86_32Arch.resolve_kimage` is replaced with one that returns ``None``.
`core.deshift.deshift_and_report` calls it through the instance, so the
substitution reaches the de-shift; `X86_32Arch.resolve_kaslr` is a wrapper over
`resolve_kimage` and never the reverse, so it is defeated by the same patch.
Every assertion about the injection having *taken* is stated positively in
`test_the_injection_actually_defeated_the_base_read`, so none of the refusal
assertions below can pass because the run merely broke somewhere else.

The control is the same pipeline over the same image with the patch left off,
and it is not padding. "Nothing was adopted" is what a wholly broken run also
produces, so the withholding assertions are only evidence when the identical
run *does* adopt with the base read intact.

Cache hygiene: `profile_selector` resolves ``PAKUNODA_CACHE_DIR`` **once at
import**, so setting that environment variable in a test body does nothing.
Both cache constants are rebound with `patch.object` instead, onto a
``tmp_path_factory`` directory this module registers its own donor into.
Nothing here reads or writes the real ``~/.cache/pakunoda/``.
"""

from __future__ import annotations

import json
import os
import zipfile
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from click.testing import CliRunner

import pakunoda.profile_selector as _ps
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.cli import main
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import PAKUNODA_PROVENANCE_KEY
from pakunoda.core.deshift import (
    FRAME_RUNTIME,
    KALLSYMS_KASLR_SHIFT_KEY,
    KASLR_SHIFT_KEY,
    LIVE_SYMBOL_FRAME_KEY,
)
from pakunoda.donor_data_symbols import (
    DERIVABLE_DATA_SYMBOLS,
    FRAME_EXEMPT_SYMBOLS,
)
from pakunoda.generators.isf_generator import PKMAP_COUNT_SYMBOL
from pakunoda.pipeline import KASLR_PROVENANCE_KEY, Pipeline, PipelineResult
from pakunoda.profile_selector import DONOR_DATA_SYMBOLS_KEY
from tests.conftest import emitted_non_exempt_addresses

#: The case-study directory holding both halves of this test: the image and the
#: Volatility 2 profile zip that donates its layout. Outside the repository and
#: outside the corpus, which is why this file is the image's only coverage.
CASE_STUDY = (
    Path.home()
    / "ownCloud/VÜ - Digitale Forensik/case-studies/illegal-cat-pictures"
    / "evidence-files"
)
DUMP = CASE_STUDY / "debian32-memdump3.raw"
DONOR_ZIP = CASE_STUDY / "Debian_4.19.0-12-686_profile.zip"

#: The two members of that zip, both load-bearing. ``module.dwarf`` alone
#: registers a donor with 407 user_types and **zero** symbols, and ``extract``
#: then exits 3 -- see `cli.register_donor`. The map's name is the donor's only
#: statement of which build it describes, so it is extracted under it verbatim.
DWARF_MEMBER = "volatility/tools/linux/module.dwarf"
RELEASE = "4.19.0-12-686"
MAP_MEMBER = f"boot/System.map-{RELEASE}"

#: The measured displacement this image runs at, and the number the frame
#: refusal must name. Independently readable three ways: from
#: `X86_32Arch.resolve_kimage` against ``_text``, from the ``linux_banner``
#: physical address, and from `donor_data_symbols`' self-referential witnesses
#: -- and it is the third that still answers once the first is injected away.
RELOCATION = 0x0400_0000

#: The phrase that identifies a frame refusal among the refusals
#: `donor_data_symbols` files. It names the *property* -- the live half is not
#: proven to be in the link frame -- rather than a cause, because the gate
#: fires both when the de-shift ran and declined and when no de-shift ran at
#: all; `_frame_refusal` says why asserting the first outright is false on the
#: second.
#:
#: Spelled once because the hazard run matches it positively and the control
#: matches it negatively, and a phrase that has drifted out of `src/` fails
#: *only* on the hazard run: the control's ``== []`` goes quietly vacuous.
#: That is exactly how this file was found stale after the wording changed.
FRAME_REFUSAL_PHRASE = "not proven to be in the link frame"

#: The gate Volatility passes through before any plugin code runs. It decides
#: the DTB and the KASLR shift, so a profile it cannot satisfy produces no
#: layer and therefore no rows for anything; `pipeline.VOL3_LOAD_GATE_CONTRACTS`
#: is what makes it a hard load gate rather than one broken plugin.
STACKER_GATE = "LinuxStacker"

#: Bound generously rather than at the default 300 s. Two full pipeline runs
#: over a 4.3 GB image cost ~38 s each with the file in the page cache and can
#: cost several minutes cold, and a test that dies on a cold cache reports a
#: timeout where there is no defect.
pytestmark = [
    pytest.mark.real_dump,
    pytest.mark.timeout(900),
    pytest.mark.skipif(
        not os.environ.get("PAKUNODA_TEST_DUMP"),
        reason="PAKUNODA_TEST_DUMP not set — skipping real-dump tests",
    ),
    pytest.mark.skipif(
        not DUMP.exists() or not DONOR_ZIP.exists(),
        reason=f"debian32 case-study material not present under {CASE_STUDY}",
    ),
]


@dataclass(frozen=True)
class Run:
    """One pipeline run over the image, and the four ways this file reads it.

    Wall time is deliberately *not* carried. The two runs are the expensive
    half of the suite, but pytest already reports what they cost -- run with
    ``--durations=5`` and the number appears against whichever test first
    requests the fixture -- and a field nothing reads is a claim the file does
    not deliver.
    """

    result: PipelineResult

    @property
    def symbols(self) -> dict[str, Any]:
        """The emitted ISF's symbol table, or an empty one if none was emitted.

        Defaulting rather than raising keeps a run that produced no profile
        failing on the assertion that names the missing thing, instead of on a
        ``TypeError`` several frames from the cause.
        """
        return (self.result.isf_json or {}).get("symbols", {})

    @property
    def derivation(self) -> dict[str, Any]:
        """What `_derive_donor_data_symbols` recorded, or an empty record."""
        record = self.result.metadata.get(DONOR_DATA_SYMBOLS_KEY)
        return record if isinstance(record, dict) else {}

    @property
    def refusals(self) -> list[str]:
        """Every refusal that derivation filed, as text."""
        return list(self.derivation.get("refusals", []))

    @property
    def pakunoda_provenance(self) -> dict[str, Any]:
        """The emitted ISF's nested ``metadata.producer.pakunoda`` block."""
        producer = (self.result.isf_json or {}).get("metadata", {}).get("producer")
        block = (producer or {}).get(PAKUNODA_PROVENANCE_KEY)
        return block if isinstance(block, dict) else {}


def _extract_donor_halves(into: Path) -> tuple[Path, Path]:
    """Unpack ``module.dwarf`` and the System.map out of the profile zip.

    The map keeps its ``System.map-<release>`` name, which is what lets
    ``register-donor`` refuse a dwarf from a build other than the image's.
    """
    into.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(DONOR_ZIP) as archive:
        dwarf = into / "module.dwarf"
        dwarf.write_bytes(archive.read(DWARF_MEMBER))
        system_map = into / Path(MAP_MEMBER).name
        system_map.write_bytes(archive.read(MAP_MEMBER))
    return dwarf, system_map


@pytest.fixture(scope="module")
def donor_cache(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A scratch profile cache holding exactly one registered donor.

    Built through the real ``register-donor`` command, with both halves of the
    Volatility 2 profile and with ``--dump`` so the banner is read off the image
    rather than asserted -- that is the documented invocation, and the emitted
    profile's ``exact_banner`` selection tier depends on it.

    Module-scoped: registration reads the 4.3 GB image once for its banner, and
    both runs below select out of the one manifest it writes.
    """
    root = tmp_path_factory.mktemp("i386_donor_cache")
    dwarf, system_map = _extract_donor_halves(root / "profile")
    manifest = root / "profile_manifest.json"
    isf_dir = root / "isf_profiles"
    isf_dir.mkdir()

    result = CliRunner().invoke(
        main,
        [
            "register-donor",
            str(dwarf),
            "--arch",
            "i386",
            "--system-map",
            str(system_map),
            "--dump",
            str(DUMP),
            "--manifest",
            str(manifest),
            "-o",
            str(isf_dir / f"Debian_{RELEASE}_x86_32.json"),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    assert manifest.exists(), result.output
    return root


def _run(donor_cache: Path, *, defeat_base_read: bool) -> Run:
    """One pipeline run over the image against the scratch donor cache.

    The architecture is stated rather than detected. ``debian32-memdump3.raw``
    is an ELF64 core whose header claims ``e_machine = x86-64`` while the guest
    is i686, so an architecture read off the container is wrong and the run
    would be testing the wrong `ArchDefinition`.

    *defeat_base_read* installs the fault injection. `patch.object` rather than
    the `monkeypatch` fixture only because this runs under a module-scoped
    fixture, where a function-scoped `monkeypatch` cannot reach.

    The injection is a *conditional context* rather than a second call site, so
    the hazard run and its control provably differ only in that one patch: one
    ``Pipeline().run`` exists, and a change to how the run is invoked cannot
    reach one branch and miss the other.
    """
    config = PakunodaConfig(arch="i386")
    injection = (
        patch.object(X86_32Arch, "resolve_kimage", lambda *args, **kwargs: None)
        if defeat_base_read
        else nullcontext()
    )
    with (
        patch.object(
            _ps, "PROFILE_MANIFEST_PATH", donor_cache / "profile_manifest.json"
        ),
        patch.object(_ps, "ISF_CACHE_DIR", donor_cache / "isf_profiles"),
        injection,
    ):
        result = Pipeline().run(DUMP, config)
    return Run(result=result)


@pytest.fixture(scope="module")
def refused(donor_cache: Path) -> Run:
    """The hazard run: a real image whose base read has been injected away."""
    return _run(donor_cache, defeat_base_read=True)


@pytest.fixture(scope="module")
def control(donor_cache: Path) -> Run:
    """The same run with the base read intact, so the hazard run means something."""
    return _run(donor_cache, defeat_base_read=False)


@pytest.fixture(scope="module")
def donor_addresses(donor_cache: Path) -> dict[str, int]:
    """Every address the registered donor states, by name.

    Read off the file the selector actually loaded rather than off the
    Volatility 2 profile, so a change in how ``register-donor`` converts
    addresses cannot make this comparison quietly vacuous.

    Module-scoped alongside the cache that produces it: four tests compare
    against this table, `donor_cache` is itself module-scoped, and nothing
    between the four can change the file -- so parsing the multi-MB donor ISF
    once is the honest cost.
    """
    isf = json.loads(
        (donor_cache / "isf_profiles" / f"Debian_{RELEASE}_x86_32.json").read_text()
    )
    return {
        name: entry["address"]
        for name, entry in isf["symbols"].items()
        if "address" in entry
    }


class TestTheInjectedHazardRun:
    """A non-zero relocation, and no base read to correct the live half with."""

    def test_the_injection_actually_defeated_the_base_read(self, refused: Run) -> None:
        """Stated first and positively: the hazard was reached, not skipped.

        Three facts, all of which would be different had any other path
        recomputed the kimage independently and handed the de-shift a slide
        behind the injection's back. `LIVE_SYMBOL_FRAME_KEY` is derived from
        the de-shift's own reading, so `FRAME_RUNTIME` here is exactly "the
        de-shift ran and `resolve_kimage` declined".
        """
        metadata = refused.result.metadata
        assert metadata.get(LIVE_SYMBOL_FRAME_KEY) == FRAME_RUNTIME
        assert metadata.get(KALLSYMS_KASLR_SHIFT_KEY) is None
        assert metadata.get(KASLR_SHIFT_KEY) is None

    def test_the_frame_refusal_fires_and_names_the_displacement(
        self, refused: Run
    ) -> None:
        """The witnesses measured `RELOCATION` and deliberately did not spend it.

        The number is asserted because omitting it invites the wrong repair:
        "no displacement was measured" is a different cause with a different
        fix, and here one *was* measured.
        """
        framed = [
            text for text in refused.refusals if FRAME_REFUSAL_PHRASE in text
        ]
        assert framed, refused.refusals
        assert all(f"{RELOCATION:#x}" in text for text in framed)
        assert refused.derivation.get("slide") == RELOCATION
        assert refused.derivation.get("adopted") == {}

    def test_no_donor_link_address_reaches_the_emitted_table(
        self, refused: Run, donor_addresses: dict[str, int]
    ) -> None:
        """The property, over the JSON rather than over the refusal record.

        A refusal is what the step *said*; this is what it *did*. Address sets
        rather than a per-name walk, so a donor address adopted under some
        other name is caught too.
        """
        stated = {
            address
            for name, address in donor_addresses.items()
            if name not in FRAME_EXEMPT_SYMBOLS
        }
        assert emitted_non_exempt_addresses(refused.symbols).isdisjoint(stated)

    def test_none_of_the_five_sits_at_its_donor_link_address(
        self, refused: Run, donor_addresses: dict[str, int]
    ) -> None:
        """The five the stacker dereferences, named one at a time.

        Absent is the outcome measured on this image for four of them, but the
        property being defended is weaker and is what is asserted: whatever the
        table says about these names, it must not be the donor's link address.
        """
        for name in DERIVABLE_DATA_SYMBOLS:
            entry = refused.symbols.get(name)
            if entry is None or "address" not in entry:
                continue
            assert entry["address"] != donor_addresses[name], name

    def test_the_exemption_is_live_and_not_vacuous(
        self, refused: Run, donor_addresses: dict[str, int]
    ) -> None:
        """``pkmap_count`` still carries the donor's link address, on purpose.

        Volatility reads its declared element count and never dereferences its
        address, and withholding it instead drops a PAE kernel onto the
        two-level layer, which mistranslates silently. Asserted so the
        disjointness above cannot be read as "the run withheld everything".
        """
        entry = refused.symbols.get(PKMAP_COUNT_SYMBOL)
        assert entry is not None
        assert entry["address"] == donor_addresses[PKMAP_COUNT_SYMBOL]

    def test_the_profile_refuses_at_pakunodas_own_boundary(self, refused: Run) -> None:
        """An anchor-less profile is not loadable, and says which gate refused.

        `pipeline.VOL3_LOAD_GATE_CONTRACTS` makes the stacker a hard load gate,
        so this is the boundary at which the withheld anchors become visible --
        `cli.extract` turns exactly this into exit 3.
        """
        loadability = refused.result.loadability
        assert loadability is not None
        assert loadability.loadable is False
        assert STACKER_GATE in loadability.reason

    def test_the_provenance_stamp_is_severed(self, refused: Run) -> None:
        """No ``kaslr_shift`` in the producer block.

        The witnesses measured `RELOCATION` and no address in this profile was
        proved at it, so stamping the number would label a homogeneously
        runtime-frame table with a relocation a consumer subtracts a second
        time. The number is not lost: it survives on the refusal record.
        """
        assert KASLR_PROVENANCE_KEY not in refused.pakunoda_provenance


class TestTheControlWithTheBaseReadIntact:
    """The same image, the same donor, no injection -- so adoption happens."""

    def test_the_base_read_answered(self, control: Run) -> None:
        """The de-shift measured `RELOCATION` and left the live half in link frame."""
        metadata = control.result.metadata
        assert metadata.get(KALLSYMS_KASLR_SHIFT_KEY) == RELOCATION
        assert metadata.get(KASLR_SHIFT_KEY) == RELOCATION

    def test_the_five_all_sit_at_the_donors_link_addresses(
        self, control: Run, donor_addresses: dict[str, int]
    ) -> None:
        """Every one of the five, at the address the donor states for it.

        This is what makes the hazard run's withholding a finding rather than
        an artifact of a run that failed for some unrelated reason.

        **Only four of the five are *adopted*, measured on this image.**
        ``swapper_pg_dir`` is published by this kernel's own kallsyms table
        despite ``CONFIG_KALLSYMS_ALL=n``, so it is never a gap and the
        derivation's refusal names four rather than five. It lands on the
        donor's link address anyway, because a successful de-shift puts the
        live half in that same frame -- which is the whole point of the gate.
        The assertion is therefore over the emitted table and deliberately not
        over who supplied each entry.
        """
        for name in DERIVABLE_DATA_SYMBOLS:
            entry = control.symbols.get(name)
            assert entry is not None, name
            assert entry["address"] == donor_addresses[name], name

    def test_nothing_was_refused_on_frame_grounds(self, control: Run) -> None:
        """The gate is open here, so no refusal may cite the frame."""
        assert [
            text for text in control.refusals if FRAME_REFUSAL_PHRASE in text
        ] == []

    def test_the_profile_is_loadable(self, control: Run) -> None:
        """Volatility's two pre-plugin gates are satisfied."""
        loadability = control.result.loadability
        assert loadability is not None
        assert loadability.loadable is True, loadability.reason

    def test_the_provenance_stamp_carries_the_displacement(self, control: Run) -> None:
        """The slide is stamped exactly where the hazard run leaves it absent."""
        assert (
            control.pakunoda_provenance.get(KASLR_PROVENANCE_KEY)
            == f"{RELOCATION:#x}"
        )
