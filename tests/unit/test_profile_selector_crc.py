"""The CRC-certified donor tier in `profile_selector`.

Pins the tier table and attempt order, `select_crc_certified`'s ranking and
exclusion rules, the ladder's behaviour with and without anchor CRCs, the
anchor-dependent `flavour_certain`, the `kcrctab_anchors` reader, the
compiler sniff, per-struct provenance stamping with its caps, and the two
seams `no_btf_fallback` grew (anchors in, provenance and warning out).

The CRC index is built in-test as `CrcDonorRow` lists and handed to
`select_crc_certified` directly; the ladder tests write a real catalogue
through `crc_index_document` + `write_crc_index` and rebind
`BUNDLED_CRC_INDEX_PATH`, clearing the `lru_cache` on both sides.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

import pakunoda.donor_crc_index as _dci
import pakunoda.profile_selector as _ps
from pakunoda.config import PakunodaConfig
from pakunoda.donor_crc_index import (
    ANCHOR_STRUCTS,
    CERTIFIABLE_STRUCTS,
    CrcDonorRow,
    LayoutDigest,
    StructCertificate,
    clear_crc_index_cache,
    crc_index_document,
    write_crc_index,
)
from pakunoda.profile_selector import (
    FLAVOUR_CERTAIN_TIERS,
    KABI_DISTROS,
    SELECTION_TIER_CLOSEST_VERSION,
    SELECTION_TIER_CRC_CERTIFIED,
    SELECTION_TIER_EXACT_BANNER,
    SELECTION_TIER_EXACT_RELEASE,
    SELECTION_TIER_NEAREST_BUILD,
    SELECTION_TIER_UNKNOWN,
    TYPE_PROVENANCE_KEY,
    TYPE_TIER_CRC_EMPIRICAL,
    TYPE_TIER_CRC_EXPANSION,
    TYPE_TIER_VERSION_MATCHED,
    CrcSelection,
    compiler_from_banner,
    distro_from_banner,
    flavour_certain,
    kcrctab_anchors,
    no_btf_fallback,
    no_kallsyms,
    select_crc_certified,
    select_profile_from_manifest,
    stamp_type_provenance,
)
from pakunoda.recovery.kcrctab import KcrctabFacts
from tests.conftest import manifest_row
from tests.conftest import probeable_arch as _probeable_arch
from tests.conftest import probeable_dump as _probeable_dump
from tests.conftest import probeable_task_struct as _donor_types
from tests.unit.test_pipeline_profile_selection import (
    _mock_manifest,
    _profile,
    _StubResult,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping, Sequence
    from pathlib import Path

DUMP_VERSION = "5.15.0-173-generic"
DUMP_ARCH = "x86_64"

GCC_BANNER = (
    b"Linux version 5.15.0-173-generic (buildd@lcy02) (gcc (Ubuntu 11.4.0-1ubuntu1) "
    b"11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #182-Ubuntu SMP\n\x00"
)
CLANG_BANNER = (
    "Linux version 5.15.0-173-generic (buildd@lcy02) (Ubuntu clang version 14.0.0-1ubuntu1) "
    "#182-Ubuntu SMP"
)

_DIGEST = LayoutDigest(offsets="0123456789ab", size=64)


# --------------------------------------------------------------------------- builders
def _layouts_for(anchors: Iterable[str]) -> dict[str, LayoutDigest]:
    """A layout digest for every struct the given anchors can certify."""
    return {struct: _DIGEST for anchor in anchors for struct, _label in ANCHOR_STRUCTS[anchor]}


def _crc_row(
    filename: str,
    kernel_version: str = DUMP_VERSION,
    anchors: Mapping[str, int] | None = None,
    *,
    arch: str = DUMP_ARCH,
    distro: str = "Ubuntu",
    compiler: str | None = None,
    isf_path: str | None = None,
) -> CrcDonorRow:
    """One index row whose layouts cover exactly what its anchors certify."""
    anchor_map = dict(anchors if anchors is not None else {"init_task": 0x1111})
    return CrcDonorRow(
        arch=arch,
        distro=distro,
        kernel_version=kernel_version,
        filename=filename,
        isf_path=isf_path,
        compiler=compiler,
        anchors=anchor_map,
        layouts=_layouts_for(anchor_map),
    )


def _certificate(struct: str, *, size_uncertain: bool = False) -> StructCertificate:
    return StructCertificate(
        struct=struct,
        anchor="init_task",
        crc=0x1111,
        label="direct",
        size_uncertain=size_uncertain,
    )


def _selection(
    row: CrcDonorRow,
    *,
    full_match: bool = True,
    profile: dict[str, Any] | None = None,
    certified: Mapping[str, StructCertificate] | None = None,
) -> CrcSelection:
    """A hand-built `CrcSelection`, for the consumers that only read it."""
    certified = certified if certified is not None else {"task_struct": _certificate("task_struct")}
    return CrcSelection(
        row=row,
        profile=profile if profile is not None else row.as_profile(),
        matched_anchors=frozenset(row.anchors),
        certified_structs=certified,
        uncertified_structs=CERTIFIABLE_STRUCTS - frozenset(certified),
        full_match=full_match,
    )


@contextmanager
def _crc_catalogue(tmp_path: Path, rows: Sequence[CrcDonorRow]) -> Iterator[Path]:
    """Point the bundled CRC index at a catalogue of *rows* for one block.

    Written through the real `crc_index_document` + `write_crc_index` so the
    envelope and gzip framing are the ones `_load_crc_index` parses, and the
    `lru_cache` is cleared on the way in and out so no parse leaks between
    tests -- the same two traps `tests.conftest.donor_catalogue` documents.
    """
    path = tmp_path / "donor_crc_index.json.gz"
    write_crc_index(path, crc_index_document(list(rows)))
    with patch.object(_dci, "BUNDLED_CRC_INDEX_PATH", path):
        clear_crc_index_cache()
        yield path
    clear_crc_index_cache()


def _with_manifest(tmp_path: Path, profiles: list[dict[str, Any]]) -> Any:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(_mock_manifest(profiles)))
    return patch.object(_ps, "PROFILE_MANIFEST_PATH", manifest_path)


@pytest.fixture(autouse=True)
def crc_index_cache_cleared() -> Iterator[None]:
    """Never serve a CRC catalogue parsed by another test, in either direction."""
    clear_crc_index_cache()
    yield
    clear_crc_index_cache()


# --------------------------------------------------------------------------- 1. tier table
class TestTierTable:
    def test_crc_tier_sits_between_exact_release_and_nearest_build(self) -> None:
        """The certainty ranking: a CRC proves layouts, not build identity."""
        assert SELECTION_TIER_CRC_CERTIFIED == "crc_certified"
        names = [name for name, _select in _ps._SELECTION_TIERS]
        at = names.index(SELECTION_TIER_CRC_CERTIFIED)
        assert names[at - 1] == SELECTION_TIER_EXACT_RELEASE
        assert names[at + 1] == SELECTION_TIER_NEAREST_BUILD

    def test_attempt_order_puts_crc_first_when_the_dump_carries_anchors(self) -> None:
        """With anchor CRCs the CRC tier is tried first; the rest keep their order."""
        target = _ps._to_target(DUMP_VERSION, None, kcrctab_anchors={"init_task": 1})
        names = [name for name, _select in _ps._selection_order(target)]
        assert names == [
            SELECTION_TIER_CRC_CERTIFIED,
            SELECTION_TIER_EXACT_BANNER,
            SELECTION_TIER_EXACT_RELEASE,
            SELECTION_TIER_NEAREST_BUILD,
        ]

    @pytest.mark.parametrize("anchors", [None, {}])
    def test_attempt_order_omits_crc_without_anchors(self, anchors: Any) -> None:
        """Without anchors the ladder is exactly the pre-CRC one."""
        target = _ps._to_target(DUMP_VERSION, None, kcrctab_anchors=anchors)
        names = [name for name, _select in _ps._selection_order(target)]
        assert names == [
            SELECTION_TIER_EXACT_BANNER,
            SELECTION_TIER_EXACT_RELEASE,
            SELECTION_TIER_NEAREST_BUILD,
        ]


# ------------------------------------------------------------ 2. select_crc_certified
class TestSelectCrcCertified:
    def test_init_task_must_match(self) -> None:
        """A donor agreeing on every other anchor but not init_task is no donor."""
        rows = [_crc_row("a.json.xz", anchors={"init_task": 0x1, "mmput": 0x2, "iput": 0x3})]
        target = {"init_task": 0x9, "mmput": 0x2, "iput": 0x3}
        assert select_crc_certified(target, DUMP_ARCH, index=rows) is None

    def test_more_matched_anchors_beat_version_proximity(self) -> None:
        """A 3-anchor donor from another kernel line beats a 1-anchor exact release."""
        rows = [
            _crc_row(
                "far.json.xz", "4.19.0-5-amd64", {"init_task": 0x1, "mmput": 0x2, "iput": 0x3}
            ),
            _crc_row("exact.json.xz", DUMP_VERSION, {"init_task": 0x1}),
        ]
        target = {"init_task": 0x1, "mmput": 0x2, "iput": 0x3}
        selection = select_crc_certified(target, DUMP_ARCH, index=rows, dump_version=DUMP_VERSION)
        assert selection is not None
        assert selection.row.filename == "far.json.xz"
        assert selection.matched_anchors == frozenset({"init_task", "mmput", "iput"})

    def test_equally_certified_donors_rank_by_version_proximity(self) -> None:
        """Among layout-identical donors the dump's own release wins."""
        rows = [
            _crc_row("older.json.xz", "5.15.0-100-generic", {"init_task": 0x1}),
            _crc_row("exact.json.xz", DUMP_VERSION, {"init_task": 0x1}),
        ]
        selection = select_crc_certified(
            {"init_task": 0x1}, DUMP_ARCH, index=rows, dump_version=DUMP_VERSION
        )
        assert selection is not None
        assert selection.row.kernel_version == DUMP_VERSION

    def test_exclude_skips_the_best_donor(self) -> None:
        """An excluded `_donor_key` is passed over for the next-best donor."""
        best = _crc_row("exact.json.xz", DUMP_VERSION, {"init_task": 0x1})
        rows = [_crc_row("older.json.xz", "5.15.0-100-generic", {"init_task": 0x1}), best]
        selection = select_crc_certified(
            {"init_task": 0x1},
            DUMP_ARCH,
            index=rows,
            dump_version=DUMP_VERSION,
            exclude={_ps._donor_key(best.as_profile())},
        )
        assert selection is not None
        assert selection.row.filename == "older.json.xz"

    def test_a_named_candidate_is_resolved_to_that_entry(self) -> None:
        """The ladder's own entry is returned by identity, keeping its banner."""
        row = _crc_row("donor.json.xz")
        profile = manifest_row(DUMP_VERSION, filename="donor.json.xz")
        candidate = _ps._to_candidate(profile)
        selection = select_crc_certified(
            {"init_task": 0x1111}, DUMP_ARCH, index=[row], candidates=[candidate]
        )
        assert selection is not None
        assert selection.profile is profile

    def test_a_row_naming_no_candidate_is_its_own_profile(self) -> None:
        """Without a matching candidate the row serves as the profile."""
        row = _crc_row("donor.json.xz", isf_path="upstream/Ubuntu/x86_64/donor.json.xz")
        other = _ps._to_candidate(manifest_row(DUMP_VERSION, filename="other.json.xz"))
        selection = select_crc_certified(
            {"init_task": 0x1111}, DUMP_ARCH, index=[row], candidates=[other]
        )
        assert selection is not None
        assert selection.profile == row.as_profile()

    def test_certified_and_uncertified_partition_the_certifiable_structs(self) -> None:
        """Every certifiable struct is in exactly one of the two sets."""
        row = _crc_row("donor.json.xz", anchors={"init_task": 0x1, "mmput": 0x2})
        selection = select_crc_certified({"init_task": 0x1, "mmput": 0x2}, DUMP_ARCH, index=[row])
        assert selection is not None
        certified = frozenset(selection.certified_structs)
        assert certified == {"task_struct", "cred", "nsproxy", "pid_namespace", "mm_struct"}
        assert certified | selection.uncertified_structs == CERTIFIABLE_STRUCTS
        assert not certified & selection.uncertified_structs

    def test_full_match_requires_every_known_target_anchor(self) -> None:
        """full_match is "all anchors the index knows matched"; unknown names do not count."""
        row = _crc_row("donor.json.xz", anchors={"init_task": 0x1, "mmput": 0x2})
        partial = select_crc_certified({"init_task": 0x1, "mmput": 0x9}, DUMP_ARCH, index=[row])
        assert partial is not None and partial.full_match is False
        full = select_crc_certified({"init_task": 0x1, "mmput": 0x2}, DUMP_ARCH, index=[row])
        assert full is not None and full.full_match is True
        unknown = select_crc_certified(
            {"init_task": 0x1, "not_an_anchor": 0x7}, DUMP_ARCH, index=[row]
        )
        assert unknown is not None and unknown.full_match is True

    @pytest.mark.parametrize("dump_arch", ["aarch64", None])
    def test_arch_mismatch_or_unknown_arch_selects_nothing(self, dump_arch: str | None) -> None:
        """Another architecture's rows never serve, and no architecture is not every one."""
        rows = [_crc_row("donor.json.xz", anchors={"init_task": 0x1})]
        assert select_crc_certified({"init_task": 0x1}, dump_arch, index=rows) is None


# --------------------------------------------------------------------------- 3. ladder
class TestLadderWithCrcTier:
    EXACT = manifest_row(DUMP_VERSION)
    CRC_DONOR = manifest_row("5.15.0-100-generic")
    ANCHORS = {"init_task": 0x1111}

    def _rows(self) -> list[CrcDonorRow]:
        return [_crc_row(self.CRC_DONOR["filename"], "5.15.0-100-generic", self.ANCHORS)]

    def test_crc_donor_beats_an_exact_release_without_a_crc_match(self, tmp_path: Path) -> None:
        """With anchors the CRC donor wins, the tier is recorded, and the selection is sunk."""
        tiers: list[str] = []
        crc: list[CrcSelection] = []
        with (
            _crc_catalogue(tmp_path, self._rows()),
            _with_manifest(tmp_path, [self.EXACT, self.CRC_DONOR]),
        ):
            profile = select_profile_from_manifest(
                DUMP_VERSION,
                dump_arch=DUMP_ARCH,
                kcrctab_anchors=self.ANCHORS,
                tier_sink=tiers,
                crc_sink=crc,
            )
        assert profile == self.CRC_DONOR
        assert tiers == [SELECTION_TIER_CRC_CERTIFIED]
        assert len(crc) == 1 and crc[0].row.filename == self.CRC_DONOR["filename"]
        assert crc[0].profile is profile

    def test_without_anchors_the_old_ladder_answers(self, tmp_path: Path) -> None:
        """kcrctab_anchors=None leaves every pre-existing selection unchanged."""
        tiers: list[str] = []
        crc: list[CrcSelection] = []
        with (
            _crc_catalogue(tmp_path, self._rows()),
            _with_manifest(tmp_path, [self.EXACT, self.CRC_DONOR]),
        ):
            profile = select_profile_from_manifest(
                DUMP_VERSION,
                dump_arch=DUMP_ARCH,
                kcrctab_anchors=None,
                tier_sink=tiers,
                crc_sink=crc,
            )
        assert profile == self.EXACT
        assert tiers in ([SELECTION_TIER_EXACT_RELEASE], [SELECTION_TIER_EXACT_BANNER])
        assert crc == []

    def test_anchors_matching_nothing_fall_back_to_the_ladder(self, tmp_path: Path) -> None:
        """Anchors the index has never seen are silent, not fatal."""
        tiers: list[str] = []
        crc: list[CrcSelection] = []
        with (
            _crc_catalogue(tmp_path, self._rows()),
            _with_manifest(tmp_path, [self.EXACT, self.CRC_DONOR]),
        ):
            profile = select_profile_from_manifest(
                DUMP_VERSION,
                dump_arch=DUMP_ARCH,
                kcrctab_anchors={"init_task": 0xBAD},
                tier_sink=tiers,
                crc_sink=crc,
            )
        assert profile == self.EXACT
        assert tiers and tiers[0] != SELECTION_TIER_CRC_CERTIFIED
        assert crc == []

    def test_a_crc_donor_absent_from_the_manifest_is_still_selectable(self, tmp_path: Path) -> None:
        """A row the manifest never listed is used as its own profile."""
        row = _crc_row(
            "Ubuntu_5.15.0-99-generic.json.xz",
            "5.15.0-99-generic",
            self.ANCHORS,
            isf_path="upstream/Ubuntu/x86_64/5.15.0-99-generic.json.xz",
        )
        tiers: list[str] = []
        crc: list[CrcSelection] = []
        with _crc_catalogue(tmp_path, [row]), _with_manifest(tmp_path, [self.EXACT]):
            profile = select_profile_from_manifest(
                DUMP_VERSION,
                dump_arch=DUMP_ARCH,
                kcrctab_anchors=self.ANCHORS,
                tier_sink=tiers,
                crc_sink=crc,
            )
        assert profile == row.as_profile()
        assert profile is not None and profile["isf_path"] == row.isf_path
        assert tiers == [SELECTION_TIER_CRC_CERTIFIED]
        assert len(crc) == 1


# --------------------------------------------------------------------------- 4. flavour_certain
class TestFlavourCertain:
    def test_the_two_top_tiers_settle_the_flavour_unconditionally(self) -> None:
        """exact_banner and exact_release are certain with or without a CRC selection."""
        assert {SELECTION_TIER_EXACT_BANNER, SELECTION_TIER_EXACT_RELEASE} == FLAVOUR_CERTAIN_TIERS
        for tier in FLAVOUR_CERTAIN_TIERS:
            assert flavour_certain(tier) is True
            assert flavour_certain(tier, None) is True

    def test_crc_tier_is_certain_only_on_a_full_match(self) -> None:
        """A partial CRC match proves task_struct and nothing about PTRS_PER_PTE."""
        row = _crc_row("donor.json.xz")
        full = _selection(row, full_match=True)
        assert flavour_certain(SELECTION_TIER_CRC_CERTIFIED, full) is True
        partial = _selection(row, full_match=False)
        assert flavour_certain(SELECTION_TIER_CRC_CERTIFIED, partial) is False
        assert flavour_certain(SELECTION_TIER_CRC_CERTIFIED, None) is False

    @pytest.mark.parametrize(
        "tier",
        [SELECTION_TIER_NEAREST_BUILD, SELECTION_TIER_CLOSEST_VERSION, SELECTION_TIER_UNKNOWN],
    )
    def test_scored_tiers_stay_uncertain_even_with_a_full_match(self, tier: str) -> None:
        """A CRC selection does not rescue a tier that scored proximity."""
        assert flavour_certain(tier) is False
        assert flavour_certain(tier, _selection(_crc_row("d.json.xz"), full_match=True)) is False


# --------------------------------------------------------------------------- 5. kcrctab_anchors
class TestKcrctabAnchors:
    def test_reads_the_anchors_when_modversions_is_on(self) -> None:
        """The carve's record is the one source of the dump's anchor CRCs."""
        anchors = {"init_task": 0x1111, "mmput": 0x2222}
        result = _StubResult(metadata={"kcrctab": {"modversions": True, "anchors": dict(anchors)}})
        assert kcrctab_anchors(result) == anchors

    @pytest.mark.parametrize(
        "metadata",
        [
            {},
            {"kcrctab": {"modversions": False, "anchors": {"init_task": 1}}},
            {"kcrctab": {"modversions": True, "anchors": {}}},
            {"kcrctab": {"modversions": True, "anchors": [("init_task", 1)]}},
            {"kcrctab": {"modversions": True}},
            {"kcrctab": "not a record"},
        ],
        ids=[
            "no-record",
            "modversions-off",
            "empty-anchors",
            "anchors-not-a-dict",
            "no-anchors",
            "record-not-a-dict",
        ],
    )
    def test_returns_none_without_usable_evidence(self, metadata: dict[str, Any]) -> None:
        """An absent or empty table is not evidence; modversions=n is not either."""
        assert kcrctab_anchors(_StubResult(metadata=metadata)) is None

    def test_non_int_values_are_dropped(self) -> None:
        """Only true integers survive; strings, None and bools are not CRCs."""
        record = {
            "modversions": True,
            "anchors": {"init_task": 1, "mmput": "2", "iput": None, "fput": True},
        }
        assert kcrctab_anchors(_StubResult(metadata={"kcrctab": record})) == {"init_task": 1}

    def test_all_values_non_int_is_none(self) -> None:
        """Dropping every value leaves nothing, and nothing reads as None."""
        record = {"modversions": True, "anchors": {"init_task": "0x1"}}
        assert kcrctab_anchors(_StubResult(metadata={"kcrctab": record})) is None


# ------------------------------------------------------------ 6. compiler_from_banner
class TestCompilerFromBanner:
    @pytest.mark.parametrize(
        ("banner", "expected"),
        [
            (GCC_BANNER.decode(), "gcc"),
            (CLANG_BANNER, "clang"),
            (
                "Linux version 4.18.0-553.el8.x86_64 (mockbuild@x) (gcc version 8.5.0 (GCC) ) #1",
                "gcc",
            ),
            (GCC_BANNER, "gcc"),
            (b"Linux version 5.15.0 (x) (Ubuntu clang version 14.0.0)\x00", "clang"),
            (None, None),
            ("", None),
            (b"", None),
            ("Linux version 5.15.0 (buildd@host) #1 SMP", None),
        ],
        ids=[
            "gcc",
            "clang",
            "gcc-paren-only",
            "gcc-bytes",
            "clang-bytes",
            "none",
            "empty-str",
            "empty-bytes",
            "neither",
        ],
    )
    def test_reads_the_compiler_off_the_banner(self, banner: Any, expected: str | None) -> None:
        """clang before gcc; bytes and str alike; nothing from nothing."""
        assert compiler_from_banner(banner) == expected


# ------------------------------------------------------------ 7. stamp_type_provenance
_THREE_STRUCTS: dict[str, Any] = {
    "user_types": {"task_struct": {}, "mm_struct": {}, "list_head": {}}
}


def _donor_profile(**extra: Any) -> dict[str, Any]:
    return {"filename": "donor.json.xz", "kernel_version": DUMP_VERSION, **extra}


class TestStampTypeProvenance:
    def test_certified_struct_carries_anchor_crc_label_and_donor(self) -> None:
        """A certified struct records why; every other struct is version-matched."""
        result = _StubResult(banner_bytes=GCC_BANNER)
        selection = _selection(_crc_row("donor.json.xz"), profile=_donor_profile())
        stamp_type_provenance(result, _THREE_STRUCTS, _donor_profile(), selection)
        provenance = result.metadata[TYPE_PROVENANCE_KEY]
        assert provenance["task_struct"] == {
            "tier": TYPE_TIER_CRC_EXPANSION,
            "anchor": "init_task",
            "crc": 0x1111,
            "label": "direct",
            "donor": "donor.json.xz",
        }
        for struct in ("mm_struct", "list_head"):
            assert provenance[struct] == {
                "tier": TYPE_TIER_VERSION_MATCHED,
                "donor": "donor.json.xz",
            }
        assert set(provenance) == {"task_struct", "mm_struct", "list_head"}

    def test_size_uncertain_appears_only_when_the_certificate_says_so(self) -> None:
        """The kABI size caveat is a flag on the record, absent otherwise."""
        result = _StubResult(banner_bytes=GCC_BANNER)
        certified = {"task_struct": _certificate("task_struct", size_uncertain=True)}
        selection = _selection(_crc_row("donor.json.xz"), certified=certified)
        stamp_type_provenance(result, _THREE_STRUCTS, _donor_profile(), selection)
        assert result.metadata[TYPE_PROVENANCE_KEY]["task_struct"]["size_uncertain"] is True

    @pytest.mark.parametrize(
        "dump_banner",
        [
            b"Linux version 4.18.0-553.el8.x86_64 (mockbuild@x) "
            b"(gcc version 8.5.0 (Red Hat 4.8.5-44) (GCC) ) #1",
            b"Linux version 3.10.0-1160.el7.x86_64 (mockbuild@kbuilder.bsys.centos.org) "
            b"(gcc version 4.8.5 (GCC) ) #1",
            b"Linux version 5.14.21-150500.55-default (geeko@buildhost) "
            b"(gcc (SUSE Linux) 7.5.0, GNU ld) #1",
        ],
        ids=["red-hat", "centos", "suse"],
    )
    def test_kabi_families_cap_at_empirical(self, dump_banner: bytes) -> None:
        """Where the distro freezes CRCs, the implication is observed, not constructed."""
        result = _StubResult(banner_bytes=dump_banner)
        selection = _selection(_crc_row("donor.json.xz"))
        stamp_type_provenance(result, _THREE_STRUCTS, _donor_profile(), selection)
        tiers = result.metadata[TYPE_PROVENANCE_KEY]
        assert tiers["task_struct"]["tier"] == TYPE_TIER_CRC_EMPIRICAL
        assert tiers["mm_struct"]["tier"] == TYPE_TIER_VERSION_MATCHED

    def test_compiler_mismatch_from_donor_banner_caps_at_empirical(self) -> None:
        """A gcc dump against a clang-bannered donor shares the definition, not the layout proof."""
        result = _StubResult(banner_bytes=GCC_BANNER)
        selection = _selection(_crc_row("donor.json.xz"))
        stamp_type_provenance(
            result, _THREE_STRUCTS, _donor_profile(banner=CLANG_BANNER), selection
        )
        tiers = result.metadata[TYPE_PROVENANCE_KEY]
        assert tiers["task_struct"]["tier"] == TYPE_TIER_CRC_EMPIRICAL

    def test_same_compiler_keeps_expansion(self) -> None:
        """gcc against gcc leaves the CRC's construction intact."""
        result = _StubResult(banner_bytes=GCC_BANNER)
        selection = _selection(_crc_row("donor.json.xz", compiler="gcc"))
        stamp_type_provenance(
            result, _THREE_STRUCTS, _donor_profile(banner=GCC_BANNER.decode()), selection
        )
        tiers = result.metadata[TYPE_PROVENANCE_KEY]
        assert tiers["task_struct"]["tier"] == TYPE_TIER_CRC_EXPANSION

    def test_row_compiler_decides_when_the_donor_has_no_banner(self) -> None:
        """A catalogue row without a banner still states its compiler."""
        result = _StubResult(banner_bytes=GCC_BANNER)
        selection = _selection(_crc_row("donor.json.xz", compiler="clang"))
        stamp_type_provenance(result, _THREE_STRUCTS, _donor_profile(), selection)
        tiers = result.metadata[TYPE_PROVENANCE_KEY]
        assert tiers["task_struct"]["tier"] == TYPE_TIER_CRC_EMPIRICAL

    def test_without_a_crc_selection_every_struct_is_version_matched(self) -> None:
        """The version-matched leg still stamps, claiming nothing more than it has."""
        result = _StubResult(banner_bytes=GCC_BANNER)
        stamp_type_provenance(result, _THREE_STRUCTS, _donor_profile(), None)
        provenance = result.metadata[TYPE_PROVENANCE_KEY]
        assert provenance == {
            struct: {"tier": TYPE_TIER_VERSION_MATCHED, "donor": "donor.json.xz"}
            for struct in ("task_struct", "mm_struct", "list_head")
        }


# --------------------------------------------------------------------------- 8. no_btf_fallback
VERSION_MATCHED_WARNING = (
    "No BTF available. Using version-matched profile 'Test_5.4.0-42-generic.json.xz' "
    "(version 5.4.0-42-generic). Struct layouts may differ from the running "
    "kernel if CONFIG options differ."
)


class TestNoBtfFallbackCrcSeams:
    """The donor leg hands anchors in and provenance plus the warning out."""

    PROFILE = _profile("5.4.0-42-generic")

    def _result(self, metadata: dict[str, Any] | None = None) -> _StubResult:
        return _StubResult(
            kernel_version="5.4.0-42-generic",
            banner_bytes=b"Linux version 5.4.0\n\x00",
            scan_results=[],
            metadata=dict(metadata or {}),
        )

    def _run(self, result: _StubResult, select: Any) -> tuple[dict[str, Any] | None, Any]:
        fake_isf = {"symbols": {"linux_banner": {"address": 1}}, "user_types": _donor_types()}
        with (
            patch("pakunoda.profile_selector.find_init_task_blind", return_value=0x100_0000),
            patch(
                "pakunoda.profile_selector.select_profile_from_manifest", **select
            ) as mock_select,
            patch("pakunoda.profile_selector.load_profile_isf", return_value=fake_isf),
            patch(
                "pakunoda.profile_selector.extract_and_deshift_kallsyms",
                return_value=no_kallsyms(),
            ),
        ):
            isf = no_btf_fallback(_probeable_dump(), _probeable_arch(), PakunodaConfig(), result)
        return isf, mock_select

    def test_anchors_from_the_kcrctab_record_reach_the_selector(self) -> None:
        """The carve's anchors and a crc_sink list are passed through unchanged."""
        anchors = {"init_task": 0x1111, "mmput": 0x2222}
        result = self._result({"kcrctab": {"modversions": True, "anchors": dict(anchors)}})
        isf, mock_select = self._run(result, {"return_value": self.PROFILE})
        assert isf is not None
        mock_select.assert_called_once()
        kwargs = mock_select.call_args.kwargs
        assert kwargs["kcrctab_anchors"] == anchors
        assert isinstance(kwargs["crc_sink"], list)

    def test_without_the_record_the_selector_sees_no_anchors(self) -> None:
        """No modversions table means the selector walks the old ladder."""
        isf, mock_select = self._run(self._result(), {"return_value": self.PROFILE})
        assert isf is not None
        assert mock_select.call_args.kwargs["kcrctab_anchors"] is None

    def test_accepted_version_matched_donor_stamps_provenance_and_the_old_warning(self) -> None:
        """Provenance is written, and the version-matched wording is byte-identical."""
        result = self._result()
        isf, _mock_select = self._run(result, {"return_value": self.PROFILE})
        assert isf is not None
        assert TYPE_PROVENANCE_KEY in result.metadata
        assert result.metadata[TYPE_PROVENANCE_KEY]["task_struct"] == {
            "tier": TYPE_TIER_VERSION_MATCHED,
            "donor": self.PROFILE["filename"],
        }
        assert VERSION_MATCHED_WARNING in result.warnings

    def test_a_crc_selection_changes_the_warning(self) -> None:
        """When the CRC tier chose the donor, the operator is told what it certified."""
        profile = dict(self.PROFILE)
        selection = _selection(
            _crc_row(profile["filename"], "5.4.0-42-generic"), profile=profile, full_match=True
        )

        def _select(dump_version: str, **kwargs: Any) -> dict[str, Any]:
            kwargs["tier_sink"].append(SELECTION_TIER_CRC_CERTIFIED)
            kwargs["crc_sink"].append(selection)
            return profile

        result = self._result({"kcrctab": {"modversions": True, "anchors": {"init_task": 0x1111}}})
        isf, _mock_select = self._run(result, {"side_effect": _select})
        assert isf is not None
        assert any(
            w.startswith("No BTF available. Using CRC-certified profile") for w in result.warnings
        )
        assert VERSION_MATCHED_WARNING not in result.warnings
        task = result.metadata[TYPE_PROVENANCE_KEY]["task_struct"]
        assert task["anchor"] == "init_task" and task["crc"] == 0x1111


# ------------------------------------------------------ 9. kcrctab_anchors, typed facts
def _facts(crcs: Mapping[str, int], *, modversions: bool = True) -> KcrctabFacts:
    """The carve's own facts object, as `PipelineResult.kcrctab` carries it."""
    return KcrctabFacts(
        crcs=dict(crcs),
        entry_count=len(crcs),
        layout="abs32",
        bounds_source="kallsyms",
        names_source="ksymtab_carve",
        table_start_phys=0x1000,
        unpaired=0,
        modversions=modversions,
        provenance="__kcrctab carve",
    )


@dataclass
class _TypedResult(_StubResult):
    """`_StubResult` with the typed ``kcrctab`` slot a real `PipelineResult` has."""

    kcrctab: KcrctabFacts | None = None


class TestKcrctabAnchorsFromTypedFacts:
    """The typed facts are read first; the metadata record only without them."""

    def test_reads_the_anchor_subset_off_the_facts(self) -> None:
        facts = _facts({"init_task": 1, "mmput": 2, "jiffies": 3})
        assert kcrctab_anchors(_TypedResult(kcrctab=facts)) == {"init_task": 1, "mmput": 2}

    def test_the_anchors_come_in_catalogue_order(self) -> None:
        anchors = kcrctab_anchors(_TypedResult(kcrctab=_facts({"mmput": 2, "init_task": 1})))
        assert anchors is not None
        assert list(anchors) == ["init_task", "mmput"]

    def test_modversions_off_is_no_evidence(self) -> None:
        assert kcrctab_anchors(_TypedResult(kcrctab=_facts({}, modversions=False))) is None
        off = _facts({"init_task": 1}, modversions=False)
        assert kcrctab_anchors(_TypedResult(kcrctab=off)) is None

    def test_no_anchor_among_the_crcs_is_none(self) -> None:
        assert kcrctab_anchors(_TypedResult(kcrctab=_facts({"jiffies": 3}))) is None

    def test_typed_facts_outrank_the_record(self) -> None:
        record = {"modversions": True, "anchors": {"init_task": 9}}
        result = _TypedResult(kcrctab=_facts({"init_task": 1}), metadata={"kcrctab": record})
        assert kcrctab_anchors(result) == {"init_task": 1}

    def test_without_typed_facts_the_record_is_read(self) -> None:
        record = {"modversions": True, "anchors": {"init_task": 9}}
        assert kcrctab_anchors(_TypedResult(kcrctab=None, metadata={"kcrctab": record})) == {
            "init_task": 9
        }


# ------------------------------------------------------------ 10. _certified_candidate
class TestCertifiedCandidate:
    """The one worker behind the public function and the ladder tier."""

    def _target(self, **overrides: Any) -> Any:
        kwargs: dict[str, Any] = {
            "dump_arch": DUMP_ARCH,
            "kcrctab_anchors": {"init_task": 0x1111},
            **overrides,
        }
        return _ps._to_target(DUMP_VERSION, None, **kwargs)

    def test_the_ladder_candidate_is_carried_not_re_found(self) -> None:
        row = _crc_row("donor.json.xz")
        profile = {"filename": "donor.json.xz", "kernel_version": DUMP_VERSION, "arch": DUMP_ARCH}
        ladder = [_ps._to_candidate(profile)]

        chosen = _ps._certified_candidate(self._target(), ladder, [row])

        assert chosen is not None
        assert chosen.profile is profile
        assert chosen.crc_selection is not None
        assert chosen.crc_selection.profile is profile
        assert chosen.crc_selection.row is row

    def test_a_row_naming_no_ladder_candidate_becomes_its_own(self) -> None:
        row = _crc_row("elsewhere.json.xz")

        chosen = _ps._certified_candidate(self._target(), [], [row])

        assert chosen is not None
        assert chosen.profile == row.as_profile()
        assert chosen.crc_selection is not None
        assert chosen.crc_selection.full_match is True

    def test_the_tier_and_the_public_function_agree(self) -> None:
        row = _crc_row("donor.json.xz")
        target = self._target()

        via_tier = _ps._certified_candidate(target, [], [row])
        via_public = select_crc_certified(
            {"init_task": 0x1111}, DUMP_ARCH, index=[row], dump_version=DUMP_VERSION
        )

        assert via_tier is not None
        assert via_tier.crc_selection == via_public

    def test_an_excluded_donor_and_a_missing_init_task_both_yield_none(self) -> None:
        row = _crc_row("donor.json.xz")
        excluded = self._target(exclude=[_ps._donor_key(row.as_profile())])
        assert _ps._certified_candidate(excluded, [], [row]) is None
        no_init_task = self._target(kcrctab_anchors={"mmput": 0x2})
        assert _ps._certified_candidate(no_init_task, [], [row]) is None


# ------------------------------------------------------------------- 11. _first_hit
class TestFirstHit:
    def test_returns_the_tier_and_the_candidate(self) -> None:
        candidates = [_ps._to_candidate({"filename": "d.json.xz", "kernel_version": DUMP_VERSION})]
        target = _ps._to_target(DUMP_VERSION, None)
        assert _ps._first_hit(candidates, target) == (SELECTION_TIER_EXACT_RELEASE, candidates[0])

    def test_none_when_no_tier_matches(self) -> None:
        candidates = [_ps._to_candidate({"filename": "d.json.xz", "kernel_version": DUMP_VERSION})]
        assert _ps._first_hit(candidates, _ps._to_target("6.1.0-1-amd64", None)) is None


# ---------------------------------------------------------------- 12. _flavour_settled
class TestFlavourSettled:
    def test_an_override_wins(self) -> None:
        assert _ps._flavour_settled(SELECTION_TIER_CLOSEST_VERSION, True) is True
        assert _ps._flavour_settled(SELECTION_TIER_EXACT_BANNER, False) is False

    def test_none_reads_the_tier(self) -> None:
        assert _ps._flavour_settled(SELECTION_TIER_EXACT_BANNER, None) is True
        assert _ps._flavour_settled(SELECTION_TIER_CLOSEST_VERSION, None) is False


# ------------------------------------------------------------------- 13. KABI_DISTROS
class TestKabiDistros:
    """The kABI family is a distro classification, not a second needle table."""

    @pytest.mark.parametrize(
        ("banner", "expected"),
        [
            (
                "Linux version 4.18.0-553.el8.x86_64 (mockbuild@x) (gcc version 8.5.0 "
                "(Red Hat 8.5.0-20) (GCC) ) #1",
                "RHEL",
            ),
            (
                "Linux version 6.5.6-300.fc39.x86_64 (mockbuild@x) (gcc (GCC) 13.2.1 "
                "20230918 (Red Hat 13.2.1-3)) #1",
                "RHEL",
            ),
            (
                "Linux version 5.14.21-150500.55-default (geeko@buildhost) "
                "(gcc (SUSE Linux) 7.5.0, GNU ld) #1",
                "SUSE",
            ),
            (
                "Linux version 3.10.0-1160.el7.x86_64 (mockbuild@kbuilder.bsys.centos.org) "
                "(gcc version 4.8.5 20150623 (Red Hat 4.8.5-44) (GCC) ) #1",
                "CentOS",
            ),
            (
                "Linux version 5.14.0-362.el9.x86_64 (mockbuild@rocky-build) "
                "(gcc (GCC) 11.4.1 20230605 (Red Hat 11.4.1-2)) #1",
                "RockyLinux",
            ),
        ],
        ids=["rhel", "fedora-gcc-string", "suse", "centos-over-red-hat", "rocky-over-red-hat"],
    )
    def test_the_kabi_rows_come_after_every_rebuilds_own_needle(
        self, banner: str, expected: str
    ) -> None:
        assert distro_from_banner(banner) == expected

    def test_kabi_distros_are_the_frozen_families(self) -> None:
        assert {"RHEL", "CentOS", "RockyLinux", "AlmaLinux", "SUSE"} == KABI_DISTROS
        assert distro_from_banner(GCC_BANNER) not in KABI_DISTROS

    def test_the_cap_reads_the_family_off_the_distro(self) -> None:
        rhel = "Linux version 4.18.0-553.el8.x86_64 (x@y) (gcc version 8.5.0 (Red Hat 8.5.0-20)) #1"
        assert _ps._crc_tier_cap(rhel, None, "gcc") == TYPE_TIER_CRC_EMPIRICAL
        assert _ps._crc_tier_cap(GCC_BANNER, None, "gcc") == TYPE_TIER_CRC_EXPANSION
