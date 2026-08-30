"""Tests for the Vol3-required-symbol gate (`unsatisfied_required_symbols`).

The function under test folds `SYMBOL_ALTERNATIVE_GROUPS` into the plain
"is this name present" check: a name absent from `present` is only reported
if no *complete* alternative answer in its group is fully present. Three
groups exist today -- the x86_64 top-level page table pair (`init_top_pgt` /
`init_level4_pgt`, split by the 4.13 boundary), where each answer is a single
name; the printk ring-buffer group (`prb` vs. the legacy
`log_first_idx`/`log_next_idx`/`clear_idx` trio, split by the 3.11 boundary),
where the two answers are different sizes; and the vmalloc group
(`vmap_area_list` vs. the `vmap_nodes`/`nr_vmap_nodes` pair, split by the 6.9
boundary), which has the printk group's asymmetric shape -- and the tests
below exercise both directions of each pair/group rather than trusting a
single direction, since a one-directional membership bug would still pass a
one-sided test.

The function also folds in `SYMBOL_RELEASE_RANGES`, which answers the same
kind of question from the other end: not "did some other name stand in for
this one" but "does the kernel this dump came from have this symbol at all".
`TestSymbolReleaseRanges` covers that half, including the fail-closed
behaviour on a release that cannot be parsed.

R33 (`TestPartialAnswerNeverSubstitutes`) pins the bug this file exists to
catch: an earlier shape modelled the printk group as one flat set of four
interchangeable names, so any single name among `log_first_idx`,
`log_next_idx`, `clear_idx`, `prb` was treated as excusing the other three.
That is correct only for `prb` standing in for the whole trio; a partial
trio (say two of the three legacy names, with `prb` absent) is not a
complete answer and must not excuse the missing name(s).

`swapper_pg_dir` gets its own dedicated class (`TestSwapperPgDirIsNeverSubstituted`)
because it is the one symbol the source comment calls out by name as
deliberately excluded from any group: an earlier version of this code folded
it into the DTB group and silently dropped it from the unsatisfied list,
which would have starved the page-table walker that depends on
`swapper_pg_dir` specifically while still reporting the gate as satisfied via
`init_top_pgt`. That regression is exactly what this test must catch if it
reappears.
"""

from __future__ import annotations

import base64
import json

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.constants import (
    BANNER_CONSTANT_DATA_SUFFIX,
    SYMBOL_ALTERNATIVE_GROUPS,
    SYMBOL_RELEASE_RANGES,
    VOL3_REQUIRED_SYMBOLS,
    encode_banner_constant_data,
    group_deficit,
    unsatisfied_required_symbols,
)

#: Every required symbol present, used as a base for "all but N" fixtures so
#: each test isolates the one substitution claim it exists to prove.
_ALL_PRESENT = frozenset(VOL3_REQUIRED_SYMBOLS)

_PGT_GROUP = frozenset({"init_top_pgt", "init_level4_pgt"})
_PRB_GROUP = frozenset({"prb", "log_first_idx", "log_next_idx", "clear_idx"})


class TestGroupSubstitutionSatisfiesRequirement:
    """A present alternative closes the gate for every other member of its group."""

    def test_all_alternatives_present_leaves_nothing_unsatisfied(self) -> None:
        """init_top_pgt and prb stand in for their absent group-mates.

        present = every VOL3_REQUIRED_SYMBOLS name except the four
        unobtainable ones (init_level4_pgt, log_first_idx, log_next_idx,
        clear_idx); their substitutes (init_top_pgt, prb) are present. The
        gate must report nothing missing.
        """
        present = _ALL_PRESENT - {
            "init_level4_pgt",
            "log_first_idx",
            "log_next_idx",
            "clear_idx",
        }
        assert unsatisfied_required_symbols(present) == []

    def test_init_top_pgt_satisfies_init_level4_pgt(self) -> None:
        """Only init_top_pgt present -> neither pgt name is reported unsatisfied."""
        result = unsatisfied_required_symbols({"init_top_pgt"})
        for name in _PGT_GROUP:
            assert name not in result

    def test_init_level4_pgt_satisfies_init_top_pgt(self) -> None:
        """Mirror of the above: only init_level4_pgt present, same conclusion.

        A one-directional membership check (e.g. one that only asks whether
        *name*'s alternatives are in present, forgetting the group also
        contains *name* itself) could pass the previous test while failing
        this one, so both directions are checked explicitly.
        """
        result = unsatisfied_required_symbols({"init_level4_pgt"})
        for name in _PGT_GROUP:
            assert name not in result

    def test_prb_satisfies_the_legacy_log_index_trio(self) -> None:
        """Only prb present -> none of the four ring-buffer names are reported."""
        result = unsatisfied_required_symbols({"prb"})
        for name in _PRB_GROUP:
            assert name not in result


class TestGroupSubstitutionIsConditional:
    """Absence of every group member is still reported -- substitution is not free."""

    def test_no_prb_group_member_present_reports_all_four(self) -> None:
        """Empty present has no substitute anywhere, so all four names surface.

        This is the control for the previous class: it proves the gate is
        conditional on group membership actually being satisfied, not that
        the function has become unconditionally lenient about this group.
        """
        result = unsatisfied_required_symbols(frozenset())
        for name in _PRB_GROUP:
            assert name in result


class TestPartialAnswerNeverSubstitutes:
    """R33: alternation is between whole answers, not a flat bag of four names.

    `prb` alone is one complete answer to the printk question; the three
    legacy names together are the other. Any two of the three legacy names is
    neither -- a genuinely incomplete answer -- so it must not excuse the
    third. The old flat-frozenset shape could not tell a partial trio from a
    complete one and would have reported these cases as fully satisfied.
    """

    def test_partial_trio_reports_the_names_still_missing(self) -> None:
        """Only log_first_idx present -> the other three legacy/prb names surface.

        log_next_idx and clear_idx have no complete answer standing in for
        them (the trio itself is incomplete without them, and prb is absent),
        and prb itself has no complete answer either (the trio it could fall
        back on is missing log_next_idx and clear_idx). All three come back,
        named exactly.
        """
        present = _ALL_PRESENT - {"log_next_idx", "clear_idx", "prb"}
        assert unsatisfied_required_symbols(present) == sorted(
            ["log_next_idx", "clear_idx", "prb"]
        )

    def test_log_next_idx_alone_missing_is_reported_even_with_the_rest_present(
        self,
    ) -> None:
        """Every required symbol except log_next_idx and prb.

        log_first_idx and clear_idx are present, but that is not the whole
        trio, and prb is absent too -- so neither complete answer in the
        group is present, and both remaining absentees are genuinely
        unsatisfied. This is the exact measured defect from the bug report:
        the old flat-frozenset code returned `[]` here because any one of
        the four names present satisfied all the others; the fix must report
        both `log_next_idx` (no complete answer covers it) and `prb` (its own
        answer is absent, and the trio it could fall back on is incomplete
        without `log_next_idx`).
        """
        present = _ALL_PRESENT - {"log_next_idx", "prb"}
        assert unsatisfied_required_symbols(present) == sorted(["log_next_idx", "prb"])

    def test_complete_trio_without_prb_satisfies_prb(self) -> None:
        """log_first_idx, log_next_idx, clear_idx all present, prb absent.

        The trio is now a complete alternative answer, so it excuses prb even
        though prb itself never appears in present.
        """
        present = _ALL_PRESENT - {"prb"}
        result = unsatisfied_required_symbols(present)
        assert "prb" not in result


class TestSwapperPgDirIsNeverSubstituted:
    """swapper_pg_dir is a DTB symbol but deliberately not in any alternative group."""

    def test_swapper_pg_dir_not_in_any_alternative_group(self) -> None:
        """Traverse the nested structure rather than checking string membership.

        SYMBOL_ALTERNATIVE_GROUPS is a tuple of groups, and each group is a
        tuple of answers, and each answer is a frozenset of names --
        `"swapper_pg_dir" in group` where `group` is that tuple-of-answers
        checks whether the *string* equals one of the *frozenset* members,
        which is never true regardless of what the frozensets contain. That
        would make this assertion pass vacuously and catch nothing. Checking
        membership in each answer, one level deeper, is what actually
        exercises the invariant.
        """
        for group in SYMBOL_ALTERNATIVE_GROUPS:
            for answer in group:
                assert "swapper_pg_dir" not in answer

    def test_the_traversal_actually_discriminates(self) -> None:
        """Prove the fixed check would catch a real regression.

        If `swapper_pg_dir` were folded into the DTB group as a third
        one-name answer, the shallow `"swapper_pg_dir" not in group` check
        from the old test would still pass (a string is never a frozenset
        member of a tuple), but the corrected per-answer traversal above
        would fail. This test builds that regressed shape inline and shows
        the deeper check catches it.
        """
        regressed_group: tuple[frozenset[str], ...] = (
            frozenset({"init_top_pgt"}),
            frozenset({"init_level4_pgt"}),
            frozenset({"swapper_pg_dir"}),
        )
        assert "swapper_pg_dir" not in regressed_group  # the old, vacuous check
        assert any(
            "swapper_pg_dir" in answer for answer in regressed_group
        )  # the corrected check would flag this

    def test_swapper_pg_dir_absence_is_reported_even_with_dtb_group_satisfied(
        self,
    ) -> None:
        """The load-bearing regression test.

        present = every required symbol except swapper_pg_dir, so
        init_top_pgt is present and satisfies the pgt group -- but
        swapper_pg_dir has no group of its own to fall back on. It must
        still show up as unsatisfied. A bad version of this code that
        folded swapper_pg_dir into the DTB group would let init_top_pgt's
        presence silently satisfy it too, and this assertion would fail.
        """
        present = _ALL_PRESENT - {"swapper_pg_dir"}
        assert unsatisfied_required_symbols(present) == ["swapper_pg_dir"]


class TestEmptyPresentReportsEverything:
    """With nothing present, every required symbol -- and only those -- comes back."""

    def test_required_symbol_count_is_39(self) -> None:
        """Sanity check on the count the other assertions in this class assume.

        Was 37 until `vmap_nodes` and `nr_vmap_nodes` joined the tuple: they
        are the >= 6.9 replacement for `vmap_area_list`, present and already
        emitted on the 6.12.48 x86_64 dump but previously invisible to every
        derivation over this tuple.
        """
        assert len(VOL3_REQUIRED_SYMBOLS) == 39

    def test_returns_every_required_symbol_sorted(self) -> None:
        result = unsatisfied_required_symbols(set())
        assert result == sorted(VOL3_REQUIRED_SYMBOLS)

    def test_return_type_is_a_sorted_list(self) -> None:
        result = unsatisfied_required_symbols(set())
        assert isinstance(result, list)
        assert result == sorted(result)


class TestArchAwareExcusal:
    """R34 part A: `arch` lets a name be excused as architecturally inapplicable.

    `idt_table`, `page_offset_base`, `vmalloc_base`, `vmemmap_base`,
    `init_top_pgt`, and `init_level4_pgt` are x86_64-only globals -- no
    ARM64 kernel links them -- so the arch-blind predicate could never
    return `[]` for a real ARM64 symbol table no matter how complete it was.
    Passing `arch=AArch64Arch()` is what makes that possible, without ever
    deleting the six names from `VOL3_REQUIRED_SYMBOLS` (they are still
    correctly required on x86_64).
    """

    #: An ARM64 kernel does not carry the six x86-only names above, and a
    #: *modern* ARM64 kernel answers the printk-ring-buffer question with
    #: `prb`, not the legacy `log_first_idx`/`log_next_idx`/`clear_idx`
    #: trio -- so an honest "complete ARM64 table" fixture omits both.
    _ARM64_LEGACY_PRINTK_TRIO = frozenset(
        {"log_first_idx", "log_next_idx", "clear_idx"}
    )
    _ARM64_COMPLETE_PRESENT = (
        _ALL_PRESENT
        - AArch64Arch().inapplicable_required_symbols
        - _ARM64_LEGACY_PRINTK_TRIO
    )

    def test_complete_arm64_table_reports_nothing_missing(self) -> None:
        """Every required symbol an ARM64 kernel can actually carry, present.

        This exact case was impossible to express with the arch-blind
        predicate: `init_top_pgt`/`init_level4_pgt` are absent (no ARM64
        kernel has either), so the old function always reported the DTB pair
        even when nothing was actually wrong with the profile.
        """
        result = unsatisfied_required_symbols(
            self._ARM64_COMPLETE_PRESENT, arch=AArch64Arch()
        )
        assert result == []

    def test_swapper_pg_dir_still_required_on_arm64(self) -> None:
        """R31 regression guard: excusing the x86 DTB pair must not excuse this.

        `swapper_pg_dir` is deliberately kept out of every
        `SYMBOL_ALTERNATIVE_GROUPS` answer (see the comment on that tuple)
        and is not in `AArch64Arch().inapplicable_required_symbols` either --
        ARM64 genuinely needs it. Dropping it from an otherwise-complete
        ARM64 table must surface it, and only it.
        """
        present = self._ARM64_COMPLETE_PRESENT - {"swapper_pg_dir"}
        result = unsatisfied_required_symbols(present, arch=AArch64Arch())
        assert result == ["swapper_pg_dir"]

    def test_x86_64_excuses_nothing(self) -> None:
        """X86_64Arch declares no exclusions, so all six names stay required.

        Removing the six x86-only names from an otherwise-complete table and
        passing `arch=X86_64Arch()` must report exactly those six: x86_64
        genuinely has every one of them, so none is inapplicable.
        """
        six_x86_only_names = AArch64Arch().inapplicable_required_symbols
        present = _ALL_PRESENT - six_x86_only_names
        result = unsatisfied_required_symbols(present, arch=X86_64Arch())
        assert result == sorted(six_x86_only_names)

    def test_arch_none_matches_the_two_argument_call_with_no_exclusions(self) -> None:
        """Passing `arch=None` explicitly must equal omitting `arch` entirely.

        Both spellings mean "architecture unknown, excuse nothing", and
        every pre-existing test in this file calls the one-argument form --
        so if this equivalence ever breaks, this is the test that says so
        rather than the whole file silently drifting onto a new default.
        """
        present = _ALL_PRESENT - {"swapper_pg_dir"}
        assert unsatisfied_required_symbols(present) == unsatisfied_required_symbols(
            present, arch=None
        )


class TestGroupDeficit:
    """`group_deficit` names the gap in the answer actually being attempted.

    `group_is_answered` only says yes/no; `unsatisfied_required_symbols`
    only says which top-level names lack an excuse. Neither tells a caller
    *which* names would close a partial answer, which is what a warning
    message needs. A flat `union(group) - present` gets this wrong the
    moment a group's answers are unequal sizes -- exactly the printk
    group's shape -- because it reports gaps in the answer never being
    attempted alongside the one that is. These tests pin that
    `group_deficit` reports only the attempted answer's gaps, never the
    other answer's names.
    """

    _PRB_GROUP = next(
        g for g in SYMBOL_ALTERNATIVE_GROUPS if any("prb" in answer for answer in g)
    )

    def test_partial_legacy_trio_reports_only_the_two_unmet_legacy_names(self) -> None:
        """log_first_idx present -> the deficit is the trio's other two names.

        `prb` must not appear: its presence is not evidence for `prb`, it is
        evidence *against* it -- a kernel carrying any legacy name predates
        the ring buffer.
        """
        result = group_deficit(self._PRB_GROUP, {"log_first_idx"})
        assert result == frozenset({"log_next_idx", "clear_idx"})
        assert "prb" not in result

    def test_prb_alone_reports_no_deficit(self) -> None:
        assert group_deficit(self._PRB_GROUP, {"prb"}) == frozenset()

    def test_complete_legacy_trio_reports_no_deficit(self) -> None:
        present = {"log_first_idx", "log_next_idx", "clear_idx"}
        assert group_deficit(self._PRB_GROUP, present) == frozenset()

    def test_zero_overlap_reports_the_shortest_answer_not_the_union(self) -> None:
        """Nothing from either answer present -> recommend the cheapest one.

        The union of both answers is four names; the correct answer is the
        single-name `prb`, the least expensive way to close the group, not
        every name across both alternatives.
        """
        result = group_deficit(self._PRB_GROUP, frozenset())
        assert result == frozenset({"prb"})


class TestSymbolReleaseRanges:
    """R38: a name outside its upstream release window is not "missing".

    Five names were reported as missing on every modern dump before this: the
    four `*_seq_afinfo` tables (gone in 4.18) and `vmap_area_list` (replaced
    in 6.9 by the per-node `vmap_nodes` array). Both halves of that were
    always-fires warnings, and the `vmap_area_list` half also kept the
    System.map scan gate in `pipeline` from ever short-circuiting, forcing a
    full-dump scan on every >= 6.9 x86_64 run.

    The boundary cases are checked on both sides because the window is
    half-open, ``[introduced, removed)``: a name removed in 6.9 must be
    excused *at* 6.9 and required at 6.8, and its replacement must be
    required *at* 6.9 and excused at 6.8. An off-by-one in either direction
    would pass a one-sided test.
    """

    #: Both vmalloc spellings absent, so neither alternative answer can mask
    #: the release check being tested.
    _NO_VMALLOC_ANSWER = _ALL_PRESENT - {
        "vmap_area_list",
        "vmap_nodes",
        "nr_vmap_nodes",
    }

    #: The four per-protocol seq_file tables folded into the generic
    #: `seq_operations` path in 4.18. Named once because three tests below
    #: subtract exactly this set and then assert on exactly this set.
    _SEQ_AFINFO_QUARTET = frozenset({
        "tcp4_seq_afinfo",
        "tcp6_seq_afinfo",
        "udp4_seq_afinfo",
        "udp6_seq_afinfo",
    })

    def test_vmap_area_list_excused_on_a_6_12_dump(self) -> None:
        """The measured case: 6.12.48 x86_64, where the symbol does not exist."""
        present = _ALL_PRESENT - {"vmap_area_list"}
        result = unsatisfied_required_symbols(
            present, kernel_version="6.12.48+deb13-amd64"
        )
        assert result == []

    def test_vmap_area_list_excused_exactly_at_6_9(self) -> None:
        """The removal release itself is outside the window (half-open)."""
        present = _ALL_PRESENT - {"vmap_area_list"}
        result = unsatisfied_required_symbols(present, kernel_version="6.9.0")
        assert "vmap_area_list" not in result

    def test_vmap_area_list_still_required_at_6_8(self) -> None:
        """One release below the boundary the symbol genuinely exists."""
        result = unsatisfied_required_symbols(
            self._NO_VMALLOC_ANSWER, kernel_version="6.8.0-52-generic"
        )
        assert result == ["vmap_area_list"]

    def test_vmap_nodes_pair_required_on_a_6_12_dump(self) -> None:
        """Both names, not one: the count is what makes the array iterable.

        `vmap_area_list` is excused by the same release check here, so the
        only names left are the two the modern answer needs.
        """
        result = unsatisfied_required_symbols(
            self._NO_VMALLOC_ANSWER, kernel_version="6.12.48"
        )
        assert result == sorted(["vmap_nodes", "nr_vmap_nodes"])

    def test_vmap_nodes_pair_excused_at_6_8(self) -> None:
        """Mirror of the above: 6.8 predates them, so their absence is correct."""
        present = _ALL_PRESENT - {"vmap_nodes", "nr_vmap_nodes"}
        result = unsatisfied_required_symbols(present, kernel_version="6.8.0")
        assert result == []

    def test_seq_afinfo_quartet_excused_at_4_18(self) -> None:
        result = unsatisfied_required_symbols(
            _ALL_PRESENT - self._SEQ_AFINFO_QUARTET, kernel_version="4.18"
        )
        assert result == []

    def test_seq_afinfo_quartet_still_required_at_4_17(self) -> None:
        result = unsatisfied_required_symbols(
            _ALL_PRESENT - self._SEQ_AFINFO_QUARTET, kernel_version="4.17"
        )
        assert result == sorted(self._SEQ_AFINFO_QUARTET)

    def test_an_unparseable_release_excuses_nothing_by_range(self) -> None:
        """Fail closed: `""`, None and a garbage string all behave alike.

        `parse_kernel_version` returns `VERSION_UNAVAILABLE` for all three,
        and the range check compares against that constant *before* any
        ordering comparison -- so every ranged name is reported rather than
        silently excused by a `(0, 0)` release sorting below every boundary.
        """
        for unknown in ("", None, "not-a-version"):
            result = unsatisfied_required_symbols(
                self._NO_VMALLOC_ANSWER, kernel_version=unknown
            )
            assert "vmap_area_list" in result
            assert "vmap_nodes" in result
            assert "nr_vmap_nodes" in result

    def test_seq_afinfo_quartet_reported_when_the_release_is_unknown(self) -> None:
        """The other half of failing closed: over-report, never under-report."""
        result = unsatisfied_required_symbols(
            _ALL_PRESENT - self._SEQ_AFINFO_QUARTET
        )
        assert result == sorted(self._SEQ_AFINFO_QUARTET)

    def test_unknown_release_reports_at_most_one_vmalloc_spelling(self) -> None:
        """Why the alternative group exists even though ranges discriminate.

        With the release unparseable the range check cannot fire at all, so
        without a group BOTH spellings would be reported on every such dump --
        the always-fires trap `SYMBOL_ALTERNATIVE_GROUPS`'s comment argues
        against. A dump that recovered the modern pair must not be told to go
        find `vmap_area_list`, and one that recovered the legacy name must not
        be told to go find a pair its kernel predates.
        """
        modern = _ALL_PRESENT - {"vmap_area_list"}
        assert "vmap_area_list" not in unsatisfied_required_symbols(
            modern, kernel_version="not-a-version"
        )

        legacy = _ALL_PRESENT - {"vmap_nodes", "nr_vmap_nodes"}
        legacy_result = unsatisfied_required_symbols(
            legacy, kernel_version="not-a-version"
        )
        assert "vmap_nodes" not in legacy_result
        assert "nr_vmap_nodes" not in legacy_result

    def test_a_partial_modern_answer_never_substitutes(self) -> None:
        """`vmap_nodes` alone is not an answer: the count is missing.

        Same shape as the printk trio's partial-answer case -- the array
        pointer without `nr_vmap_nodes` cannot be iterated, so it must not
        excuse `vmap_area_list`.
        """
        present = self._NO_VMALLOC_ANSWER | {"vmap_nodes"}
        result = unsatisfied_required_symbols(present)
        assert "vmap_area_list" in result
        assert "nr_vmap_nodes" in result

    def test_kernel_version_none_matches_omitting_the_argument(self) -> None:
        """Both spellings mean "release unknown, excuse nothing".

        Mirrors `test_arch_none_matches_the_two_argument_call_with_no_exclusions`:
        every pre-existing test in this file calls the form without
        `kernel_version`, so if this equivalence breaks, this is the test that
        says so rather than the whole file drifting onto a new default.
        """
        present = self._NO_VMALLOC_ANSWER
        assert unsatisfied_required_symbols(present) == unsatisfied_required_symbols(
            present, kernel_version=None
        )

    def test_every_ranged_name_is_actually_required(self) -> None:
        """A range on a name nothing requires would be excusing nothing.

        The same invariant `test_inapplicable_required_symbols_is_a_subset_of_
        the_required_tuple` pins for the arch exclusions: a misspelling here is
        invisible without it.
        """
        assert set(SYMBOL_RELEASE_RANGES) <= set(VOL3_REQUIRED_SYMBOLS)


class TestEncodeBannerConstantData:
    """T4: the one encoder both ISF emitters route their banner through.

    Volatility's `LinuxIdentifier.get_identifier`
    (``automagic/symbol_cache.py:87-93``) base64-decodes this value and hands
    the result to a `MultiStringScanner` over the image, so the decoded bytes
    have to be a genuine substring of the ``.rodata`` the kernel wrote. That
    makes idempotence a correctness property rather than a nicety: a
    double-suffixed needle matches nothing and reports no error anywhere.
    """

    #: The banner text as the scanner hands it over: no newline and no
    #: terminator, because appending those is the encoder's whole job.
    _BANNER = b"Linux version 6.12.0-1-amd64 (gcc-14)"

    def test_the_decoded_value_is_the_banner_plus_the_rodata_suffix(self) -> None:
        decoded = base64.b64decode(encode_banner_constant_data(self._BANNER))
        assert decoded == self._BANNER + BANNER_CONSTANT_DATA_SUFFIX

    @pytest.mark.parametrize(
        "spelling",
        [
            b"Linux version 6.12.0-1-amd64 (gcc-14)",
            b"Linux version 6.12.0-1-amd64 (gcc-14)\n\x00",
            b"Linux version 6.12.0-1-amd64 (gcc-14)\n\x00\n\x00",
            b"Linux version 6.12.0-1-amd64 (gcc-14)\n",
            b"Linux version 6.12.0-1-amd64 (gcc-14)\x00",
        ],
        ids=["bare", "suffixed", "twice_suffixed", "newline_only", "nul_only"],
    )
    def test_every_input_spelling_yields_the_same_needle(
        self, spelling: bytes
    ) -> None:
        """The suffixed spelling is not hypothetical.

        `profile_selector.stamp_banner_constant_data`'s own test
        (`tests/unit/test_pipeline_profile_selection.py:215`) passes a banner that
        already carries ``\\n\\x00``; an encoder that appended unconditionally
        would turn that into ``...\\n\\x00\\n\\x00``, which is not a substring
        of any `.rodata`.
        """
        assert encode_banner_constant_data(spelling) == encode_banner_constant_data(
            self._BANNER
        )

    def test_encoding_is_idempotent_through_a_decode_round_trip(self) -> None:
        """Re-encoding the value's own decoded bytes must not grow the suffix."""
        once = encode_banner_constant_data(self._BANNER)
        twice = encode_banner_constant_data(base64.b64decode(once))
        assert twice == once

    def test_the_needle_carries_no_repeated_suffix(self) -> None:
        decoded = base64.b64decode(
            encode_banner_constant_data(self._BANNER + BANNER_CONSTANT_DATA_SUFFIX)
        )
        assert BANNER_CONSTANT_DATA_SUFFIX * 2 not in decoded
        assert decoded.count(b"\x00") == 1

    def test_the_value_is_an_ascii_str_the_json_encoder_accepts(self) -> None:
        encoded = encode_banner_constant_data(self._BANNER)
        assert isinstance(encoded, str)
        assert encoded.isascii()
        round_tripped = json.loads(json.dumps({"constant_data": encoded}))
        assert round_tripped["constant_data"] == encoded
