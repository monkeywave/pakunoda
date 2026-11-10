"""Tests for the architecture evidence cascade.

The property every rung must satisfy is *answer correctly or abstain, never
answer wrongly*, and the property the combiner must satisfy is that it never
invents an answer the rungs did not support. Both are asserted here against
constructed claims, because the combiner is pure and needs no dump.

Claims are built with `ArchClaim(...)` directly rather than through a `**kwargs`
helper: this repo runs mypy strict, and a helper that funnels keywords through
`object` would let `arch="x86_64"` or a misspelled `endianess=` type-check
clean and fail only at assert time.
"""

from __future__ import annotations

import pytest

from pakunoda.arch.base import ArchDefinition, Capability, Endianness
from pakunoda.arch.evidence import (
    ArchClaim,
    ArchConflict,
    ArchSupport,
    ArchVerdict,
    ClaimStrength,
    needs_escalation,
    resolve_architecture,
)
from pakunoda.arch.registry import AARCH64, ARM32BE, MIPS32BE, MIPS64BE, X86_32, X86_64


def abstained(rung: str, why: str = "nothing found") -> ArchClaim:
    """A rung that reached no conclusion, with a reason."""
    return ArchClaim(rung=rung, strength=ClaimStrength.WEAK, abstention=why)


def _banner(arch: object, strength: ClaimStrength = ClaimStrength.MODERATE) -> ArchClaim:
    return ArchClaim(rung="banner", strength=strength, arch=arch)  # type: ignore[arg-type]


def _btf_order(endianness: Endianness | None = None, pointer_size: int | None = None) -> ArchClaim:
    """The orientation probe: pins an ABI without naming an architecture."""
    return ArchClaim(
        rung="btf_orientation",
        strength=ClaimStrength.STRONG,
        endianness=endianness,
        pointer_size=pointer_size,
    )


def _pins_abi(
    rung: str, strength: ClaimStrength, endianness: Endianness, pointer_size: int
) -> ArchClaim:
    """A second pinning rung, at a strength and a list position the caller picks.

    `_btf_order` is fixed at STRONG because that is the probe's real strength, so
    ranking pinners against each other needs a partner whose strength varies. The
    four call sites use two levels and no more: WEAK, below the probe, and
    STRONG, equal to it. Nothing above STRONG goes through this helper -- the
    DECISIVE-and-above case is reachable in the real cascade, since the utsname
    rung can pin an ABI at DECISIVE without naming an architecture, but no test
    here exercises it.

    Position varies independently: the WEAK partner is listed *before* the probe
    in one test and *after* it in another. That is what separates "strength
    decided this" from "list order decided this", which is the whole point of the
    class this helper serves.
    """
    return ArchClaim(rung=rung, strength=strength, endianness=endianness, pointer_size=pointer_size)


class TestClaimBasics:
    def test_a_claim_with_an_abstention_does_not_speak(self) -> None:
        assert not abstained("banner").speaks

    def test_a_claim_can_speak_without_naming_an_arch(self) -> None:
        partial = _btf_order(Endianness.LITTLE)
        assert partial.speaks
        assert not partial.names_arch


class TestResolution:
    def test_no_claims_at_all_declines(self) -> None:
        verdict = resolve_architecture([])
        assert not verdict.resolved
        assert verdict.support is ArchSupport.UNKNOWN
        assert verdict.decline_reason is not None

    def test_a_single_naming_claim_wins(self) -> None:
        verdict = resolve_architecture([_banner(X86_64)])
        assert verdict.arch is X86_64
        assert verdict.agreeing == ("banner",)
        assert verdict.conflicts == ()

    def test_higher_strength_beats_lower_and_records_the_dissent(self) -> None:
        """utsname is the kernel's own word; the banner is a heuristic over one.

        This is where the `ClaimStrength` ordering is load-bearing.
        """
        verdict = resolve_architecture(
            [
                _banner(X86_64),
                ArchClaim(
                    rung="utsname",
                    strength=ClaimStrength.DECISIVE,
                    arch=X86_32,
                    machine="i686",
                ),
            ]
        )
        assert verdict.arch is X86_32
        assert verdict.agreeing == ("utsname",)
        assert len(verdict.conflicts) == 1
        assert verdict.conflicts[0].resolved_to == "utsname"
        assert "banner" in verdict.conflicts[0].detail

    def test_equal_strength_disagreement_is_undecidable(self) -> None:
        """Declaration order must never break a genuine tie."""
        verdict = resolve_architecture(
            [
                ArchClaim(rung="utsname", strength=ClaimStrength.DECISIVE, arch=X86_32),
                ArchClaim(rung="elf_header", strength=ClaimStrength.DECISIVE, arch=X86_64),
            ]
        )
        assert not verdict.resolved
        assert verdict.decline_reason is not None
        assert "undecidable" in verdict.decline_reason
        assert verdict.conflicts[0].resolved_to is None

    def test_equal_strength_agreement_is_not_a_tie(self) -> None:
        verdict = resolve_architecture(
            [
                ArchClaim(rung="utsname", strength=ClaimStrength.DECISIVE, arch=AARCH64),
                ArchClaim(rung="elf_header", strength=ClaimStrength.DECISIVE, arch=AARCH64),
            ]
        )
        assert verdict.arch is AARCH64
        assert set(verdict.agreeing) == {"utsname", "elf_header"}

    def test_abstaining_claims_never_win(self) -> None:
        verdict = resolve_architecture(
            [
                abstained("utsname", "no new_utsname record found"),
                _banner(X86_64),
            ]
        )
        assert verdict.arch is X86_64


class TestPartialClaimsFilterRatherThanCompete:
    def test_a_partial_contradicting_the_winner_is_a_conflict(self) -> None:
        """A banner reading x86_64 over big-endian BTF is worth saying aloud.

        Said aloud, but not *published*: the dissent becomes a conflict while
        the ABI the verdict reports stays the resolved architecture's own. A
        verdict answering `x86_64` and `BIG` together would be handing a caller
        a `struct.unpack` prefix for an architecture it did not name.
        """
        verdict = resolve_architecture([_banner(X86_64), _btf_order(Endianness.BIG)])
        assert verdict.arch is X86_64
        assert len(verdict.conflicts) == 1
        assert verdict.endianness is Endianness.LITTLE

    def test_an_agreeing_partial_raises_no_conflict(self) -> None:
        verdict = resolve_architecture([_banner(X86_64), _btf_order(Endianness.LITTLE, 8)])
        assert verdict.conflicts == ()

    def test_partials_alone_decline_but_say_what_they_pinned(self) -> None:
        """(little, 8) does not separate x86_64 from aarch64 -- refuse, but usefully."""
        verdict = resolve_architecture(
            [
                abstained("banner", "no architecture token"),
                _btf_order(Endianness.LITTLE, 8),
            ]
        )
        assert not verdict.resolved
        assert verdict.endianness is Endianness.LITTLE
        assert verdict.pointer_size == 8
        assert verdict.decline_reason is not None
        assert "8-byte pointers" in verdict.decline_reason

    def test_the_established_abi_is_derived_from_the_claims(self) -> None:
        """Derived from whichever state the verdict is in, never a stored summary.

        Two derivations, because the verdict has two states. Unresolved, the ABI
        comes from the rungs that pinned it. Resolved, it comes from the `arch`
        that won -- note the 8 below, which no claim here supplies and only the
        architecture can. That second reading is the one a caller can act on, and
        it is why a resolved verdict is *allowed* to overrule a claim it holds
        (`_self_contradiction` records when it does) rather than being unable to
        contradict one.
        """
        unresolved = resolve_architecture([_btf_order(Endianness.BIG, 4)])
        assert (unresolved.endianness, unresolved.pointer_size) == (Endianness.BIG, 4)

        resolved = resolve_architecture([_banner(MIPS64BE), _btf_order(Endianness.BIG)])
        assert resolved.arch is MIPS64BE
        assert (resolved.endianness, resolved.pointer_size) == (Endianness.BIG, 8)


class TestTheAbiRanksByStrengthNotByListOrder:
    """The `ClaimStrength` bypass: both ABI properties used to return the first
    speaker in list order while the architecture was chosen by `max(strength)`.

    The two keys are anti-correlated in practice. `discovery_wave._resolve_arch_evidence`
    builds the cheap rungs first and appends the escalation rungs after them, so
    on any headerless capture -- every raw and LiME image in the corpus -- the
    weakest speaker sits first and the strongest last. `_self_contradiction`
    does not catch this shape: it checks the winner against itself, and here the
    winner is consistent while a *different*, weaker rung supplies the answer.
    """

    def test_a_resolved_verdict_publishes_its_own_architectures_abi(self) -> None:
        """The measured reproduction: `arm32be` resolved while `little`/`8` was
        published from the weaker rung listed before it."""
        verdict = resolve_architecture(
            [
                _btf_order(Endianness.LITTLE, 8),
                ArchClaim(
                    rung="utsname",
                    strength=ClaimStrength.DECISIVE,
                    arch=ARM32BE,
                    machine="armv7b",
                ),
            ]
        )
        assert verdict.arch is ARM32BE
        assert (verdict.endianness, verdict.pointer_size) == (Endianness.BIG, 4)
        assert len(verdict.conflicts) == 1

    def test_an_unresolved_abi_takes_the_strongest_speaker_not_the_first(self) -> None:
        """Nothing named an architecture, so the winner cannot supply the ABI --
        and the tie-break must still be strength rather than position."""
        verdict = resolve_architecture(
            [
                _pins_abi("weak_guess", ClaimStrength.WEAK, Endianness.LITTLE, 4),
                _btf_order(Endianness.BIG, 8),
            ]
        )
        assert not verdict.resolved
        assert (verdict.endianness, verdict.pointer_size) == (Endianness.BIG, 8)

    def test_an_unresolved_abi_abstains_on_a_disagreeing_tie(self) -> None:
        """Equal strength, opposite answers: report neither, exactly as
        `_tie_conflict` refuses to name an architecture on the same shape."""
        verdict = resolve_architecture(
            [
                _btf_order(Endianness.LITTLE, 8),
                _pins_abi("token_index", ClaimStrength.STRONG, Endianness.BIG, 4),
            ]
        )
        assert not verdict.resolved
        assert (verdict.endianness, verdict.pointer_size) == (None, None)
        assert verdict.decline_reason is not None
        assert "established" not in verdict.decline_reason

    def test_equal_strength_speakers_that_agree_still_publish(self) -> None:
        """Abstention is for disagreement only; two rungs saying the same thing
        are one fact, not an undecidable one."""
        verdict = resolve_architecture(
            [
                _btf_order(Endianness.BIG, 4),
                _pins_abi("token_index", ClaimStrength.STRONG, Endianness.BIG, 4),
            ]
        )
        assert not verdict.resolved
        assert (verdict.endianness, verdict.pointer_size) == (Endianness.BIG, 4)

    def test_a_weaker_disagreement_never_unseats_the_strongest(self) -> None:
        """Only the top rung votes; a WEAK dissent below it neither wins nor
        turns the reading into an abstention."""
        verdict = resolve_architecture(
            [
                _btf_order(Endianness.BIG, 4),
                _pins_abi("weak_guess", ClaimStrength.WEAK, Endianness.LITTLE, 8),
            ]
        )
        assert not verdict.resolved
        assert (verdict.endianness, verdict.pointer_size) == (Endianness.BIG, 4)


class TestDeclineNamesWhatItCan:
    def test_a_recognised_but_unimplemented_port_is_named(self) -> None:
        verdict = resolve_architecture(
            [
                ArchClaim(
                    rung="utsname",
                    strength=ClaimStrength.DECISIVE,
                    support=ArchSupport.UNIMPLEMENTED,
                    machine="riscv64",
                )
            ]
        )
        assert not verdict.resolved
        assert verdict.support is ArchSupport.UNIMPLEMENTED
        assert verdict.machine == "riscv64"
        assert verdict.decline_reason is not None
        assert "riscv64" in verdict.decline_reason

    def test_an_unidentifiable_image_quotes_each_rung_abstention(self) -> None:
        verdict = resolve_architecture(
            [
                abstained("banner", "no Linux banner present"),
                abstained("utsname", "no new_utsname record found"),
            ]
        )
        assert verdict.support is ArchSupport.UNKNOWN
        assert verdict.decline_reason is not None
        assert "no Linux banner present" in verdict.decline_reason
        assert "no new_utsname record found" in verdict.decline_reason


class TestCaveats:
    def test_a_partial_architecture_reports_its_gaps(self) -> None:
        """`ArchSupport.PARTIAL` promises a caveat naming each missing capability.

        `ARM32BE` is the exemplar, and it is the *third* architecture to hold
        the role. `X86_32` had it until x86-32 closed its last gap by declaring
        a measured `linear_map_va_range` and a `kernel_image_va_range`, and
        before that the caveat asserted here was the page-table walk, closed
        when x86-32 grew a verified `paging_format`. Each time the fix was a new
        exemplar rather than a looser assertion, because a test that only
        checked "some caveat exists" would have stopped guarding the property:
        that a PARTIAL verdict names *every* gap the architecture has.

        So all three of ARM32BE's gaps are named individually. It declares six
        members and models no paging, no linear-map window and no link-time
        linear-map base, which is exactly the state x86-32 was in before the
        work that closed it.
        """
        verdict = resolve_architecture(
            [
                ArchClaim(
                    rung="utsname",
                    strength=ClaimStrength.DECISIVE,
                    arch=ARM32BE,
                    support=ArchSupport.PARTIAL,
                )
            ]
        )
        assert verdict.arch is ARM32BE
        assert verdict.support is ArchSupport.PARTIAL
        assert any("linear-map window" in c for c in verdict.caveats)
        assert any("page-table walk" in c for c in verdict.caveats)
        assert any("link-time linear-map base" in c for c in verdict.caveats)
        assert len(verdict.caveats) == 3

    def test_a_complete_architecture_reports_none(self) -> None:
        verdict = resolve_architecture([_banner(X86_64)])
        assert verdict.caveats == ()

    def test_warnings_carry_conflicts_then_caveats(self) -> None:
        verdict = ArchVerdict(
            arch=X86_32,
            support=ArchSupport.PARTIAL,
            conflicts=(ArchConflict(left="a", right="b", detail="they disagree"),),
            caveats=("no page-table walk",),
        )
        assert verdict.warnings() == ["they disagree", "no page-table walk"]


class TestEscalation:
    def test_an_explicit_arch_never_escalates(self) -> None:
        verdict = resolve_architecture(
            [ArchClaim(rung="explicit", strength=ClaimStrength.EXPLICIT, arch=ARM32BE)]
        )
        assert verdict.arch is ARM32BE
        assert not needs_escalation(verdict)

    def test_silence_escalates(self) -> None:
        assert needs_escalation(resolve_architecture([abstained("banner")]))

    def test_partials_without_an_arch_escalate(self) -> None:
        """The Arch Linux / openSUSE case: a banner with no architecture token."""
        verdict = resolve_architecture(
            [
                abstained("banner", "no architecture token"),
                _btf_order(Endianness.LITTLE),
            ]
        )
        assert needs_escalation(verdict)

    def test_a_contradiction_escalates_even_though_it_resolved(self) -> None:
        verdict = resolve_architecture([_banner(X86_64), _btf_order(Endianness.BIG)])
        assert verdict.resolved
        assert needs_escalation(verdict)

    def test_a_weak_only_answer_escalates(self) -> None:
        """This is the case laziness would otherwise get exactly backwards.

        The banner's unanchored rules fire on a build host, so an architecture
        named only by one of them is precisely when the expensive rung is
        worth its seconds -- not when it may be skipped.
        """
        verdict = resolve_architecture([_banner(X86_64, ClaimStrength.WEAK)])
        assert verdict.resolved
        assert needs_escalation(verdict)

    def test_an_anchored_answer_stops_the_cascade(self) -> None:
        assert not needs_escalation(resolve_architecture([_banner(X86_64)]))


@pytest.mark.parametrize(
    ("arch", "endian", "width"),
    [
        (X86_64, Endianness.LITTLE, 8),
        (X86_32, Endianness.LITTLE, 4),
        (MIPS64BE, Endianness.BIG, 8),
        (MIPS32BE, Endianness.BIG, 4),
    ],
)
def test_a_winner_is_never_contradicted_by_its_own_abi(
    arch: object, endian: Endianness, width: int
) -> None:
    """A partial that agrees with the winner must not read as a conflict.

    The four rows are the four distinct `(byte order, pointer width)` pairs
    `_contradicts` can see -- which the 25-image corpus cannot cover, because
    every corpus image is little-endian.
    """
    verdict = resolve_architecture(
        [
            ArchClaim(rung="utsname", strength=ClaimStrength.DECISIVE, arch=arch),  # type: ignore[arg-type]
            _btf_order(endian, width),
        ]
    )
    assert verdict.arch is arch
    assert verdict.conflicts == ()


def test_capability_identifiers_are_exposed_not_only_prose() -> None:
    """So a caller can test for one particular gap and deduplicate it.

    Named on `ARM32BE`, which still declares all three. `X86_32` held the role
    while it had a gap to name -- first the page-table walk, then the
    linear-map window -- and now has none, so the assertion moved to an
    architecture that does rather than being softened into "any gap at all".
    Both architectures that answer everything are pinned to the empty set here,
    which is what makes this test fail rather than pass vacuously if a
    capability probe starts declining.
    """
    gaps = ARM32BE.capability_gaps()
    assert Capability.LINEAR_MAP_WINDOW in gaps
    assert Capability.PAGE_TABLE_WALK in gaps
    assert Capability.LINEAR_MAP_BASE in gaps
    assert X86_64.capability_gaps() == frozenset()
    assert X86_32.capability_gaps() == frozenset()


class TestAnAbstainingRungNeverSilencesEscalation:
    """`ArchClaim` allows `arch` and `abstention` together, so the escalation
    guards must read only the rungs that actually spoke. A rung that *failed*
    suppressing the expensive tier is the precise inversion of the policy."""

    def test_a_failed_rung_carrying_an_arch_does_not_suppress_escalation(
        self,
    ) -> None:
        ghost = ArchClaim(
            rung="utsname",
            strength=ClaimStrength.DECISIVE,
            arch=X86_64,
            abstention="checksum mismatch on the new_utsname record",
        )
        verdict = resolve_architecture([ghost, _banner(X86_64, ClaimStrength.WEAK)])
        assert needs_escalation(verdict)

    def test_an_abstaining_explicit_rung_does_not_disable_the_tier(self) -> None:
        """`_abstains` keeps its rung's strength, so this shape is natural."""
        verdict = resolve_architecture(
            [
                ArchClaim(
                    rung="explicit",
                    strength=ClaimStrength.EXPLICIT,
                    abstention="the operator passed no --arch",
                ),
                abstained("utsname", "no new_utsname record found"),
            ]
        )
        assert not verdict.resolved
        assert needs_escalation(verdict)


class TestTheWinnerIsCheckedAgainstItself:
    def test_a_rung_that_contradicts_its_own_arch_is_recorded(self) -> None:
        """Naming x86_64 while pinning big-endian states two incompatible
        things. The verdict resolves x86_64 and reports LITTLE with it, so the
        measured BIG is discarded -- and this conflict is then the only record
        that it was ever read, which is why dropping it silently is not an
        option and why it escalates."""
        verdict = resolve_architecture(
            [
                ArchClaim(
                    rung="utsname",
                    strength=ClaimStrength.DECISIVE,
                    arch=X86_64,
                    endianness=Endianness.BIG,
                )
            ]
        )
        assert verdict.endianness is Endianness.LITTLE
        assert verdict.conflicts
        assert "contradicts itself" in verdict.conflicts[0].detail
        assert needs_escalation(verdict)

    def test_a_contradicting_pointer_width_is_caught_too(self) -> None:
        verdict = resolve_architecture(
            [ArchClaim("uts", ClaimStrength.DECISIVE, arch=X86_64, pointer_size=4)]
        )
        assert verdict.conflicts

    def test_a_partial_contradicting_on_width_alone_is_a_conflict(self) -> None:
        """The pointer-width branch of `_contradicts`, which the agreeing-only
        cases above cannot reach."""
        verdict = resolve_architecture(
            [
                ArchClaim("uts", ClaimStrength.DECISIVE, arch=X86_64),
                ArchClaim("ptr_probe", ClaimStrength.STRONG, pointer_size=4),
            ]
        )
        assert verdict.arch is X86_64
        assert len(verdict.conflicts) == 1


class TestTwoRungsSharingAName:
    def test_they_can_still_conflict(self) -> None:
        """Two disagreeing `new_utsname` records is exactly the signal worth
        surfacing, and filtering conflicts by rung *name* hid it."""
        verdict = resolve_architecture(
            [
                ArchClaim("utsname", ClaimStrength.DECISIVE, arch=X86_64),
                ArchClaim("utsname", ClaimStrength.STRONG, arch=AARCH64),
            ]
        )
        assert verdict.arch is X86_64
        assert verdict.conflicts
        assert needs_escalation(verdict)


class TestSupportIsDerivedNotTrusted:
    def test_a_rung_that_forgot_to_set_support_still_gets_a_correct_verdict(
        self,
    ) -> None:
        """`support` defaults to UNKNOWN; a resolved verdict must never carry it."""
        verdict = resolve_architecture([ArchClaim("uts", ClaimStrength.DECISIVE, arch=X86_64)])
        assert verdict.resolved
        assert verdict.support is ArchSupport.COMPLETE

    def test_a_rung_claiming_the_wrong_support_is_overridden(self) -> None:
        """A rung's COMPLETE cannot survive an architecture that has gaps.

        Asserted on `ARM32BE` rather than `X86_32`: x86-32 now answers every
        capability, so a COMPLETE claim about it is *correct* and would leave
        this test passing without exercising the override at all.
        """
        verdict = resolve_architecture(
            [ArchClaim("uts", ClaimStrength.DECISIVE, ArchSupport.COMPLETE, arch=ARM32BE)]
        )
        assert verdict.support is ArchSupport.PARTIAL
        assert verdict.caveats

    def test_support_and_caveats_can_never_disagree(self) -> None:
        """Both are derived from one `capability_gaps()` call.

        Covers both sides of the biconditional on purpose. `X86_64` and
        `X86_32` answer every capability and must carry no caveats;
        `ARM32BE` answers none of three and must carry them -- without a
        partial architecture in this list the assertion would hold trivially.
        """
        for arch in (X86_64, X86_32, ARM32BE):
            v = resolve_architecture([ArchClaim("uts", ClaimStrength.DECISIVE, arch=arch)])
            assert (v.support is ArchSupport.PARTIAL) == bool(v.caveats)


class TestTheUnimplementedDeclineRanksByStrength:
    def test_the_strongest_rung_names_the_port(self) -> None:
        """Declaration order must not decide, in the module whose whole thesis
        is that strength orders rungs."""
        verdict = resolve_architecture(
            [
                ArchClaim(
                    "banner",
                    ClaimStrength.WEAK,
                    ArchSupport.UNIMPLEMENTED,
                    machine="sparc64",
                ),
                ArchClaim(
                    "utsname",
                    ClaimStrength.DECISIVE,
                    ArchSupport.UNIMPLEMENTED,
                    machine="riscv64",
                ),
            ]
        )
        assert verdict.machine == "riscv64"
        assert verdict.decline_reason is not None
        assert "riscv64" in verdict.decline_reason

    def test_an_unimplemented_claim_with_no_name_does_not_produce_bare_none(
        self,
    ) -> None:
        verdict = resolve_architecture(
            [ArchClaim("uts", ClaimStrength.DECISIVE, ArchSupport.UNIMPLEMENTED)]
        )
        assert verdict.decline_reason is not None
        assert "None" not in verdict.decline_reason


def test_capability_gap_prose_is_ordered_stably() -> None:
    """`frozenset` iteration order varies across processes, so an unsorted
    render would make two identical verdicts look different."""
    from pakunoda.arch.base import CAPABILITY_GAP_PROSE, describe_capability_gaps

    rendered = describe_capability_gaps(frozenset(Capability))
    expected = tuple(CAPABILITY_GAP_PROSE[gap] for gap in sorted(Capability, key=lambda g: g.value))
    assert rendered == expected
    assert len(rendered) == len(Capability)


def test_the_la57_linear_map_base_gap_is_reported() -> None:
    """The branch that produces x86_64's LA57 gap, which no other test reaches."""
    from pakunoda.arch.base import Capability

    assert X86_64.capability_gaps(va_bits=57) == frozenset({Capability.LINEAR_MAP_BASE})
    assert X86_64.capability_gaps(va_bits=48) == frozenset()


class TestThePaeParameterChangesNothingElsewhere:
    """`capability_gaps` grew a keyword-only *pae*; only x86-32 may notice.

    The parameter exists because `X86_32Arch.paging_format` declines
    ``CONFIG_X86_PAE`` -- `PagingFormat` carries one ``index_bits`` per level
    and PAE needs 2/9/9 with 8-byte descriptors -- and the decline was
    invisible while `capability_gaps` could only probe with a width. The base
    implementation accepts the argument and never reads it, the way
    `resolve_kaslr` accepts a *kernel_version* it ignores, so every other
    architecture's answer must be identical with the argument and without it.
    """

    #: Architectures on which "PAE" names nothing at all.
    UNAFFECTED = [X86_64, AARCH64, ARM32BE, MIPS32BE, MIPS64BE]

    @pytest.mark.parametrize("arch", UNAFFECTED, ids=lambda a: a.name)
    @pytest.mark.parametrize("pae", [None, True, False], ids=str)
    def test_the_argument_free_answer_is_unmoved(
        self, arch: ArchDefinition, pae: bool | None
    ) -> None:
        assert arch.capability_gaps(pae=pae) == arch.capability_gaps()

    @pytest.mark.parametrize("arch", UNAFFECTED, ids=lambda a: a.name)
    @pytest.mark.parametrize("va_bits", [39, 48, 52, 57], ids=str)
    def test_the_width_keyed_answer_is_unmoved(self, arch: ArchDefinition, va_bits: int) -> None:
        """Both keys together, because a gap is a property of the pair."""
        assert arch.capability_gaps(va_bits=va_bits, pae=True) == arch.capability_gaps(
            va_bits=va_bits
        )

    def test_the_two_complete_architectures_are_pinned_outright(self) -> None:
        """Not merely "unmoved" -- still empty, at their own widths.

        A relative assertion would hold if both sides regressed together, so
        the two architectures whose answers this work must not touch are pinned
        to the literal sets measured before it.
        """
        assert X86_64.capability_gaps() == frozenset()
        assert X86_64.capability_gaps(va_bits=48) == frozenset()
        assert X86_64.capability_gaps(va_bits=57) == frozenset({Capability.LINEAR_MAP_BASE})
        assert AARCH64.capability_gaps() == frozenset()
        assert AARCH64.capability_gaps(va_bits=48) == frozenset()

    def test_only_x86_32_reads_it(self) -> None:
        """The one architecture the parameter is for, in both directions."""
        assert X86_32.capability_gaps() == frozenset()
        assert X86_32.capability_gaps(pae=True) == frozenset({Capability.PAGE_TABLE_WALK})


def _pae_claim(
    strength: ClaimStrength,
    pae: bool | None,
    *,
    rung: str = "kernel_config",
    arch: ArchDefinition | None = X86_32,
) -> ArchClaim:
    """A rung that named an architecture and read ``CONFIG_X86_PAE``."""
    return ArchClaim(
        rung=rung,
        strength=strength,
        support=ArchSupport.COMPLETE,
        arch=arch,
        endianness=None if arch is None else arch.endianness,
        pointer_size=None if arch is None else arch.pointer_size,
        pae=pae,
    )


class TestTheVerdictCarriesThePaeReading:
    """The one build option that selects between two `ArchDefinition` instances.

    It is aggregated across the claims rather than read off the winner, because
    the rung that wins is often not the rung that can see it: ``uname -m`` is
    DECISIVE and carries no paging mode, while ``CONFIG_X86_PAE`` is read one
    strength below it. `discovery_wave._discovery_wave` applies the result at the
    point an architecture stops being evidence and starts translating.
    """

    def test_the_only_rung_to_read_it_decides(self) -> None:
        verdict = resolve_architecture([_pae_claim(ClaimStrength.STRONG, True)])
        assert verdict.pae is True

    def test_no_rung_reading_it_leaves_it_unstated(self) -> None:
        """None rather than False: the difference is whether anything looked."""
        assert resolve_architecture([_banner(X86_32)]).pae is None

    def test_a_stronger_rung_outranks_a_weaker_one(self) -> None:
        """``CONFIG_X86_PAE`` read from the build beats a Debian flavour token
        read out of a banner, which is the same ranking every other cross-rung
        question here uses."""
        verdict = resolve_architecture(
            [
                _pae_claim(ClaimStrength.MODERATE, False, rung="banner"),
                _pae_claim(ClaimStrength.STRONG, True),
            ]
        )
        assert verdict.pae is True

    def test_a_false_reading_survives_the_ranking(self) -> None:
        """`_strongest_pinned` filters on ``is not None``, so a positive
        non-PAE answer is carried rather than swallowed as absence."""
        verdict = resolve_architecture(
            [
                _pae_claim(ClaimStrength.MODERATE, True, rung="banner"),
                _pae_claim(ClaimStrength.STRONG, False),
            ]
        )
        assert verdict.pae is False

    def test_equally_strong_rungs_that_disagree_decline(self) -> None:
        """The module's rule for every pinned field: a tie is None, never a
        pick. None binds the non-PAE instance, whose walk is then gated by
        `PageTableWalker.self_test`."""
        verdict = resolve_architecture(
            [
                _pae_claim(ClaimStrength.STRONG, True),
                _pae_claim(ClaimStrength.STRONG, False, rung="dump_header"),
            ]
        )
        assert verdict.pae is None

    def test_an_abstaining_rung_is_not_consulted(self) -> None:
        """`speaking` is the population, as it is for every other field here."""
        silent = ArchClaim(
            rung="kernel_config",
            strength=ClaimStrength.STRONG,
            pae=True,
            abstention="no config blob found",
        )
        verdict = resolve_architecture([silent, _banner(X86_32)])
        assert verdict.pae is None


class TestTheVerdictPublishesThePaeGap:
    """A declined capability must reach the verdict that bound the architecture.

    `resolve_architecture` probes `capability_gaps` with the reading rather than
    bare. Without it a PAE i386 kernel resolved a verdict reporting COMPLETE
    support and no caveats, while `X86_32Arch.paging_format` had already
    declined -- a clean page-table walk the run was never going to perform.
    """

    def test_the_walk_gap_is_published(self) -> None:
        verdict = resolve_architecture([_pae_claim(ClaimStrength.STRONG, True)])
        assert verdict.caveats == (
            "no page-table walk: virtual addresses outside the linear map cannot be translated",
        )

    def test_support_is_partial_rather_than_complete(self) -> None:
        """Derived from the same gaps as the caveats, so "partial" and "here is
        what is missing" cannot disagree."""
        verdict = resolve_architecture([_pae_claim(ClaimStrength.STRONG, True)])
        assert verdict.support is ArchSupport.PARTIAL

    def test_the_gap_reaches_the_operator_facing_warnings(self) -> None:
        verdict = resolve_architecture([_pae_claim(ClaimStrength.STRONG, True)])
        assert any("page-table walk" in line for line in verdict.warnings())

    def test_a_non_pae_i386_verdict_is_unchanged(self) -> None:
        """The rows this must not disturb: x86-32 answers every modelled
        question at its default width."""
        verdict = resolve_architecture([_pae_claim(ClaimStrength.STRONG, False)])
        assert verdict.caveats == ()
        assert verdict.support is ArchSupport.COMPLETE

    @pytest.mark.parametrize("arch", [X86_64, AARCH64], ids=lambda a: a.name)
    def test_a_stray_reading_cannot_reach_another_architecture(self, arch: ArchDefinition) -> None:
        """`capability_gaps` accepts *pae* everywhere and only `X86_32Arch`
        acts on it, so the probe is safe to make unconditionally."""
        verdict = resolve_architecture([_pae_claim(ClaimStrength.STRONG, True, arch=arch)])
        assert verdict.caveats == ()
        assert verdict.support is ArchSupport.COMPLETE

    def test_the_reading_may_come_from_a_rung_that_did_not_win(self) -> None:
        """The whole reason this is aggregated. The DECISIVE rung names the
        architecture and cannot see PAE; the STRONG rung sees PAE and does not
        win; the caveat is published all the same, and neither rung is recorded
        as dissenting."""
        verdict = resolve_architecture(
            [
                _pae_claim(ClaimStrength.STRONG, True),
                _pae_claim(ClaimStrength.DECISIVE, None, rung="utsname"),
            ]
        )
        assert verdict.arch is X86_32
        assert verdict.pae is True
        assert verdict.conflicts == ()
        assert set(verdict.agreeing) == {"kernel_config", "utsname"}
        assert any("page-table walk" in line for line in verdict.caveats)
