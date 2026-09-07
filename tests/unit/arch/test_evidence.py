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

from pakunoda.arch.base import Capability, Endianness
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


def _btf_order(
    endianness: Endianness | None = None, pointer_size: int | None = None
) -> ArchClaim:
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
    return ArchClaim(
        rung=rung, strength=strength, endianness=endianness, pointer_size=pointer_size
    )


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
        verdict = resolve_architecture([
            _banner(X86_64),
            ArchClaim(
                rung="utsname",
                strength=ClaimStrength.DECISIVE,
                arch=X86_32,
                machine="i686",
            ),
        ])
        assert verdict.arch is X86_32
        assert verdict.agreeing == ("utsname",)
        assert len(verdict.conflicts) == 1
        assert verdict.conflicts[0].resolved_to == "utsname"
        assert "banner" in verdict.conflicts[0].detail

    def test_equal_strength_disagreement_is_undecidable(self) -> None:
        """Declaration order must never break a genuine tie."""
        verdict = resolve_architecture([
            ArchClaim(rung="utsname", strength=ClaimStrength.DECISIVE, arch=X86_32),
            ArchClaim(rung="elf_header", strength=ClaimStrength.DECISIVE, arch=X86_64),
        ])
        assert not verdict.resolved
        assert verdict.decline_reason is not None
        assert "undecidable" in verdict.decline_reason
        assert verdict.conflicts[0].resolved_to is None

    def test_equal_strength_agreement_is_not_a_tie(self) -> None:
        verdict = resolve_architecture([
            ArchClaim(rung="utsname", strength=ClaimStrength.DECISIVE, arch=AARCH64),
            ArchClaim(rung="elf_header", strength=ClaimStrength.DECISIVE, arch=AARCH64),
        ])
        assert verdict.arch is AARCH64
        assert set(verdict.agreeing) == {"utsname", "elf_header"}

    def test_abstaining_claims_never_win(self) -> None:
        verdict = resolve_architecture([
            abstained("utsname", "no new_utsname record found"),
            _banner(X86_64),
        ])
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
        verdict = resolve_architecture(
            [_banner(X86_64), _btf_order(Endianness.LITTLE, 8)]
        )
        assert verdict.conflicts == ()

    def test_partials_alone_decline_but_say_what_they_pinned(self) -> None:
        """(little, 8) does not separate x86_64 from aarch64 -- refuse, but usefully."""
        verdict = resolve_architecture([
            abstained("banner", "no architecture token"),
            _btf_order(Endianness.LITTLE, 8),
        ])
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

    The two keys are anti-correlated in practice. `pipeline._resolve_arch_evidence`
    builds the cheap rungs first and appends the escalation rungs after them, so
    on any headerless capture -- every raw and LiME image in the corpus -- the
    weakest speaker sits first and the strongest last. `_self_contradiction`
    does not catch this shape: it checks the winner against itself, and here the
    winner is consistent while a *different*, weaker rung supplies the answer.
    """

    def test_a_resolved_verdict_publishes_its_own_architectures_abi(self) -> None:
        """The measured reproduction: `arm32be` resolved while `little`/`8` was
        published from the weaker rung listed before it."""
        verdict = resolve_architecture([
            _btf_order(Endianness.LITTLE, 8),
            ArchClaim(
                rung="utsname",
                strength=ClaimStrength.DECISIVE,
                arch=ARM32BE,
                machine="armv7b",
            ),
        ])
        assert verdict.arch is ARM32BE
        assert (verdict.endianness, verdict.pointer_size) == (Endianness.BIG, 4)
        assert len(verdict.conflicts) == 1

    def test_an_unresolved_abi_takes_the_strongest_speaker_not_the_first(self) -> None:
        """Nothing named an architecture, so the winner cannot supply the ABI --
        and the tie-break must still be strength rather than position."""
        verdict = resolve_architecture([
            _pins_abi("weak_guess", ClaimStrength.WEAK, Endianness.LITTLE, 4),
            _btf_order(Endianness.BIG, 8),
        ])
        assert not verdict.resolved
        assert (verdict.endianness, verdict.pointer_size) == (Endianness.BIG, 8)

    def test_an_unresolved_abi_abstains_on_a_disagreeing_tie(self) -> None:
        """Equal strength, opposite answers: report neither, exactly as
        `_tie_conflict` refuses to name an architecture on the same shape."""
        verdict = resolve_architecture([
            _btf_order(Endianness.LITTLE, 8),
            _pins_abi("token_index", ClaimStrength.STRONG, Endianness.BIG, 4),
        ])
        assert not verdict.resolved
        assert (verdict.endianness, verdict.pointer_size) == (None, None)
        assert verdict.decline_reason is not None
        assert "established" not in verdict.decline_reason

    def test_equal_strength_speakers_that_agree_still_publish(self) -> None:
        """Abstention is for disagreement only; two rungs saying the same thing
        are one fact, not an undecidable one."""
        verdict = resolve_architecture([
            _btf_order(Endianness.BIG, 4),
            _pins_abi("token_index", ClaimStrength.STRONG, Endianness.BIG, 4),
        ])
        assert not verdict.resolved
        assert (verdict.endianness, verdict.pointer_size) == (Endianness.BIG, 4)

    def test_a_weaker_disagreement_never_unseats_the_strongest(self) -> None:
        """Only the top rung votes; a WEAK dissent below it neither wins nor
        turns the reading into an abstention."""
        verdict = resolve_architecture([
            _btf_order(Endianness.BIG, 4),
            _pins_abi("weak_guess", ClaimStrength.WEAK, Endianness.LITTLE, 8),
        ])
        assert not verdict.resolved
        assert (verdict.endianness, verdict.pointer_size) == (Endianness.BIG, 4)


class TestDeclineNamesWhatItCan:
    def test_a_recognised_but_unimplemented_port_is_named(self) -> None:
        verdict = resolve_architecture([
            ArchClaim(
                rung="utsname",
                strength=ClaimStrength.DECISIVE,
                support=ArchSupport.UNIMPLEMENTED,
                machine="riscv64",
            )
        ])
        assert not verdict.resolved
        assert verdict.support is ArchSupport.UNIMPLEMENTED
        assert verdict.machine == "riscv64"
        assert verdict.decline_reason is not None
        assert "riscv64" in verdict.decline_reason

    def test_an_unidentifiable_image_quotes_each_rung_abstention(self) -> None:
        verdict = resolve_architecture([
            abstained("banner", "no Linux banner present"),
            abstained("utsname", "no new_utsname record found"),
        ])
        assert verdict.support is ArchSupport.UNKNOWN
        assert verdict.decline_reason is not None
        assert "no Linux banner present" in verdict.decline_reason
        assert "no new_utsname record found" in verdict.decline_reason


class TestCaveats:
    def test_a_partial_architecture_reports_its_gaps(self) -> None:
        """`ArchSupport.PARTIAL` promises a caveat naming each missing capability."""
        verdict = resolve_architecture([
            ArchClaim(
                rung="utsname",
                strength=ClaimStrength.DECISIVE,
                arch=X86_32,
                support=ArchSupport.PARTIAL,
            )
        ])
        assert verdict.arch is X86_32
        assert verdict.caveats
        assert any("page-table walk" in c for c in verdict.caveats)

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
        verdict = resolve_architecture([
            abstained("banner", "no architecture token"),
            _btf_order(Endianness.LITTLE),
        ])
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
    verdict = resolve_architecture([
        ArchClaim(rung="utsname", strength=ClaimStrength.DECISIVE, arch=arch),  # type: ignore[arg-type]
        _btf_order(endian, width),
    ])
    assert verdict.arch is arch
    assert verdict.conflicts == ()


def test_capability_identifiers_are_exposed_not_only_prose() -> None:
    """So a caller can test for one particular gap and deduplicate it."""
    gaps = X86_32.capability_gaps()
    assert Capability.PAGE_TABLE_WALK in gaps
    assert X86_64.capability_gaps() == frozenset()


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
        verdict = resolve_architecture([
            ArchClaim(
                rung="explicit",
                strength=ClaimStrength.EXPLICIT,
                abstention="the operator passed no --arch",
            ),
            abstained("utsname", "no new_utsname record found"),
        ])
        assert not verdict.resolved
        assert needs_escalation(verdict)


class TestTheWinnerIsCheckedAgainstItself:
    def test_a_rung_that_contradicts_its_own_arch_is_recorded(self) -> None:
        """Naming x86_64 while pinning big-endian states two incompatible
        things. The verdict resolves x86_64 and reports LITTLE with it, so the
        measured BIG is discarded -- and this conflict is then the only record
        that it was ever read, which is why dropping it silently is not an
        option and why it escalates."""
        verdict = resolve_architecture([
            ArchClaim(
                rung="utsname",
                strength=ClaimStrength.DECISIVE,
                arch=X86_64,
                endianness=Endianness.BIG,
            )
        ])
        assert verdict.endianness is Endianness.LITTLE
        assert verdict.conflicts
        assert "contradicts itself" in verdict.conflicts[0].detail
        assert needs_escalation(verdict)

    def test_a_contradicting_pointer_width_is_caught_too(self) -> None:
        verdict = resolve_architecture([
            ArchClaim("uts", ClaimStrength.DECISIVE, arch=X86_64, pointer_size=4)
        ])
        assert verdict.conflicts

    def test_a_partial_contradicting_on_width_alone_is_a_conflict(self) -> None:
        """The pointer-width branch of `_contradicts`, which the agreeing-only
        cases above cannot reach."""
        verdict = resolve_architecture([
            ArchClaim("uts", ClaimStrength.DECISIVE, arch=X86_64),
            ArchClaim("ptr_probe", ClaimStrength.STRONG, pointer_size=4),
        ])
        assert verdict.arch is X86_64
        assert len(verdict.conflicts) == 1


class TestTwoRungsSharingAName:
    def test_they_can_still_conflict(self) -> None:
        """Two disagreeing `new_utsname` records is exactly the signal worth
        surfacing, and filtering conflicts by rung *name* hid it."""
        verdict = resolve_architecture([
            ArchClaim("utsname", ClaimStrength.DECISIVE, arch=X86_64),
            ArchClaim("utsname", ClaimStrength.STRONG, arch=AARCH64),
        ])
        assert verdict.arch is X86_64
        assert verdict.conflicts
        assert needs_escalation(verdict)


class TestSupportIsDerivedNotTrusted:
    def test_a_rung_that_forgot_to_set_support_still_gets_a_correct_verdict(
        self,
    ) -> None:
        """`support` defaults to UNKNOWN; a resolved verdict must never carry it."""
        verdict = resolve_architecture(
            [ArchClaim("uts", ClaimStrength.DECISIVE, arch=X86_64)]
        )
        assert verdict.resolved
        assert verdict.support is ArchSupport.COMPLETE

    def test_a_rung_claiming_the_wrong_support_is_overridden(self) -> None:
        verdict = resolve_architecture([
            ArchClaim(
                "uts", ClaimStrength.DECISIVE, ArchSupport.COMPLETE, arch=X86_32
            )
        ])
        assert verdict.support is ArchSupport.PARTIAL
        assert verdict.caveats

    def test_support_and_caveats_can_never_disagree(self) -> None:
        """Both are derived from one `capability_gaps()` call."""
        for arch in (X86_64, X86_32):
            v = resolve_architecture(
                [ArchClaim("uts", ClaimStrength.DECISIVE, arch=arch)]
            )
            assert (v.support is ArchSupport.PARTIAL) == bool(v.caveats)


class TestTheUnimplementedDeclineRanksByStrength:
    def test_the_strongest_rung_names_the_port(self) -> None:
        """Declaration order must not decide, in the module whose whole thesis
        is that strength orders rungs."""
        verdict = resolve_architecture([
            ArchClaim(
                "banner", ClaimStrength.WEAK, ArchSupport.UNIMPLEMENTED,
                machine="sparc64",
            ),
            ArchClaim(
                "utsname", ClaimStrength.DECISIVE, ArchSupport.UNIMPLEMENTED,
                machine="riscv64",
            ),
        ])
        assert verdict.machine == "riscv64"
        assert verdict.decline_reason is not None
        assert "riscv64" in verdict.decline_reason

    def test_an_unimplemented_claim_with_no_name_does_not_produce_bare_none(
        self,
    ) -> None:
        verdict = resolve_architecture([
            ArchClaim("uts", ClaimStrength.DECISIVE, ArchSupport.UNIMPLEMENTED)
        ])
        assert verdict.decline_reason is not None
        assert "None" not in verdict.decline_reason


def test_capability_gap_prose_is_ordered_stably() -> None:
    """`frozenset` iteration order varies across processes, so an unsorted
    render would make two identical verdicts look different."""
    from pakunoda.arch.base import CAPABILITY_GAP_PROSE, describe_capability_gaps

    rendered = describe_capability_gaps(frozenset(Capability))
    expected = tuple(
        CAPABILITY_GAP_PROSE[gap]
        for gap in sorted(Capability, key=lambda g: g.value)
    )
    assert rendered == expected
    assert len(rendered) == len(Capability)


def test_the_la57_linear_map_base_gap_is_reported() -> None:
    """The branch that produces x86_64's LA57 gap, which no other test reaches."""
    from pakunoda.arch.base import Capability

    assert X86_64.capability_gaps(va_bits=57) == frozenset(
        {Capability.LINEAR_MAP_BASE}
    )
    assert X86_64.capability_gaps(va_bits=48) == frozenset()
