"""Tests for core/upstream_defects.py -- the known-Volatility-bug registry.

Four properties this file exists to hold:

* the admission rule is enforced, not merely documented -- every entry names
  the evidence its class requires, in the shape that class requires,
* the two evidence classes stay distinguishable, so a source-read entry can
  never be read as a reproduced one,
* scope filtering answers for the kernel, architecture and Volatility build a
  caller actually has, and fails open on what it does not know,
* the stderr matcher recognises the failures we measured and nothing else.

The registry's *contents* are evidence, and this suite deliberately pins the
few facts that evidence turns on -- the PREL32 signature, the issue number, the
patch path -- so that editing an entry to say something the measurement did not
show breaks a test rather than passing silently.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pakunoda.core.upstream_defects import (
    ANY_PLUGIN,
    IMAGE_FEATURE_LA57,
    IMAGE_FEATURES,
    UPSTREAM_DEFECTS,
    DefectEvidence,
    UpstreamDefect,
    annotation_lines,
    defects_for_plugin,
    main,
    match_stderr,
)
from pakunoda.core.vol3_contract import (
    ANY_ARCH,
    ANY_RELEASE,
    ARCH_X86_64,
    DEFAULT_VOL_BUILD,
    PLUGIN_CONTRACTS,
    VOL_ARM64_FORK,
    VOL_LEGACY_CHECKOUT,
    VOL_PIP,
    VOL_STOCK_DEVELOP,
    KernelRange,
    VolatilityRange,
    VolBuild,
)

KALLSYMS = "linux.kallsyms.Kallsyms"

PSLIST = "linux.pslist.PsList"

#: A known 4-level image: every image feature stated, none present. Tests that
#: pin one plugin's defects pass it so the LA57 entry, which is framework-wide
#: and fails open on an unknown image, does not join every answer.
FOUR_LEVEL: frozenset[str] = frozenset()

#: A known 5-level (LA57) image.
LA57: frozenset[str] = frozenset({IMAGE_FEATURE_LA57})

#: The repository root, four parents up from ``tests/unit/core/``.
REPO_ROOT = Path(__file__).resolve().parents[3]

#: The shell script that applies the in-repo patches. It spells the patch
#: filenames a second time, so it is the other half of the drift guard below.
PATCH_SCRIPT = REPO_ROOT / "scripts" / "apply_vol3_patches.sh"

#: Applied to every test that has to hold for each entry in the table.
EVERY_DEFECT = pytest.mark.parametrize(
    "defect", UPSTREAM_DEFECTS, ids=lambda d: d.summary[:40]
)

#: The exact text Volatility 2.27.1 and 2.28.2 print for defect 1, taken from
#: the run recorded in that entry's evidence note.
PREL32_STDERR = (
    "Volatility 3 Framework 2.28.2\n"
    "Traceback (most recent call last):\n"
    '  File "volatility3/framework/symbols/linux/extensions/__init__.py", '
    "line 3151, in _do_get_name\n"
    "TypeError: pointer_to_string takes a Pointer\n"
)

#: A failure that is ours, not Volatility's: the registry must not claim it.
PROFILE_GAP_STDERR = (
    "volatility3.framework.exceptions.SymbolError: Unable to find mod_tree "
    "for type Void\n"
)

#: The unreported, unpatched defect: what the 4.11-to-5.7 BPF branch would print.
BPF_TYPO_STDERR = "AttributeError: 'bpf_prog' object has no attribute 'get_addr_region'"

#: The traceback stock 2.28.2 emits for `linux.kallsyms.Kallsyms` on a 7.0
#: image, where the self-relative container leaves `_kallsyms_relative_base`
#: unassigned. Verbatim from that run, trimmed to the frame that matters.
SELF_RELATIVE_KALLSYMS_STDERR = (
    '  File ".../volatility3/framework/symbols/linux/kallsyms.py", line 535, '
    "in _get_symbol_address_by_index\n"
    "    return self._kallsyms_relative_base - 1 - sym_addr\n"
    "TypeError: unsupported operand type(s) for -: 'NoneType' and 'int'\n"
)


def _only(defects: tuple[UpstreamDefect, ...]) -> UpstreamDefect:
    """The single defect a filter was expected to leave, or a failed assertion."""
    assert len(defects) == 1, [d.summary for d in defects]
    return defects[0]


def _prel32_summaries(
    release: tuple[int, int], build: VolBuild = DEFAULT_VOL_BUILD
) -> list[str]:
    """The kallsyms defects that mention PREL32's own struct, at *release*.

    *build* is explicit because the answer is build-scoped: the 2.10.0 arm64
    fork predates the code these defects live in.
    """
    return [
        d.summary
        for d in defects_for_plugin(KALLSYMS, release, ARCH_X86_64, build)
        if "_offset_to_ptr" in d.summary
    ]


def _self_relative_defects(release: tuple[int, int]) -> list[UpstreamDefect]:
    """The kallsyms defects about 7.0's self-relative container, at *release*."""
    return [
        d
        for d in defects_for_plugin(KALLSYMS, release, ARCH_X86_64)
        if "self-relative" in d.summary
    ]


def _self_relative_summaries(release: tuple[int, int]) -> list[str]:
    """The summaries of `_self_relative_defects`, for an emptiness assertion."""
    return [d.summary for d in _self_relative_defects(release)]


def _defect(**overrides: object) -> UpstreamDefect:
    """A well-formed entry, so a test can vary one field and nothing else."""
    fields: dict[str, object] = {
        "plugin": KALLSYMS,
        "summary": "a summary",
        "issue_url": None,
        "vol3_range": VolatilityRange(),
        "kernel_range": ANY_RELEASE,
        "arch_scope": ANY_ARCH,
        "signature": None,
        "patch": None,
        "evidence": DefectEvidence.SOURCE_READ,
        "evidence_note": "not reproduced: read out of the source",
    }
    fields.update(overrides)
    return UpstreamDefect(**fields)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# The admission rule
# ---------------------------------------------------------------------------


class TestTheAdmissionRule:
    """A defect is admitted only on evidence, and the evidence is named.

    This is the whole point of the design. Without it the table degenerates
    into a place to file any failure nobody wants to debug, and the readiness
    gate stops meaning anything.
    """

    @EVERY_DEFECT
    def test_every_entry_names_its_evidence(self, defect: UpstreamDefect) -> None:
        assert defect.evidence_note.strip()

    @EVERY_DEFECT
    def test_a_reproduced_entry_cites_a_ground_truth_profile(
        self, defect: UpstreamDefect
    ) -> None:
        """The reproduction must name a dwarf2json ISF, not just assert one.

        An entry claiming `GROUND_TRUTH_RUN` is claiming that no Pakunoda
        artefact was in the run, and the note is where a reader checks that.
        """
        if defect.evidence is not DefectEvidence.GROUND_TRUTH_RUN:
            pytest.skip("source-read entries make no reproduction claim")
        assert defect.reproduced_on_ground_truth == defect.evidence_note
        assert ".json" in defect.evidence_note or "dwarf2json" in defect.evidence_note

    @EVERY_DEFECT
    def test_a_source_read_entry_says_it_was_not_reproduced(
        self, defect: UpstreamDefect
    ) -> None:
        if defect.evidence is DefectEvidence.GROUND_TRUTH_RUN:
            pytest.skip("reproduced entries make the stronger claim")
        assert "not reproduced" in defect.evidence_note
        assert defect.reproduced_on_ground_truth == ""

    def test_a_source_read_entry_never_reads_as_reproduced(self) -> None:
        """The weaker class cannot be laundered into the stronger one."""
        source_read = _defect(evidence_note="not reproduced: source inspection")
        assert source_read.reproduced_on_ground_truth == ""

    @EVERY_DEFECT
    def test_every_entry_names_a_plugin_or_declares_itself_framework_wide(
        self, defect: UpstreamDefect
    ) -> None:
        assert defect.plugin == ANY_PLUGIN or defect.plugin.startswith("linux.")

    @EVERY_DEFECT
    def test_every_named_plugin_is_one_the_contracts_know(
        self, defect: UpstreamDefect
    ) -> None:
        """A defect keyed on a plugin nobody contracts for annotates nothing.

        `defects_for_plugin` is reached with a `PLUGIN_CONTRACTS` key, so a
        misspelled or renamed plugin name here is invisible: the entry simply
        never matches, and the sweep reports our bug instead of Volatility's.
        """
        if defect.plugin == ANY_PLUGIN:
            pytest.skip("a framework-wide entry names no single plugin")
        assert defect.plugin in PLUGIN_CONTRACTS

    @EVERY_DEFECT
    def test_a_patched_entry_points_at_a_patch_that_exists(
        self, defect: UpstreamDefect
    ) -> None:
        if defect.patch is None:
            pytest.skip("this defect has no patch yet, which the entry states")
        assert (REPO_ROOT / defect.patch).is_file()

    @EVERY_DEFECT
    def test_a_patched_entry_names_a_patch_the_apply_script_applies(
        self, defect: UpstreamDefect
    ) -> None:
        """The registry and the shell script spell the patch name separately.

        `upstream_defects._PREL32_PATCH` and the ``PATCHES`` array in
        ``scripts/apply_vol3_patches.sh`` are two independent spellings of one
        filename. Renaming the patch on one side leaves the other pointing at
        nothing -- silently, because the script iterates its own array.
        """
        if defect.patch is None:
            pytest.skip("this defect has no patch yet, which the entry states")
        assert Path(defect.patch).name in PATCH_SCRIPT.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# What the registry says
# ---------------------------------------------------------------------------


class TestTheRecordedDefects:
    """The measured facts, pinned so an edit cannot quietly contradict them."""

    def test_the_prel32_crash_carries_its_upstream_issue(self) -> None:
        crash = next(d for d in UPSTREAM_DEFECTS if d.matches(PREL32_STDERR))
        assert crash.issue_url == (
            "https://github.com/volatilityfoundation/volatility3/issues/1808"
        )
        assert crash.patch == "patches/vol3-kernel_symbol-prel32.patch"
        assert crash.evidence is DefectEvidence.GROUND_TRUTH_RUN

    def test_the_prel32_defects_start_at_4_19(self) -> None:
        """``CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`` is what gates them."""
        assert not _prel32_summaries((4, 18))
        assert len(_prel32_summaries((4, 19))) == 2

    def test_the_prel32_window_covers_the_pinned_pip_build(self) -> None:
        """The build ``pyproject.toml`` installs must not report itself clean.

        The window opened at 2.27.1 while `DEFAULT_VOL_BUILD` sat at 2.28.2,
        so nothing noticed. It does now: ``volatility3==2.27.0`` carries
        ``_offset_to_ptr`` returning a plain int anchored on the struct base,
        which is defects one and two verbatim -- read off the copy installed in
        this repo's venv.
        """
        assert len(_prel32_summaries((4, 19), build=VOL_PIP)) == 2
        assert len(_prel32_summaries((4, 19), build=VOL_STOCK_DEVELOP)) == 2
        assert not _prel32_summaries((4, 19), build=VOL_ARM64_FORK)

    def test_the_la57_entry_reproduces_on_ground_truth(self) -> None:
        """Admitted on the Cumulus ablation, where only the paging depth moved."""
        la57 = _only(defects_for_plugin(PSLIST, (6, 1), ARCH_X86_64, image_features=LA57))
        assert la57.evidence is DefectEvidence.GROUND_TRUTH_RUN
        assert la57.image_condition == IMAGE_FEATURE_LA57
        assert "dwarf2json" in la57.evidence_note
        for fact in ("116", "0 rows", "all 6 LA57 dumps", "all 12 4-level dumps"):
            assert fact in la57.evidence_note

    def test_the_la57_entry_records_its_corrected_history(self) -> None:
        """The 8-of-20 count and the Arch mechanism trace were both wrong."""
        la57 = _only(defects_for_plugin(PSLIST, (6, 1), ARCH_X86_64, image_features=LA57))
        for fact in ("8 of the 20", "2.27.0", "arm64", "LEMON trailer bug", "141 rows"):
            assert fact in la57.evidence_note

    def test_the_la57_entry_names_the_missing_layer_it_read(self) -> None:
        la57 = _only(defects_for_plugin(PSLIST, (6, 1), ARCH_X86_64, image_features=LA57))
        assert "intel.py:473-491" in la57.summary
        assert "_maxvirtaddr = 48" in la57.summary
        assert la57.signature is None

    def test_the_la57_entry_is_framework_wide(self) -> None:
        """The missing layer sits under every plugin, not pslist alone."""
        for plugin in (PSLIST, "linux.lsof.Lsof", KALLSYMS):
            assert any(
                d.image_condition == IMAGE_FEATURE_LA57
                for d in defects_for_plugin(plugin, (6, 1), ARCH_X86_64, image_features=LA57)
            )

    def test_the_la57_entry_is_x86_64_only(self) -> None:
        """The census's arm64 zeros were stock 2.27.0 lacking an arm64 layer."""
        assert defects_for_plugin(PSLIST, (6, 1), "aarch64", image_features=LA57) == ()

    def test_the_la57_entry_starts_at_4_14(self) -> None:
        """``CONFIG_X86_5LEVEL`` arrived in 4.14; no older kernel runs LA57."""
        assert defects_for_plugin(PSLIST, (4, 13), ARCH_X86_64, image_features=LA57) == ()
        assert defects_for_plugin(PSLIST, (4, 14), ARCH_X86_64, image_features=LA57)

    def test_the_unreachable_comparison_names_what_masks_it(self) -> None:
        """SOURCE_READ here is a consequence of the table, not a shrug.

        The binary search can only meet a ``None`` name once the first two
        entries are patched, so "never executed" is provable rather than
        merely unmeasured, and the note has to say which entries do the
        masking.
        """
        stderr = (
            "TypeError: '>' not supported between instances of 'NoneType' and 'int'"
        )
        defect = _only(match_stderr(stderr, KALLSYMS))

        assert defect.evidence is DefectEvidence.SOURCE_READ
        assert "unreachable today" in defect.evidence_note
        assert defect.patch == "patches/vol3-kernel_symbol-prel32.patch"

    def test_the_self_relative_kallsyms_defect_starts_at_7_0(self) -> None:
        """7.0 is a third container shape, and Volatility models two.

        Scoped to 7.0 and up because that is the first release carrying Linux
        commit a081b5789255: below it ``kallsyms_relative_base`` still exists
        and the relative branch is correct, so warning there would be false.
        """
        assert not _self_relative_summaries((6, 19))

        defect = _only(tuple(_self_relative_defects((7, 0))))
        assert defect.evidence is DefectEvidence.SOURCE_READ
        assert "a081b5789255" in defect.evidence_note

    def test_the_self_relative_kallsyms_defect_raises_rather_than_lying(
        self,
    ) -> None:
        """It was once recorded as silent; the 7.0 run showed it raises.

        ``_kallsyms_relative_base`` is left at its ``kallsyms.py:289`` ``None``
        because the ``:352`` guard is falsy on 7.0, and ``:534-535`` then does
        arithmetic on it. Pinning the traceback is what stops the "silently
        decodes every address wrong" reading coming back: the wrong-address
        path exists, but only for the non-negative offsets, and it is not the
        dominant outcome.
        """
        defect = _only(tuple(_self_relative_defects((7, 0))))

        assert defect.signature is not None
        assert defect.matches(SELF_RELATIVE_KALLSYMS_STDERR)
        assert "RAISES TypeError" in defect.summary
        assert ":289" in defect.summary and ":534-535" in defect.summary
        assert "silently" not in defect.summary

    def test_the_self_relative_kallsyms_defect_is_not_reproduced(self) -> None:
        """No 7.0 ground truth exists, so the weaker class is the honest one."""
        defect = _only(tuple(_self_relative_defects((7, 0))))

        assert defect.reproduced_on_ground_truth == ""
        assert "no dwarf2json ground-truth ISF" in defect.evidence_note

    def test_the_taint_flag_defect_covers_both_calling_plugins(self) -> None:
        """One bug, two callers: lsmod and modxview both pass is_module=True."""
        for plugin in ("linux.lsmod.Lsmod", "linux.malware.modxview.Modxview"):
            defect = _only(
                defects_for_plugin(plugin, (6, 19), ARCH_X86_64, image_features=FOUR_LEVEL)
            )
            assert "taint_flag" in defect.summary
            assert defect.evidence is DefectEvidence.SOURCE_READ
            assert "37ade54f386c" in defect.evidence_note

    def test_the_taint_flag_defect_says_pakunoda_profiles_reach_it(
        self,
    ) -> None:
        """Pakunoda now emits the measured count, so 6.19+ hits the defect.

        ``core.taint_flags.settle_taint_flags`` replaces the contract's 0
        placeholder with the image-measured element count, so
        ``_get_kernel_taint_flags_list`` is non-empty and ``tainting.py:94``
        is reached exactly as on a dwarf2json profile. The entry must say so,
        must name the upstream guard, and must no longer reassure operators
        that the taint column is fine.
        """
        for plugin in ("linux.lsmod.Lsmod", "linux.malware.modxview.Modxview"):
            defect = _only(
                defects_for_plugin(plugin, (6, 19), ARCH_X86_64, image_features=FOUR_LEVEL)
            )
            assert "REACHABLE on a 6.19+ Pakunoda profile" in defect.summary
            assert "UNREACHABLE" not in defect.summary
            assert "has_member('module')" in defect.summary
            assert "should NOT conclude" not in defect.evidence_note
            assert "1014-1023" not in defect.summary
            assert defect.signature is not None

    def test_the_taint_flag_defect_records_its_pakunoda_profile_run(
        self,
    ) -> None:
        """The 7.0 run on our own profile is recorded, but does not promote.

        The admission rule asks for a dwarf2json reproduction, so the entry
        stays SOURCE_READ while naming the image, the Volatility build, the
        traceback fingerprint and the pslist control that proves the profile
        itself loads.
        """
        defect = _only(
            defects_for_plugin(
                "linux.lsmod.Lsmod", (7, 0), ARCH_X86_64, image_features=FOUR_LEVEL
            )
        )
        note = defect.evidence_note
        assert defect.evidence is DefectEvidence.SOURCE_READ
        assert defect.reproduced_on_ground_truth == ""
        for fact in (
            "ubuntu-26.04_x86_64__lemon.lime",
            "7.0.0-30-generic",
            "2.28.2",
            "symbol_table_name1!taint_flag.module",
            "133 rows",
        ):
            assert fact in note

    def test_the_taint_flag_defect_starts_at_6_19(self) -> None:
        """6.18 still defines ``taint_flag.module``, so nothing is wrong there."""
        assert (
            defects_for_plugin(
                "linux.lsmod.Lsmod", (6, 18), ARCH_X86_64, image_features=FOUR_LEVEL
            )
            == ()
        )
        assert defects_for_plugin("linux.lsmod.Lsmod", (7, 0), ARCH_X86_64)

    def test_the_silent_defects_declare_no_signature(self) -> None:
        """A defect that prints nothing must not pretend a log can find it."""
        silent = [d for d in UPSTREAM_DEFECTS if d.signature is None]
        assert silent
        assert all(not d.matches(PREL32_STDERR) for d in silent)


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------


class TestScopeFiltering:
    def test_a_plugin_with_no_recorded_defect_gets_none(self) -> None:
        assert (
            defects_for_plugin(
                "linux.lsof.Lsof", (6, 12), ARCH_X86_64, image_features=FOUR_LEVEL
            )
            == ()
        )

    def test_an_unknown_kernel_fails_open(self) -> None:
        """Ignorance about the dump must not suppress a warning about Volatility."""
        assert defects_for_plugin(KALLSYMS, None, None)

    def test_an_out_of_window_kernel_is_excluded(self) -> None:
        """3.10 predates PREL32 and the BPF branch; only the module window bites."""
        only = _only(defects_for_plugin(KALLSYMS, (3, 10)))
        assert "module_addr_min" in only.summary

    def test_an_architecture_outside_the_scope_is_excluded(self) -> None:
        x86_only = _defect(arch_scope=frozenset({ARCH_X86_64}))
        assert not x86_only.applies_to(KALLSYMS, (6, 12), "aarch64")
        assert x86_only.applies_to(KALLSYMS, (6, 12), ARCH_X86_64)

    def test_a_build_outside_the_measured_window_is_excluded(self) -> None:
        """The 2.10.0 arm64 fork predates the code these defects live in.

        This case used to be made with `VOL_PIP` on the premise that "2.27.0 is
        older than anything we measured". That premise was retired by reading
        the pinned 2.27.0 in this repo's venv and finding both PREL32 defects
        verbatim -- see `core.upstream_defects._MEASURED_BUILDS`. `VOL_PIP` now
        belongs on the *inside* of the window, so the exclusion mechanism is
        exercised with a build that is genuinely outside it.
        """
        assert not defects_for_plugin(KALLSYMS, (6, 12), ARCH_X86_64, VOL_ARM64_FORK)
        assert defects_for_plugin(KALLSYMS, (6, 12), ARCH_X86_64, VOL_PIP)
        assert defects_for_plugin(KALLSYMS, (6, 12), ARCH_X86_64, VOL_LEGACY_CHECKOUT)

    def test_a_framework_wide_defect_applies_to_every_plugin(self) -> None:
        anywhere = _defect(plugin=ANY_PLUGIN)
        assert anywhere.applies_to("linux.pslist.PsList")

    def test_a_defect_for_another_plugin_does_not_apply(self) -> None:
        assert not _defect().applies_to("linux.pslist.PsList")


class TestImageCondition:
    """An image feature narrows an entry only when the caller knows the image."""

    def test_an_unconditional_entry_ignores_the_image(self) -> None:
        plain = _defect()
        for features in (None, FOUR_LEVEL, LA57):
            assert plain.applies_to(KALLSYMS, image_features=features)

    def test_a_conditional_entry_applies_when_the_feature_is_present(self) -> None:
        conditional = _defect(image_condition=IMAGE_FEATURE_LA57)
        assert conditional.applies_to(KALLSYMS, image_features=LA57)

    def test_a_conditional_entry_is_excluded_when_the_feature_is_absent(self) -> None:
        conditional = _defect(image_condition=IMAGE_FEATURE_LA57)
        assert not conditional.applies_to(KALLSYMS, image_features=FOUR_LEVEL)

    def test_an_unknown_image_fails_open(self) -> None:
        """Not knowing the paging depth must not suppress the warning."""
        conditional = _defect(image_condition=IMAGE_FEATURE_LA57)
        assert conditional.applies_to(KALLSYMS)
        assert conditional.image_condition_holds(None)

    def test_the_default_is_unknown_so_existing_callers_are_unchanged(self) -> None:
        conditional = _defect(image_condition=IMAGE_FEATURE_LA57)
        assert conditional.applies_to(KALLSYMS) == conditional.applies_to(
            KALLSYMS, image_features=None
        )

    def test_defects_for_plugin_threads_the_image_through(self) -> None:
        unknown = defects_for_plugin(PSLIST, (6, 1), ARCH_X86_64)
        four = defects_for_plugin(PSLIST, (6, 1), ARCH_X86_64, image_features=FOUR_LEVEL)
        five = defects_for_plugin(PSLIST, (6, 1), ARCH_X86_64, image_features=LA57)
        assert four == ()
        assert unknown == five != ()

    def test_the_condition_is_carried_in_the_json_shape(self) -> None:
        rendered = _defect(image_condition=IMAGE_FEATURE_LA57).as_dict()
        assert rendered["image_condition"] == IMAGE_FEATURE_LA57
        assert _defect().as_dict()["image_condition"] is None

    @EVERY_DEFECT
    def test_every_condition_is_a_registered_feature(
        self, defect: UpstreamDefect
    ) -> None:
        assert defect.image_condition is None or defect.image_condition in IMAGE_FEATURES


# ---------------------------------------------------------------------------
# The stderr matcher
# ---------------------------------------------------------------------------


class TestTheMatcher:
    def test_the_measured_traceback_is_recognised(self) -> None:
        matched = match_stderr(PREL32_STDERR, KALLSYMS)
        assert [d.issue_url for d in matched] == [
            "https://github.com/volatilityfoundation/volatility3/issues/1808"
        ]

    def test_a_profile_gap_is_not_claimed_as_an_upstream_bug(self) -> None:
        assert match_stderr(PROFILE_GAP_STDERR) == ()

    def test_the_wrong_plugin_does_not_claim_the_match(self) -> None:
        assert match_stderr(PREL32_STDERR, "linux.pslist.PsList") == ()

    def test_the_plugin_filter_is_optional(self) -> None:
        assert match_stderr(PREL32_STDERR)

    def test_matching_ignores_scope(self) -> None:
        """A fingerprint that fired is evidence; the recorded window is not.

        A match outside the window means the window is understated, and
        silently dropping the match is how a registry becomes wrong quietly.
        """
        out_of_window = _defect(
            kernel_range=KernelRange(removed=(3, 0)),
            signature=r"TypeError: pointer_to_string takes a Pointer",
        )
        assert out_of_window.matches(PREL32_STDERR)

    def test_the_taint_flag_attribute_error_is_recognised_for_both_plugins(
        self,
    ) -> None:
        stderr = (
            "AttributeError: StructType has no attribute: taint_flag.module\n"
        )
        assert len(match_stderr(stderr, "linux.lsmod.Lsmod")) == 1
        assert len(match_stderr(stderr, "linux.malware.modxview.Modxview")) == 1
        assert len(match_stderr(stderr)) == 2

    def test_the_observed_7_0_taint_flag_traceback_is_recognised(self) -> None:
        """The exact line stock 2.28.2 printed on the 7.0.0-30 Lsmod run.

        Measured 2026-09-24 on ``ubuntu-26.04_x86_64__lemon.lime`` against a
        Pakunoda profile; the member name is qualified by the symbol table,
        which the fingerprint must tolerate.
        """
        stderr = (
            '  File ".../utilities/tainting.py", line 94, in '
            "_module_flags_taint_post_4_10_rc1\n"
            "    if is_module and not taint_flag.module:\n"
            "AttributeError: StructType has no attribute: "
            "symbol_table_name1!taint_flag.module\n"
        )
        matched = match_stderr(stderr, "linux.lsmod.Lsmod")
        assert [d.plugin for d in matched] == ["linux.lsmod.Lsmod"]

    def test_the_bpf_typo_is_recognised_by_its_attribute_error(self) -> None:
        assert [d.patch for d in match_stderr(BPF_TYPO_STDERR, KALLSYMS)] == [None]


# ---------------------------------------------------------------------------
# What a consumer renders
# ---------------------------------------------------------------------------


class TestAnnotationLines:
    def test_a_reported_and_patched_defect_renders_both(self) -> None:
        assert annotation_lines(PREL32_STDERR, KALLSYMS) == (
            "KNOWN-UPSTREAM  #1808  fix: patches/vol3-kernel_symbol-prel32.patch",
        )

    def test_an_unmatched_failure_renders_nothing(self) -> None:
        assert annotation_lines(PROFILE_GAP_STDERR) == ()

    def test_an_unreported_unpatched_defect_says_so(self) -> None:
        assert annotation_lines(BPF_TYPO_STDERR, KALLSYMS) == (
            "KNOWN-UPSTREAM  unreported  fix: none yet",
        )

    def test_as_dict_carries_the_evidence_class(self) -> None:
        rendered = _defect().as_dict()
        assert rendered["evidence"] == DefectEvidence.SOURCE_READ.value
        assert rendered["evidence_note"]


class TestTheCommandLine:
    """The sweep script's entry point. Its contract is the exit status."""

    def test_a_recognised_failure_exits_zero_and_prints_the_line(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        log = tmp_path / "kallsyms.err"
        log.write_text(PREL32_STDERR, encoding="utf-8")
        assert main([KALLSYMS, str(log)]) == 0
        assert "KNOWN-UPSTREAM  #1808" in capsys.readouterr().out

    def test_an_unrecognised_failure_exits_one(self, tmp_path: Path) -> None:
        log = tmp_path / "pslist.err"
        log.write_text(PROFILE_GAP_STDERR, encoding="utf-8")
        assert main(["linux.pslist.PsList", str(log)]) == 1

    def test_a_missing_log_is_not_a_crash(self, tmp_path: Path) -> None:
        """A defect lookup must never be able to fail the sweep that calls it."""
        assert main([KALLSYMS, str(tmp_path / "absent.err")]) == 1

    def test_wrong_arity_is_a_usage_error(self) -> None:
        assert main([KALLSYMS]) == 2


def test_the_default_build_is_inside_the_measured_window() -> None:
    """The annotation must fire on the build this project actually evaluates with."""
    assert defects_for_plugin(KALLSYMS, (6, 12), ARCH_X86_64, DEFAULT_VOL_BUILD)
