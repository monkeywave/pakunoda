"""The symbol list the validator holds the profile to.

`CRITICAL_SYMBOLS` held four names while `VOL3_REQUIRED_SYMBOLS` held
thirty-six, so a profile could lose `init_mm` -- one of the symbols the "N of
36" figures are counted over, and one the layout check can now omit -- and the
validator would say nothing about it. Widening it means the two lists are
defined in terms of each other, and these tests pin the exclusions so that
adding a Vol3-required symbol makes it critical unless a reason is written down.
"""
from __future__ import annotations

import pytest

from pakunoda.core.constants import (
    DTB_SYMBOLS,
    SYMBOL_RELEASE_RANGES,
    VOL3_REQUIRED_SYMBOLS,
)
from pakunoda.generators.isf_validator import (
    _NON_CRITICAL_SYMBOLS,
    CRITICAL_STRUCTS,
    CRITICAL_SYMBOLS,
    TASK_STRUCT_ESSENTIAL_FIELDS,
    validate_isf,
)


class TestCriticalSymbolsAreDerived:
    def test_every_critical_symbol_is_vol3_required(self) -> None:
        assert set(CRITICAL_SYMBOLS) <= set(VOL3_REQUIRED_SYMBOLS)

    def test_the_two_lists_partition_each_other(self) -> None:
        """No third list: a required symbol is critical or excluded, never both."""
        assert set(CRITICAL_SYMBOLS) | _NON_CRITICAL_SYMBOLS == set(
            VOL3_REQUIRED_SYMBOLS
        )
        assert not set(CRITICAL_SYMBOLS) & _NON_CRITICAL_SYMBOLS

    def test_init_mm_is_critical(self) -> None:
        """The symbol whose silent loss motivated the widening."""
        assert "init_mm" in CRITICAL_SYMBOLS

    def test_the_four_original_names_are_still_critical(self) -> None:
        assert set(CRITICAL_SYMBOLS) >= {
            "init_task", "modules", "init_net", "linux_banner",
            # Not original, but named here for the same reason: every key of
            # `SYMBOL_RELEASE_RANGES` is excluded wholesale, so a future entry
            # added to that table for documentation would mute one of these
            # without failing anything else. `_stext` anchors KASLR and
            # `init_pid_ns` roots process enumeration. (`node_online_map`
            # cannot be pinned here: it is not in `VOL3_REQUIRED_SYMBOLS`, so
            # it was never critical to begin with.)
            "_stext", "init_pid_ns",
        }

    def test_dtb_symbols_are_excluded_because_one_of_three_suffices(self) -> None:
        """Requiring all three would warn on every correct profile."""
        assert not set(DTB_SYMBOLS) & set(CRITICAL_SYMBOLS)

    def test_x86_64_only_layout_symbols_are_excluded(self) -> None:
        """An ARM64 kernel has no `page_offset_base`, and the ISF says no arch."""
        for name in ("page_offset_base", "vmemmap_base", "vmalloc_base"):
            assert name not in CRITICAL_SYMBOLS

    def test_the_printk_alternatives_are_excluded(self) -> None:
        """A kernel carries `prb` or the log_buf cursors, never both."""
        for name in ("prb", "log_first_idx", "clear_idx"):
            assert name not in CRITICAL_SYMBOLS

    def test_every_release_scoped_name_is_excluded(self) -> None:
        """The releases live in `SYMBOL_RELEASE_RANGES`, never in two places.

        This exclusion and `unsatisfied_required_symbols`'s range check answer
        the same question with different information (an ISF off disk carries
        no release the validator derives today, a dump carries a banner), so
        the two must not come to name different symbols. Restating the list
        here is what would let a name be added to the gate and forgotten here,
        reinstating the false warning the exclusion exists to suppress.

        Stated as an inclusion rather than by rebuilding the implementation's
        own comprehension, which the two tests this replaces did -- asserting
        a derived set equalled itself pinned nothing.
        """
        assert frozenset(SYMBOL_RELEASE_RANGES) <= set(_NON_CRITICAL_SYMBOLS)

    def test_the_post_6_9_vmalloc_names_are_excluded(self) -> None:
        """`validate_isf` is release-blind, and these arrived in 6.9.

        Making them critical would emit a false warning on every ground-truth
        ISF for a kernel older than 6.9 -- the same failure mode
        `_DTB_ALTERNATIVES` avoids, from the other side of the boundary. The
        vmalloc question is still asked of a *dump*, where the release is
        known, by `unsatisfied_required_symbols`.
        """
        for name in ("vmap_nodes", "nr_vmap_nodes"):
            assert name in VOL3_REQUIRED_SYMBOLS
            assert name not in CRITICAL_SYMBOLS


def _minimal_isf(symbols: dict[str, dict[str, int]]) -> dict[str, object]:
    return {
        "metadata": {"format": "6.2.0"},
        "base_types": {},
        "user_types": {},
        "enums": {},
        "symbols": symbols,
    }


def _isf_with(
    *,
    user_types: dict[str, object] | None = None,
    symbols: dict[str, dict[str, object]] | None = None,
) -> dict[str, object]:
    """Like `_minimal_isf`, but also lets a caller populate `user_types`.

    `_minimal_isf` only takes `symbols`, which is enough for the
    symbol-only checks above but not for the struct/field checks below --
    left untouched rather than widened, since every existing test already
    depends on its narrower signature.
    """
    isf = _minimal_isf(symbols or {})
    isf["user_types"] = user_types or {}
    return isf


class TestValidatorReportsTheWiderList:
    def test_a_missing_critical_symbol_is_named_in_a_warning(self) -> None:
        result = validate_isf(_minimal_isf({}), check_schema=False)
        assert any("Missing critical symbol: init_mm" in w for w in result.warnings)

    def test_present_symbols_are_not_warned_about(self) -> None:
        symbols = {name: {"address": 0x1000} for name in CRITICAL_SYMBOLS}
        result = validate_isf(_minimal_isf(symbols), check_schema=False)
        assert not any("Missing critical symbol" in w for w in result.warnings)

    def test_the_absence_is_a_warning_and_not_a_failure(self) -> None:
        """A profile missing data symbols is still usable for the plugins that
        never read them, so this reports rather than rejects."""
        result = validate_isf(_minimal_isf({}), check_schema=False)
        assert not any("critical symbol" in e for e in result.errors)


class TestPrintkAlternativesConverged:
    """R36: a partial legacy printk trio used to pass silently.

    `_PRINTK_ALTERNATIVES` excluded all six names unconditionally, so a
    profile with e.g. `log_first_idx` but not `log_next_idx`/`clear_idx` (and
    no `prb`) was accepted with no warning even though
    `unsatisfied_required_symbols` already flags exactly this case. These
    tests pin the fix: a partial answer now warns, a complete answer -- either
    side of the alternation -- does not.
    """

    def test_a_partial_legacy_trio_is_flagged(self) -> None:
        symbols = {"log_first_idx": {"address": 0x1000}}
        result = validate_isf(_minimal_isf(symbols), check_schema=False)
        assert any("Missing critical symbol: log_next_idx" in w for w in result.warnings)
        assert any("Missing critical symbol: clear_idx" in w for w in result.warnings)

    def test_a_partial_legacy_trio_never_names_prb(self) -> None:
        """R36 regression: a flat `group - present` difference also reported
        `prb` as missing here, even though `log_first_idx`'s presence is
        evidence the kernel predates the ring buffer and was never going to
        have `prb`. The two earlier assertions only checked the real names
        were present, never that this spurious third name was absent -- which
        is exactly how the bug shipped unnoticed.
        """
        symbols = {"log_first_idx": {"address": 0x1000}}
        result = validate_isf(_minimal_isf(symbols), check_schema=False)
        assert not any("prb" in w for w in result.warnings)

    def test_prb_alone_is_not_flagged(self) -> None:
        symbols = {"prb": {"address": 0x1000}}
        result = validate_isf(_minimal_isf(symbols), check_schema=False)
        assert not any(
            "log_first_idx" in w or "log_next_idx" in w or "clear_idx" in w or "prb" in w
            for w in result.warnings
        )

    def test_a_complete_legacy_trio_is_not_flagged(self) -> None:
        symbols = {
            name: {"address": 0x1000}
            for name in ("log_first_idx", "log_next_idx", "clear_idx")
        }
        result = validate_isf(_minimal_isf(symbols), check_schema=False)
        assert not any(
            "log_first_idx" in w or "log_next_idx" in w or "clear_idx" in w or "prb" in w
            for w in result.warnings
        )

    def test_no_printk_symbols_at_all_is_not_newly_flagged(self) -> None:
        """Nothing attempted, nothing to judge -- unchanged from before R36."""
        result = validate_isf(_minimal_isf({}), check_schema=False)
        assert not any(
            "log_first_idx" in w or "log_next_idx" in w or "clear_idx" in w or "prb" in w
            for w in result.warnings
        )


class TestDtbAlternativesLeftUnconverged:
    """R36 explicitly forbids converging the DTB half the way printk was.

    Regression guards: an ARM64-shaped profile carrying only `swapper_pg_dir`,
    and an x86_64-shaped profile carrying only `init_top_pgt`, must each stay
    free of the "No DTB symbol found" warning. `validate_isf` takes no
    `ArchDefinition`, so making `swapper_pg_dir` critical the way the printk
    fix treats a partial trio would warn on the 12 of 16 ground-truth x86_64
    profiles that correctly lack it.
    """

    def test_arm64_shaped_profile_with_only_swapper_pg_dir_has_no_dtb_warning(
        self,
    ) -> None:
        symbols = {"swapper_pg_dir": {"address": 0x1000}}
        result = validate_isf(_minimal_isf(symbols), check_schema=False)
        assert not any("DTB" in w for w in result.warnings)

    def test_x86_64_shaped_profile_with_only_init_top_pgt_has_no_dtb_warning(
        self,
    ) -> None:
        symbols = {"init_top_pgt": {"address": 0x1000}}
        result = validate_isf(_minimal_isf(symbols), check_schema=False)
        assert not any("DTB" in w for w in result.warnings)

    def test_no_dtb_symbol_at_all_is_flagged(self) -> None:
        """R37: the positive case the two negatives above were guarding.

        Nothing here excused the warning site itself from silently
        disappearing -- both existing tests in this class only assert a
        warning's absence, so deleting the whole check would still pass them.
        """
        result = validate_isf(_minimal_isf({}), check_schema=False)
        assert any("No DTB symbol found" in w for w in result.warnings)


class TestCriticalStructsPinned:
    """R37: `CRITICAL_STRUCTS` had no test naming any of its members, so
    dropping one -- or the whole tuple -- would not fail anything here.
    Mirrors `TestCriticalSymbolsAreDerived`'s pin on `CRITICAL_SYMBOLS`.
    """

    def test_the_core_process_types_are_critical(self) -> None:
        assert {"task_struct", "mm_struct", "list_head"} <= set(CRITICAL_STRUCTS)


class TestMissingCriticalStructWarning:
    """R37: the per-struct warning at isf_validator.py:399 had no test
    asserting on the warning text itself, so a profile could lose the
    struct name from the message -- or the whole loop could be deleted --
    without failing anything.
    """

    def test_a_missing_critical_struct_is_named_in_a_warning(self) -> None:
        result = validate_isf(_isf_with(user_types={}), check_schema=False)
        assert "Missing critical struct: task_struct" in result.warnings

    def test_present_structs_are_not_warned_about(self) -> None:
        user_types = {
            name: {"kind": "struct", "size": 0, "fields": {}}
            for name in CRITICAL_STRUCTS
        }
        result = validate_isf(_isf_with(user_types=user_types), check_schema=False)
        assert not any("Missing critical struct" in w for w in result.warnings)


class TestTaskStructMissingFieldWarning:
    """R37: the per-field warning at isf_validator.py:432 had no test
    asserting on the field name, so `task_struct missing field: comm` could
    silently become a generic message -- or vanish -- unnoticed.
    """

    @staticmethod
    def _task_struct(field_names: tuple[str, ...]) -> dict[str, object]:
        fields = {
            name: {"offset": offset, "type": {"kind": "base", "name": "int"}}
            for offset, name in enumerate(field_names)
        }
        return {"task_struct": {"kind": "struct", "size": 0, "fields": fields}}

    def test_a_missing_essential_field_is_named_in_a_warning(self) -> None:
        user_types = self._task_struct(("pid", "tasks", "mm", "tgid"))
        result = validate_isf(_isf_with(user_types=user_types), check_schema=False)
        assert "task_struct missing field: comm" in result.warnings

    def test_all_essential_fields_present_are_not_warned_about(self) -> None:
        user_types = self._task_struct(TASK_STRUCT_ESSENTIAL_FIELDS)
        result = validate_isf(_isf_with(user_types=user_types), check_schema=False)
        assert not any("task_struct missing field" in w for w in result.warnings)


class TestLinuxBannerConstantDataWarning:
    """R37: the constant_data warning at isf_validator.py:436-438 had no test,
    so it could be deleted -- or its exact wording, which Vol3's banner
    matching depends on, could drift -- without failing anything.
    """

    def test_banner_without_constant_data_is_flagged(self) -> None:
        symbols = {"linux_banner": {"address": 1}}
        result = validate_isf(_minimal_isf(symbols), check_schema=False)
        assert (
            "linux_banner symbol has unusable constant_data (no constant_data) "
            "\u2014 needed for Vol3 banner matching" in result.warnings
        )

    @pytest.mark.parametrize(
        ("value", "reason"),
        [
            ("", "constant_data is empty"),
            (0, "constant_data is not a string"),
            ("not base64!!", "constant_data is not valid base64"),
            ("!!!!", "constant_data decodes to no bytes"),
        ],
    )
    def test_a_present_but_unusable_constant_data_is_flagged(
        self, value: object, reason: str
    ) -> None:
        """T4: the warning is the same predicate as the hard readiness gate.

        Volatility's `LinuxIdentifier.get_identifier` guards on ``if
        linux_banner:``, so an empty string is rejected exactly as absence is;
        a warning that only tested key presence would call three of these four
        profiles fine.
        """
        symbols = {"linux_banner": {"address": 1, "constant_data": value}}
        result = validate_isf(_minimal_isf(symbols), check_schema=False)
        assert any(reason in warning for warning in result.warnings)

    def test_banner_with_constant_data_is_not_flagged(self) -> None:
        symbols = {
            "linux_banner": {"address": 1, "constant_data": "TGludXggdmVyc2lvbg=="}
        }
        result = validate_isf(_minimal_isf(symbols), check_schema=False)
        assert not any("constant_data" in w for w in result.warnings)
