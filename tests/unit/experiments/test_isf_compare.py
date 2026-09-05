"""Unit tests for `experiments/isf_compare.py`.

The script exists because a literal ISF diff reports confident nonsense, so the
tests that matter are the ones that pin the *reconciliations*: two profiles that
differ only in how they spell an anonymous type, a base type, a typedef or an
array shape must compare as agreeing, and two profiles that genuinely disagree
must not. Each such case is built as a minimal synthetic pair where the correct
answer is known by construction rather than by measurement.
"""

from __future__ import annotations

import json
import lzma
import sys
from pathlib import Path
from typing import Any

import isf_compare
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

from isf_compare import (
    ShapeContext,
    base_signatures,
    candidate_stems,
    canonical_member_name,
    canonical_shape,
    check_gates,
    classify_reference_only,
    classify_type_agreement,
    compare_base_types,
    compare_enums,
    compare_profiles,
    compare_symbols,
    is_anonymous_type,
    is_hollow,
    load_isf,
    main,
    match_anonymous_types,
)

from pakunoda.core.constants import encode_banner_constant_data  # noqa: E402

BANNER = "Linux version 6.12.48-test (nobody@example) #1 SMP\n\x00"


def _banner_symbol() -> dict[str, Any]:
    """A `linux_banner` symbol carrying the release, as ISF 6.2.0 requires."""
    return {
        "address": 0xFFFFFFFF82193200,
        "type": {"kind": "array", "count": 0, "subtype": {"kind": "base", "name": "char"}},
        "constant_data": encode_banner_constant_data(BANNER.encode()),
    }


def _isf(
    *,
    user_types: dict[str, Any] | None = None,
    base_types: dict[str, Any] | None = None,
    enums: dict[str, Any] | None = None,
    symbols: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A minimal but schema-shaped ISF profile."""
    defaults = {
        "int": {"size": 4, "signed": True, "kind": "int", "endian": "little"},
        "char": {"size": 1, "signed": True, "kind": "char", "endian": "little"},
        "void": {"size": 0, "signed": False, "kind": "void", "endian": "little"},
    }
    return {
        "metadata": {"format": "6.2.0", "producer": {"name": "test", "version": "0"}},
        "base_types": base_types if base_types is not None else defaults,
        "user_types": user_types or {},
        "enums": enums or {},
        "symbols": {"linux_banner": _banner_symbol(), **(symbols or {})},
    }


def _struct(size: int, fields: dict[str, Any]) -> dict[str, Any]:
    """A `user_types` entry."""
    return {"kind": "struct", "size": size, "fields": fields}


def _member(offset: int, node: dict[str, Any]) -> dict[str, Any]:
    """A struct member at a given offset."""
    return {"offset": offset, "type": node}


def _write(tmp_path: Any, name: str, isf: dict[str, Any]) -> Any:
    """Write an ISF to disk and return its path."""
    path = tmp_path / name
    path.write_text(json.dumps(isf), encoding="utf-8")
    return path


def _ctx(isf: dict[str, Any], *, sign_blind: bool = False) -> ShapeContext:
    """A shape context over one profile with no anonymous reconciliation."""
    return ShapeContext(
        base_signatures(isf["base_types"], sign_blind=sign_blind), {}, isf["user_types"]
    )


# --------------------------------------------------------------------------
# Loading and profile facts
# --------------------------------------------------------------------------


def test_load_isf_reads_plain_json(tmp_path: Any) -> None:
    path = _write(tmp_path, "a.json", _isf())
    assert load_isf(path)["metadata"]["format"] == "6.2.0"


def test_load_isf_reads_xz(tmp_path: Any) -> None:
    path = tmp_path / "a.json.xz"
    with lzma.open(path, "wt", encoding="utf-8") as handle:
        json.dump(_isf(), handle)
    assert load_isf(path)["metadata"]["format"] == "6.2.0"


def test_load_isf_rejects_non_object_root(tmp_path: Any) -> None:
    path = tmp_path / "bad.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ValueError, match="expected object"):
        load_isf(path)


def test_profile_facts_carry_the_banner_release(tmp_path: Any) -> None:
    """The banner parser itself is `isf_agreement`'s and pinned by its own tests;
    what this module owns is that `profile_facts` actually reaches for it."""
    path = _write(tmp_path, "a.json", _isf())
    assert isf_compare.profile_facts(path, _isf()).banner_release == "6.12.48-test"


def test_profile_facts_report_no_release_without_a_banner(tmp_path: Any) -> None:
    isf = _isf()
    del isf["symbols"]["linux_banner"]
    path = _write(tmp_path, "a.json", isf)
    assert isf_compare.profile_facts(path, isf).banner_release is None


@pytest.mark.parametrize(
    ("definition", "expected"),
    [
        ({"kind": "struct", "size": 0, "fields": {}}, True),
        ({"kind": "struct", "size": 8, "fields": {}}, False),
        ({"kind": "struct", "size": 0, "fields": {"a": {}}}, False),
    ],
)
def test_is_hollow(definition: dict[str, Any], expected: bool) -> None:
    assert is_hollow(definition) is expected


# --------------------------------------------------------------------------
# Name canonicalisation
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("unnamed_0027592d", True),
        ("unnamed_ABCD1234", True),
        ("task_struct", False),
        ("unnamed_x", False),
    ],
)
def test_is_anonymous_type(name: str, expected: bool) -> None:
    assert is_anonymous_type(name) is expected


def test_canonical_member_name_collapses_synthesised_members() -> None:
    assert canonical_member_name("unnamed_field_17") == canonical_member_name("unnamed_field_a")
    assert canonical_member_name("pgd") == "pgd"


def test_base_signatures_make_long_and_long_int_equivalent() -> None:
    base = {
        "long": {"size": 8, "signed": True, "kind": "int"},
        "long int": {"size": 8, "signed": True, "kind": "int"},
        "unsigned int": {"size": 4, "signed": False, "kind": "int"},
    }
    signatures = base_signatures(base, sign_blind=False)
    assert signatures["long"] == signatures["long int"]
    assert signatures["long"] != signatures["unsigned int"]


def test_sign_blind_signatures_absorb_a_signedness_disagreement() -> None:
    strict = base_signatures(
        {"char": {"size": 1, "signed": True, "kind": "char"}}, sign_blind=False
    )
    other = base_signatures(
        {"char": {"size": 1, "signed": False, "kind": "char"}}, sign_blind=False
    )
    assert strict["char"] != other["char"]
    blind = base_signatures({"char": {"size": 1, "signed": True, "kind": "char"}}, sign_blind=True)
    blind_other = base_signatures(
        {"char": {"size": 1, "signed": False, "kind": "char"}}, sign_blind=True
    )
    assert blind["char"] == blind_other["char"]


# --------------------------------------------------------------------------
# Canonical shapes
# --------------------------------------------------------------------------


def test_canonical_shape_flattens_nested_arrays_only_when_asked() -> None:
    isf = _isf()
    ctx = _ctx(isf)
    nested = {
        "kind": "array",
        "count": 2,
        "subtype": {"kind": "array", "count": 4, "subtype": {"kind": "base", "name": "int"}},
    }
    flat = {"kind": "array", "count": 8, "subtype": {"kind": "base", "name": "int"}}
    assert canonical_shape(nested, ctx) != canonical_shape(flat, ctx)
    assert canonical_shape(nested, ctx, flatten_arrays=True) == canonical_shape(
        flat, ctx, flatten_arrays=True
    )


def test_canonical_shape_elides_at_the_depth_cap_identically() -> None:
    ctx = _ctx(_isf())
    node: dict[str, Any] = {"kind": "base", "name": "int"}
    for _ in range(40):
        node = {"kind": "pointer", "subtype": node}
    assert canonical_shape(node, ctx) == canonical_shape(node, ctx)
    assert "elided" in repr(canonical_shape(node, ctx))


def test_canonical_shape_degrades_on_unknown_kinds_rather_than_raising() -> None:
    ctx = _ctx(_isf())
    assert canonical_shape({"kind": "future_kind"}, ctx) == ("opaque", "future_kind")
    assert canonical_shape(None, ctx) == ("absent",)


def test_unpaired_anonymous_types_do_not_compare_equal_to_each_other() -> None:
    """A shared placeholder would make every unpaired anonymous type identical."""
    ctx = _ctx(_isf())
    left = canonical_shape({"kind": "struct", "name": "unnamed_aaaa1111"}, ctx)
    right = canonical_shape({"kind": "struct", "name": "unnamed_bbbb2222"}, ctx)
    assert left != right


# --------------------------------------------------------------------------
# Anonymous reconciliation
# --------------------------------------------------------------------------


def test_match_anonymous_types_pairs_structurally_identical_types() -> None:
    left = {"unnamed_aaaa1111": _struct(4, {"x": _member(0, {"kind": "base", "name": "int"})})}
    right = {"unnamed_bbbb2222": _struct(4, {"x": _member(0, {"kind": "base", "name": "int"})})}
    isf = _isf()
    cand, ref = match_anonymous_types(left, right, _ctx(isf), _ctx(isf))
    assert cand["unnamed_aaaa1111"] == ref["unnamed_bbbb2222"]


def test_match_anonymous_types_refuses_unequal_group_sizes() -> None:
    body = _struct(4, {"x": _member(0, {"kind": "base", "name": "int"})})
    left = {"unnamed_aaaa1111": body, "unnamed_aaaa2222": body}
    right = {"unnamed_bbbb1111": body}
    isf = _isf()
    cand, ref = match_anonymous_types(left, right, _ctx(isf), _ctx(isf))
    assert cand == {} and ref == {}


def test_match_anonymous_types_pairs_equal_sized_tie_groups() -> None:
    body = _struct(4, {"x": _member(0, {"kind": "base", "name": "int"})})
    left = {"unnamed_aaaa1111": body, "unnamed_aaaa2222": body}
    right = {"unnamed_bbbb1111": body, "unnamed_bbbb2222": body}
    isf = _isf()
    cand, ref = match_anonymous_types(left, right, _ctx(isf), _ctx(isf))
    assert len(cand) == 2
    assert set(cand.values()) == set(ref.values())


def test_match_anonymous_types_is_deterministic() -> None:
    body = _struct(4, {"x": _member(0, {"kind": "base", "name": "int"})})
    left = {"unnamed_aaaa1111": body, "unnamed_aaaa2222": body}
    right = {"unnamed_bbbb1111": body, "unnamed_bbbb2222": body}
    isf = _isf()
    first = match_anonymous_types(left, right, _ctx(isf), _ctx(isf))
    second = match_anonymous_types(left, right, _ctx(isf), _ctx(isf))
    assert first == second


# --------------------------------------------------------------------------
# The relaxation ladder
# --------------------------------------------------------------------------


def _rungs(cand_isf: dict[str, Any], ref_isf: dict[str, Any]) -> Any:
    """Build the rung contexts for two synthetic profiles."""
    return isf_compare._build_contexts(
        cand_isf["base_types"], ref_isf["base_types"], cand_isf["user_types"], ref_isf["user_types"]
    )


def test_identical_descriptors_classify_as_exact() -> None:
    isf = _isf()
    node = {"kind": "base", "name": "int"}
    assert classify_type_agreement(node, dict(node), _rungs(isf, isf)) == "exact"


def test_base_spelling_difference_classifies_as_base_alias() -> None:
    long_int = {"size": 8, "signed": True, "kind": "int", "endian": "little"}
    cand = _isf(base_types={"long": long_int, "void": {"size": 0, "kind": "void"}})
    ref = _isf(base_types={"long int": long_int, "void": {"size": 0, "kind": "void"}})
    verdict = classify_type_agreement(
        {"kind": "base", "name": "long"}, {"kind": "base", "name": "long int"}, _rungs(cand, ref)
    )
    assert verdict == "base_alias"


def test_signedness_difference_classifies_as_base_signedness() -> None:
    """Differently-spelled base types that agree on everything but `signed`."""
    cand = _isf(base_types={"char": {"size": 1, "signed": True, "kind": "char"}})
    ref = _isf(base_types={"plain char": {"size": 1, "signed": False, "kind": "char"}})
    verdict = classify_type_agreement(
        {"kind": "base", "name": "char"}, {"kind": "base", "name": "plain char"}, _rungs(cand, ref)
    )
    assert verdict == "base_signedness"


def test_an_identical_base_reference_is_exact_even_when_the_definitions_differ() -> None:
    """`char` against `char` is the same descriptor; the disagreement is section-level."""
    cand = _isf(base_types={"char": {"size": 1, "signed": True, "kind": "char"}})
    ref = _isf(base_types={"char": {"size": 1, "signed": False, "kind": "char"}})
    node = {"kind": "base", "name": "char"}
    assert classify_type_agreement(node, dict(node), _rungs(cand, ref)) == "exact"
    parity = compare_base_types(cand["base_types"], ref["base_types"], referenced={"char"})
    assert parity.disagreements == (("char", "signed", True, False),)


def test_anonymous_naming_difference_classifies_as_anonymous_naming() -> None:
    body = _struct(4, {"x": _member(0, {"kind": "base", "name": "int"})})
    cand = _isf(user_types={"unnamed_aaaa1111": body})
    ref = _isf(user_types={"unnamed_bbbb2222": body})
    verdict = classify_type_agreement(
        {"kind": "struct", "name": "unnamed_aaaa1111"},
        {"kind": "struct", "name": "unnamed_bbbb2222"},
        _rungs(cand, ref),
    )
    assert verdict == "anonymous_naming"


def test_array_shape_difference_classifies_as_array_shape() -> None:
    isf = _isf()
    nested = {
        "kind": "array",
        "count": 2,
        "subtype": {"kind": "array", "count": 4, "subtype": {"kind": "base", "name": "int"}},
    }
    flat = {"kind": "array", "count": 8, "subtype": {"kind": "base", "name": "int"}}
    assert classify_type_agreement(nested, flat, _rungs(isf, isf)) == "array_shape"


def test_typedef_spelling_difference_classifies_as_typedef_alias() -> None:
    body = _struct(8, {"counter": _member(0, {"kind": "base", "name": "int"})})
    cand = _isf(user_types={"atomic_long_t": body})
    ref = _isf(user_types={"atomic64_t": body})
    verdict = classify_type_agreement(
        {"kind": "struct", "name": "atomic_long_t"},
        {"kind": "struct", "name": "atomic64_t"},
        _rungs(cand, ref),
    )
    assert verdict == "typedef_alias"


def test_an_unpairable_anonymous_type_is_undecided_not_a_mismatch() -> None:
    """Two anonymous types the matcher cannot pair are unknown, not different.

    The groups are deliberately unequal in size so no bijection exists, which
    is exactly the situation where blaming the profiles would be wrong.
    """
    body = _struct(4, {"x": _member(0, {"kind": "base", "name": "int"})})
    cand = _isf(user_types={"unnamed_aaaa1111": body, "unnamed_aaaa2222": body})
    ref = _isf(user_types={"unnamed_bbbb1111": body})
    rungs = _rungs(cand, ref)
    assert rungs.anon_matched == 0
    verdict = classify_type_agreement(
        {"kind": "struct", "name": "unnamed_aaaa1111"},
        {"kind": "struct", "name": "unnamed_bbbb1111"},
        rungs,
    )
    assert verdict == "unresolved_anonymous"


def test_the_wildcard_does_not_excuse_a_real_difference() -> None:
    """An unpairable anonymous type against a named struct is still a mismatch."""
    body = _struct(4, {"x": _member(0, {"kind": "base", "name": "int"})})
    cand = _isf(user_types={"unnamed_aaaa1111": body, "unnamed_aaaa2222": body})
    ref = _isf(user_types={"unnamed_bbbb1111": body, "task_struct": body})
    verdict = classify_type_agreement(
        {"kind": "struct", "name": "unnamed_aaaa1111"},
        {"kind": "struct", "name": "task_struct"},
        _rungs(cand, ref),
    )
    assert verdict == "mismatch"


def test_a_genuine_layout_difference_still_classifies_as_mismatch() -> None:
    cand = _isf(
        user_types={"thing": _struct(8, {"a": _member(0, {"kind": "base", "name": "int"})})}
    )
    ref = _isf(
        user_types={"other": _struct(64, {"z": _member(0, {"kind": "base", "name": "char"})})}
    )
    verdict = classify_type_agreement(
        {"kind": "struct", "name": "thing"}, {"kind": "struct", "name": "other"}, _rungs(cand, ref)
    )
    assert verdict == "mismatch"


# --------------------------------------------------------------------------
# Section comparisons
# --------------------------------------------------------------------------


def test_compare_base_types_lists_field_disagreements_and_unused_extras() -> None:
    cand = {
        "char": {"size": 1, "signed": True, "kind": "char"},
        "long": {"size": 8, "signed": True, "kind": "int"},
    }
    ref = {"char": {"size": 1, "signed": False, "kind": "char"}}
    parity = compare_base_types(cand, ref, referenced=set())
    assert parity.disagreements == (("char", "signed", True, False),)
    assert parity.only_candidate == ("long",)
    assert parity.unreferenced_candidate_extras == ("long",)


def test_compare_base_types_does_not_flag_a_referenced_extra() -> None:
    cand = {"long": {"size": 8, "signed": True, "kind": "int"}}
    parity = compare_base_types(cand, {}, referenced={"long"})
    assert parity.only_candidate == ("long",)
    assert parity.unreferenced_candidate_extras == ()


def test_compare_enums_treats_signedness_as_representation_not_value() -> None:
    cand = {
        "e": {"size": 8, "base": "long long unsigned int", "constants": {"A": 18446744073709551488}}
    }
    ref = {"e": {"size": 8, "base": "long int", "constants": {"A": -128}}}
    parity = compare_enums(cand, ref, anon_matched=0)
    assert parity.exact_matches == 0
    assert parity.bitpattern_matches == 1


def test_compare_enums_reports_a_real_constant_difference() -> None:
    cand = {"e": {"size": 4, "base": "unsigned int", "constants": {"A": 1}}}
    ref = {"e": {"size": 4, "base": "unsigned int", "constants": {"A": 2}}}
    parity = compare_enums(cand, ref, anon_matched=0)
    assert parity.bitpattern_matches == 0
    assert parity.disagreements == (("e", "constants"),)


# --------------------------------------------------------------------------
# Symbols
# --------------------------------------------------------------------------


def test_candidate_stems_finds_compiler_suffixed_names() -> None:
    assert candidate_stems(["__key.0", "__key.1", "plain", "a.b"]) == {"__key"}


@pytest.mark.parametrize(
    ("name", "address", "expected"),
    [
        ("anything", 0, "no_address"),
        ("__pfx_vfs_statx", 0x1000, "pfx_padding"),
        ("__kstrtab_foo", 0x1000, "export_bookkeeping"),
        ("__crc_foo", 0x1000, "export_bookkeeping"),
        ("__UNIQUE_ID_ddebug1", 0x1000, "unique_id"),
        (".LC0", 0x1000, "assembler_local"),
        ("$x", 0x1000, "assembler_local"),
        ("__exitcall_foo", 0x1000, "discarded_section"),
        ("__key", 0x1000, "ghost_stem"),
        ("genuinely_absent", 0x1000, "other"),
    ],
)
def test_classify_reference_only_buckets(name: str, address: int, expected: str) -> None:
    assert classify_reference_only(name, {"address": address}, {"__key"}) == expected


def test_compare_symbols_reports_a_constant_relocation_as_the_modal_delta() -> None:
    void = {"kind": "base", "name": "void"}
    cand = {f"s{i}": {"address": 0x2000 + i, "type": void} for i in range(10)}
    ref = {f"s{i}": {"address": 0x1000 + i, "type": void} for i in range(10)}
    parity = compare_symbols(cand, ref, _rungs(_isf(), _isf()))
    assert parity.modal_delta == 0x1000
    assert parity.modal_delta_matches == 10
    assert parity.address_matches == 0


def test_compare_symbols_counts_typing_recall_and_precision() -> None:
    void = {"kind": "base", "name": "void"}
    typed = {"kind": "struct", "name": "task_struct"}
    cand = {"a": {"address": 1, "type": typed}, "b": {"address": 2, "type": void}}
    ref = {"a": {"address": 1, "type": typed}, "b": {"address": 2, "type": typed}}
    parity = compare_symbols(cand, ref, _rungs(_isf(), _isf()))
    assert parity.shared_reference_typed == 2
    assert parity.type_recall_matches == 1
    assert parity.type_precision_matches == 1
    assert parity.fabricated_types == 0


def test_compare_symbols_counts_a_type_the_reference_lacks_as_fabricated() -> None:
    void = {"kind": "base", "name": "void"}
    cand = {"a": {"address": 1, "type": {"kind": "struct", "name": "task_struct"}}}
    ref = {"a": {"address": 1, "type": void}}
    parity = compare_symbols(cand, ref, _rungs(_isf(), _isf()))
    assert parity.fabricated_types == 1


def test_compare_symbols_excludes_unreachable_classes_from_the_adjusted_denominator() -> None:
    void = {"kind": "base", "name": "void"}
    cand = {"real": {"address": 0x1000, "type": void}}
    ref = {
        "real": {"address": 0x1000, "type": void},
        "__pfx_real": {"address": 0xFF0, "type": void},
        "no_location": {"address": 0, "type": void},
    }
    parity = compare_symbols(cand, ref, _rungs(_isf(), _isf()))
    assert parity.only_reference_total == 2
    assert parity.reachable_reference == 1


# --------------------------------------------------------------------------
# End to end
# --------------------------------------------------------------------------


def test_profiles_differing_only_in_anonymous_naming_compare_as_agreeing(tmp_path: Any) -> None:
    """The headline property: synthesised names must not manufacture a difference."""
    inner = _struct(4, {"x": _member(0, {"kind": "base", "name": "int"})})
    cand = _isf(
        user_types={
            "unnamed_aaaa1111": inner,
            "holder": _struct(4, {"m": _member(0, {"kind": "struct", "name": "unnamed_aaaa1111"})}),
        }
    )
    ref = _isf(
        user_types={
            "unnamed_bbbb2222": inner,
            "holder": _struct(4, {"m": _member(0, {"kind": "struct", "name": "unnamed_bbbb2222"})}),
        }
    )
    report = compare_profiles(_write(tmp_path, "c.json", cand), _write(tmp_path, "r.json", ref))
    assert report.types.named_only_reference == ()
    assert report.types.anonymous_matched == 1
    assert report.types.subtree_classes.get("mismatch", 0) == 0
    assert report.types.offset_matches == report.types.offset_total == 1


def test_compare_profiles_detects_a_kernel_mismatch(tmp_path: Any) -> None:
    other = _isf()
    other["symbols"]["linux_banner"]["constant_data"] = encode_banner_constant_data(
        b"Linux version 5.4.0-other (nobody@example)\n\x00"
    )
    report = compare_profiles(_write(tmp_path, "c.json", _isf()), _write(tmp_path, "r.json", other))
    assert report.same_kernel is False


def test_compare_profiles_reports_the_same_kernel_when_banners_agree(tmp_path: Any) -> None:
    report = compare_profiles(
        _write(tmp_path, "c.json", _isf()), _write(tmp_path, "r.json", _isf())
    )
    assert report.same_kernel is True


def test_main_refuses_a_kernel_mismatch_unless_overridden(tmp_path: Any) -> None:
    other = _isf()
    other["symbols"]["linux_banner"]["constant_data"] = encode_banner_constant_data(
        b"Linux version 5.4.0-other (nobody@example)\n\x00"
    )
    cand = str(_write(tmp_path, "c.json", _isf()))
    ref = str(_write(tmp_path, "r.json", other))
    assert main([cand, ref, "--no-json"]) == 2
    assert main([cand, ref, "--no-json", "--allow-kernel-mismatch"]) == 0


def test_main_returns_two_for_a_missing_file(tmp_path: Any) -> None:
    assert (
        main([str(tmp_path / "nope.json"), str(_write(tmp_path, "r.json", _isf())), "--no-json"])
        == 2
    )


def test_main_writes_a_stamped_json_artifact(tmp_path: Any) -> None:
    cand = str(_write(tmp_path, "c.json", _isf()))
    ref = str(_write(tmp_path, "r.json", _isf()))
    out = tmp_path / "results"
    assert main([cand, ref, "--output-dir", str(out)]) == 0
    written = list(out.glob("*.json"))
    assert len(written) == 1
    payload = json.loads(written[0].read_text(encoding="utf-8"))
    assert set(payload) == {"timestamp", "commit", "roles", "comparison"}
    assert payload["roles"]["candidate"] == cand


def test_check_gates_fails_below_the_threshold(tmp_path: Any) -> None:
    report = compare_profiles(
        _write(tmp_path, "c.json", _isf()), _write(tmp_path, "r.json", _isf())
    )
    args = isf_compare.parse_args(["c", "r", "--fail-under-critical", "1.0"])
    assert check_gates(report, args) != []


def test_check_gates_passes_when_no_threshold_is_given(tmp_path: Any) -> None:
    report = compare_profiles(
        _write(tmp_path, "c.json", _isf()), _write(tmp_path, "r.json", _isf())
    )
    assert check_gates(report, isf_compare.parse_args(["c", "r"])) == []


def test_render_report_runs_in_both_modes(tmp_path: Any) -> None:
    report = compare_profiles(
        _write(tmp_path, "c.json", _isf()), _write(tmp_path, "r.json", _isf())
    )
    full = isf_compare.render_report(report, brief=False)
    brief = isf_compare.render_report(report, brief=True)
    assert "ISF COMPARISON" in full and "DETAIL" in full
    assert "DETAIL" not in brief
