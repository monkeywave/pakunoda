"""A9: Property tests for ISFExtractor._extract_kernel_version.

FU-2 was a silent bug class: the production extractor returned empty
string on inputs the calling code wasn't expecting, and downstream
substring-match logic happily collapsed an empty string into
``"" in <anything> -> True``. The fix in A1 hardened the consumers,
but the extractor itself remains the load-bearing source of GT
versions for every paper table.

This module fuzzes the extractor with Hypothesis-generated metadata
dicts and asserts agreement against a deliberately independent
reference implementation. Any divergence between the two is a candidate
for a future FU-2-class silent bug.

Reference implementation contract:
    - Input: arbitrary dict (well-formed or not)
    - Never raises
    - Returns the substring after "Linux version " from
      ``metadata["linux"]["banner"]``, OR
    - The substring after "vmlinux-" from any
      ``metadata["linux"]["symbols"][i]["name"]``, OR
    - "" if neither matches
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from pakunoda.research.hmm.training.extractor import ISFExtractor


# ---------------------------------------------------------------------------
# Reference implementation (independent of ISFExtractor)
# ---------------------------------------------------------------------------


def _ref_extract_kernel_version(metadata: Any) -> str:
    """Independent reference implementation for cross-checking.

    Deliberately written in a different style (explicit loops, defensive
    type checks, no class). If this function and the production one
    disagree on any random input, that's a sign of a silent bug class.
    """
    if not isinstance(metadata, dict):
        return ""

    linux_section = metadata.get("linux")
    if not isinstance(linux_section, dict):
        return ""

    # Path 1: Linux banner regex
    banner = linux_section.get("banner")
    if isinstance(banner, str) and banner:
        # Search for "Linux version " followed by a non-space token
        marker = "Linux version "
        idx = banner.find(marker)
        if idx >= 0:
            tail = banner[idx + len(marker):]
            # Take everything up to first whitespace
            end = 0
            while end < len(tail) and not tail[end].isspace():
                end += 1
            if end > 0:
                return tail[:end]

    # Path 2: vmlinux symbol fallback
    symbols = linux_section.get("symbols")
    if isinstance(symbols, list):
        vmlinux_re = re.compile(r"vmlinux-(\S+)")
        for sym in symbols:
            if not isinstance(sym, dict):
                continue
            name = sym.get("name")
            if not isinstance(name, str):
                continue
            match = vmlinux_re.search(name)
            if match:
                return match.group(1)

    return ""


# ---------------------------------------------------------------------------
# Hypothesis strategies for ISF-shaped metadata
# ---------------------------------------------------------------------------


# Plausible kernel version tokens (no whitespace).
_kernel_version = st.from_regex(
    r"\A[0-9]\.[0-9]+\.[0-9]+(-[a-zA-Z0-9._-]+)?\Z",
    fullmatch=True,
)


@st.composite
def _well_formed_banner_metadata(draw: Any) -> dict[str, Any]:
    """Build a metadata dict with a well-formed Linux banner."""
    version = draw(_kernel_version)
    distro = draw(st.sampled_from(["Ubuntu", "Debian", "RedHat", "SUSE", "Arch"]))
    extra = draw(st.text(
        alphabet="abcdefghijklmnopqrstuvwxyz0123456789 ./",
        min_size=0,
        max_size=80,
    ))
    banner = f"Linux version {version} ({distro}) {extra}"
    return {"linux": {"banner": banner}}


@st.composite
def _vmlinux_symbol_metadata(draw: Any) -> dict[str, Any]:
    """Build a metadata dict with no banner but a vmlinux-* symbol fallback."""
    version = draw(_kernel_version)
    sym_count = draw(st.integers(min_value=0, max_value=5))
    decoy_syms = [
        {"name": f"random_symbol_{i}", "address": i * 8}
        for i in range(sym_count)
    ]
    decoy_syms.append({"name": f"vmlinux-{version}", "address": 0xFFFF_8000})
    return {"linux": {"symbols": decoy_syms}}


@st.composite
def _arbitrary_metadata(draw: Any) -> Any:
    """Build a maximally messy metadata structure to fuzz robustness."""
    # Random shape: dict, list, str, int, None, nested
    return draw(st.recursive(
        st.one_of(
            st.none(),
            st.booleans(),
            st.integers(),
            st.text(max_size=50),
        ),
        lambda children: st.one_of(
            st.lists(children, max_size=5),
            st.dictionaries(
                st.text(min_size=1, max_size=10),
                children,
                max_size=5,
            ),
        ),
        max_leaves=10,
    ))


# ---------------------------------------------------------------------------
# Property tests
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def extractor() -> ISFExtractor:
    return ISFExtractor()


class TestPropertyAgreement:
    """Production and reference implementations must agree on every input."""

    @given(metadata=_well_formed_banner_metadata())
    @settings(max_examples=200, deadline=None)
    def test_banner_path_agreement(
        self, extractor: ISFExtractor, metadata: dict[str, Any]
    ) -> None:
        prod = extractor._extract_kernel_version(metadata)
        ref = _ref_extract_kernel_version(metadata)
        assert prod == ref, f"divergence on banner metadata: prod={prod!r} ref={ref!r}"
        # Banner path must yield non-empty
        assert prod, "well-formed banner must yield a non-empty version"

    @given(metadata=_vmlinux_symbol_metadata())
    @settings(max_examples=200, deadline=None)
    def test_vmlinux_fallback_agreement(
        self, extractor: ISFExtractor, metadata: dict[str, Any]
    ) -> None:
        prod = extractor._extract_kernel_version(metadata)
        ref = _ref_extract_kernel_version(metadata)
        assert prod == ref, (
            f"divergence on vmlinux symbol fallback: prod={prod!r} ref={ref!r}"
        )
        assert prod, "vmlinux symbol fallback must yield a non-empty version"

    @given(metadata=_arbitrary_metadata())
    @settings(
        max_examples=1000,
        deadline=None,
        suppress_health_check=[HealthCheck.too_slow],
    )
    def test_arbitrary_metadata_agreement_and_no_exceptions(
        self, extractor: ISFExtractor, metadata: Any
    ) -> None:
        # Production must never raise on arbitrary inputs (it accepts a
        # dict[str, Any] but the type system can't actually enforce that
        # at the load site — robustness is mandatory).
        if not isinstance(metadata, dict):
            # The production signature says dict[str, Any]; we only feed
            # non-dicts to the reference and assert THAT returns "".
            assert _ref_extract_kernel_version(metadata) == ""
            return

        prod = extractor._extract_kernel_version(metadata)
        ref = _ref_extract_kernel_version(metadata)
        assert prod == ref, (
            f"divergence on arbitrary metadata: input={metadata!r} "
            f"prod={prod!r} ref={ref!r}"
        )


class TestKnownInputs:
    """Hand-picked regression cases covering every documented edge."""

    def test_empty_metadata(self, extractor: ISFExtractor) -> None:
        assert extractor._extract_kernel_version({}) == ""
        assert _ref_extract_kernel_version({}) == ""

    def test_missing_linux_section(self, extractor: ISFExtractor) -> None:
        assert extractor._extract_kernel_version({"foo": "bar"}) == ""

    def test_empty_banner_no_symbols(self, extractor: ISFExtractor) -> None:
        assert extractor._extract_kernel_version({"linux": {"banner": ""}}) == ""

    def test_real_ubuntu_banner(self, extractor: ISFExtractor) -> None:
        meta = {
            "linux": {
                "banner": (
                    "Linux version 6.14.0-37-generic "
                    "(buildd@bos03-amd64) (gcc-13 ...)"
                )
            }
        }
        assert extractor._extract_kernel_version(meta) == "6.14.0-37-generic"
        assert _ref_extract_kernel_version(meta) == "6.14.0-37-generic"

    def test_vmlinux_symbol_fallback(self, extractor: ISFExtractor) -> None:
        meta = {
            "linux": {
                "banner": "",
                "symbols": [
                    {"name": "init_task", "address": 0xFFFF},
                    {"name": "vmlinux-5.15.0-173", "address": 0xCAFE},
                ],
            }
        }
        assert extractor._extract_kernel_version(meta) == "5.15.0-173"
        assert _ref_extract_kernel_version(meta) == "5.15.0-173"

    def test_fu2_paper_visible_anomaly_does_not_crash(
        self, extractor: ISFExtractor
    ) -> None:
        """The exact metadata that triggered FU-2 must return ''."""
        # The anomaly: ISF metadata from the 6.14 dump had no banner key
        # and no vmlinux symbol — extractor returned "".
        meta = {"linux": {"symbols": [{"name": "init_task"}]}}
        assert extractor._extract_kernel_version(meta) == ""
        assert _ref_extract_kernel_version(meta) == ""
