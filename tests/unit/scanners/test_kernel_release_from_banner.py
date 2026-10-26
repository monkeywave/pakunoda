"""Reading a kernel release out of banner *text*, not out of an image.

`LinuxBannerScanner._scan` already reads the release, but it reads it out of its
own regex group -- a caller holding only the banner string cannot reach that,
and `cli.register_donor` is exactly such a caller: an operator may register a
donor with ``--banner`` and no image at all. `kernel_release_from_banner` gives
that caller the scanner's own `_VERSION_RE` rather than a second copy of the
pattern, which is what keeps the two from drifting.

The releases below are the corpus's, not invented ones. Every trap in this
grammar is a real build: Debian's ``-686-pae`` flavour, Debian backports'
``+bpo`` separator, CentOS's dotted ``.el7.x86_64`` tail, and Ubuntu's plain
``-generic``. The whole release token matters -- a donor selected on the
``X.Y.Z`` prefix alone is a different kernel with the same version number.
"""

from __future__ import annotations

import pytest

from pakunoda.scanners.linux_banner_scanner import kernel_release_from_banner

#: ``(banner, expected release)`` over the four flavour shapes the corpus holds.
REAL_BANNERS = [
    (
        "Linux version 4.19.0-12-686 (debian-kernel@lists.debian.org) "
        "(gcc version 8.3.0 (Debian 8.3.0-6)) #1 SMP Debian 4.19.152-1",
        "4.19.0-12-686",
    ),
    (
        "Linux version 6.1.0-50-686-pae (debian-kernel@lists.debian.org) "
        "(i686-linux-gnu-gcc-12) #1 SMP Debian 6.1.90-1",
        "6.1.0-50-686-pae",
    ),
    (
        "Linux version 2.6.26-2-686 (Debian 2.6.26-26lenny1) (dannf@debian.org) "
        "(gcc version 4.1.3) #1 SMP Thu Nov 25 01:53:57 UTC 2010",
        "2.6.26-2-686",
    ),
    (
        "Linux version 3.10.0-1062.el7.x86_64 (mockbuild@kbuilder.bsys.centos.org) "
        "(gcc version 4.8.5) #1 SMP Wed Sep 25 13:11:30 UTC 2019",
        "3.10.0-1062.el7.x86_64",
    ),
    (
        "Linux version 6.5.0-41-generic (buildd@lcy02-amd64-116) "
        "(x86_64-linux-gnu-gcc-12) #41-Ubuntu SMP",
        "6.5.0-41-generic",
    ),
    (
        "Linux version 6.10.11+bpo-amd64 (debian-kernel@lists.debian.org) #1 SMP",
        "6.10.11+bpo-amd64",
    ),
    (
        # Arista EOS continues the release with a fourth dotted component
        # instead of a dash. Stopping at the third does not just shorten the
        # token, it yields "5.10.165" -- a real but *different* upstream
        # kernel -- so every consumer that compares releases rejects the
        # correct answer. Measured on the vEOS-lab 4.36.1F corpus dump: three
        # valid vmcoreinfo notes were refused for "describing"
        # 5.10.165.Ar-48367454.4361F while the running kernel was believed to
        # be 5.10.165.
        "Linux version 5.10.165.Ar-48367454.4361F "
        "(arastra@dhcp-225-177-8.sjc.aristanetworks.com) (gcc (GCC) 11.3.1) "
        "#1 SMP PREEMPT Tue Jun 9 08:11:29 PDT 2026",
        "5.10.165.Ar-48367454.4361F",
    ),
]


class TestTheReleaseIsReadWhole:
    @pytest.mark.parametrize(("banner", "release"), REAL_BANNERS, ids=lambda v: str(v)[:24])
    def test_a_real_banner_gives_its_whole_release_token(self, banner: str, release: str) -> None:
        """The ABI number and the flavour are part of the answer.

        Truncating to ``6.1.0`` would make every Debian i386 flavour of one
        kernel line indistinguishable, which is what donor selection ranks on.
        """
        assert kernel_release_from_banner(banner) == release

    def test_a_trailing_newline_does_not_reach_the_release(self) -> None:
        """The real ``linux_banner`` ends ``\\n``, and the release is read from
        the front, so the terminator must not become part of it."""
        banner = REAL_BANNERS[0][0] + "\n"
        assert kernel_release_from_banner(banner) == "4.19.0-12-686"

    def test_bytes_and_text_give_the_same_answer(self) -> None:
        """A banner arrives as bytes when carved and as text when typed."""
        banner, release = REAL_BANNERS[0]
        assert kernel_release_from_banner(banner.encode()) == release
        assert kernel_release_from_banner(banner) == release


class TestWhatItDeclines:
    """Abstaining is an answer the caller can act on; a guess is not."""

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "not a kernel banner at all",
            "Linux version",
            "Linux version (gcc version 8.3.0) #1 SMP",
            "Linux version unstable (gcc) #1",
        ],
    )
    def test_text_naming_no_release_answers_none(self, text: str) -> None:
        """`cli.register_donor` turns this None into a refusal naming
        ``--kernel-version``, which is a better outcome than a row whose
        release is a fragment of the compiler string."""
        assert kernel_release_from_banner(text) is None

    def test_a_release_that_is_not_three_dotted_numbers_is_declined(self) -> None:
        """``_VERSION_RE`` requires ``X.Y.Z``. A two-component release is not
        a Linux release, and admitting one would admit half the banner."""
        assert kernel_release_from_banner("Linux version 2.6-686 (gcc) #1") is None

    def test_the_release_is_read_after_the_marker_not_anywhere_in_the_text(self) -> None:
        """A version number in the *compiler* string must not be mistaken for
        the release -- that string carries one on every Debian banner."""
        banner = "Linux version 4.19.0-12-686 (gcc version 8.3.0 (Debian 8.3.0-6)) #1"
        assert kernel_release_from_banner(banner) == "4.19.0-12-686"


class TestAVendorDottedReleaseIsNotTruncated:
    """A fourth dotted component must not be mistaken for the end of the release.

    This is the one case where truncation is actively dangerous rather than
    merely lossy: `5.10.165.Ar-…` truncated to `5.10.165` is still a
    well-formed release string that names a real kernel, so nothing downstream
    can tell the answer is wrong -- it simply matches the wrong thing.
    """

    def test_the_dotted_suffix_survives(self) -> None:
        assert (
            kernel_release_from_banner("Linux version 5.10.165.Ar-48367454.4361F (arastra@x) (gcc)")
            == "5.10.165.Ar-48367454.4361F"
        )

    def test_it_is_not_the_bare_upstream_release(self) -> None:
        """Guards the specific silent-wrong-answer this fixes."""
        assert (
            kernel_release_from_banner("Linux version 5.10.165.Ar-48367454.4361F (arastra@x) (gcc)")
            != "5.10.165"
        )

    def test_a_plain_three_component_release_still_ends_at_the_third(self) -> None:
        """Widening the separator class must not swallow the following text."""
        assert (
            kernel_release_from_banner(
                "Linux version 4.19.91 (root@buildroot) (gcc version 8.4.0) #1 SMP"
            )
            == "4.19.91"
        )

    def test_a_release_followed_by_a_sentence_stops_at_whitespace(self) -> None:
        assert (
            kernel_release_from_banner("Linux version 6.12.94 (openwrt@builder) #0 SMP Fri")
            == "6.12.94"
        )
