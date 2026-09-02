"""Banner strings two test modules in this package both need, defined once.

A cross-built banner is the only shape that makes the anchored/unanchored split
observable, so `test_detection` needs it to pin the *reading* and `test_claims`
needs the same bytes to pin what the banner rung makes of that reading. Both
files used to spell it out, and each said in a comment that the other "carries
the same shape" -- a correspondence nothing checked. Changing a hostname in one
file left both suites green and the stated correspondence silently false, which
is the failure a shared definition removes rather than documents.

Only the banners that are genuinely needed on both sides live here. A banner
one module alone uses stays in that module, where its provenance is next to the
assertions it explains.
"""

from __future__ import annotations

__all__ = [
    "CROSS_BUILT_GENERIC_ON_AMD64_BANNER",
    "CROSS_BUILT_I386_ON_AMD64_BANNER",
]

#: A 32-bit Debian kernel cross-built on an amd64 machine. Constructed rather
#: than quoted: no image in the corpus is cross-built, which is exactly why the
#: behaviour here cannot be validated by a corpus pass.
#:
#: ``686`` occupies a whole release component and ``amd64`` only a hostname, so
#: the two tokens disagree and the position of each is what settles which one is
#: about the kernel. The release therefore anchors, the anchored rule settles it
#: and the ``amd64`` host never gets a turn -- the outcome A14 and A19 exist to
#: produce.
#:
#: `test_detection` pins the reading, `test_claims` the rung's MODERATE claim.
CROSS_BUILT_I386_ON_AMD64_BANNER = (
    "Linux version 3.16.0-4-686-pae (debian-kernel@lists.debian.org) "
    "(gcc version 4.8.4 (Debian 4.8.4-1)) "
    "#1 SMP Debian 3.16.7-ckt25-2 (2016-04-08) buildd@x86-csail-01-amd64"
)

#: The same hazard where no anchored rule can reach it. Ubuntu named its 32-bit
#: kernels ``-generic`` exactly as it named its 64-bit ones, so the release
#: carries no flavour to anchor, no anchored rule can reach these bytes, and the
#: ``amd64`` in ``buildd@lcy02-amd64-083`` is all that is left to read.
#:
#: The reading is therefore unanchored, and it says as much about the machine
#: that compiled the kernel as about the kernel. This is the banner shape that
#: still answers wrongly, and the WEAK marking is the only thing standing
#: between it and the cascade.
#:
#: `test_detection` pins the reading, `test_claims` the WEAK claim it becomes.
CROSS_BUILT_GENERIC_ON_AMD64_BANNER = (
    "Linux version 4.15.0-212-generic (buildd@lcy02-amd64-083) "
    "(gcc version 7.5.0 (Ubuntu 7.5.0-3ubuntu1~18.04)) "
    "#223-Ubuntu SMP Tue Apr 18 12:00:00 UTC 2023"
)
