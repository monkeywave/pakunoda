#!/usr/bin/env python3
"""Run the cascade over every image with ground truth and diff the answers.

This is the measuring instrument the rest of the roadmap is judged against, so
it reuses the metric code that already exists rather than growing a second
opinion.  ``isf_agreement.compare_isfs`` scores types and symbols against a
paired dwarf2json ISF; ``isf_agreement.compare_symbols`` scores symbols against
any ``{name: {"address": int}}`` mapping, which is what ``system_map`` produces
for a kernel whose DWARF is gone.  Nothing here re-implements either.

What it adds is the three things a comparator cannot know:

*Buckets.*  ``compare_symbols`` answers "of the symbols we emitted, how many are
right".  Ground truth also knows about symbols we did *not* emit, so every
ground-truth symbol is placed in exactly one of `SymbolBuckets`: exact,
present-but-wrong, or absent.  A reconstruction that puts ``init_mm`` at a
linear-map address is wrong in a way an absence is not, and a single "matched"
count hides the difference.

*Coincidence.*  A raw exact-match count does not interpret itself at the low
end.  On ``victoria-v8.memdump.img`` three names match by chance --
``VDSO32_PRELINK`` at ``0x0`` and two neighbours -- because tiny absolute
constants collide with anything.  Every exact count is therefore reported beside
``exact_above_text_floor`` and the size of the largest single delta class.
Neither figure replaces the raw one; they are printed together or not at all.

*Rungs.*  The cascade is a ladder, and a per-dump verdict cannot say which rung
paid for it.  Per-symbol provenance does not exist yet (task T7), but several
rungs already record the names they contributed in their own metadata block, so
those are attributed exactly and everything else is attributed to
`UNATTRIBUTED_RUNG` -- named, counted, and never guessed at.  When T7 lands it
fills the same table without reshaping the artifact.

Two metrics are reported side by side throughout and must never be combined.
*Agreement* asks whether what we recovered is right; *recall* asks how much
there was to recover.  Recall against DWARF is capped by the source kernel's
``CONFIG_KALLSYMS_ALL``: on ``memory.vmem`` this harness measures 99.99 %
agreement and 44.32 % recall from the same run, because pakunoda emits the
120,047 symbols kallsyms publishes while dwarf2json's ISF carries 270,853.  The
gap is a fact about that kernel's kallsyms, not a reconstruction failure.

Usage::

    python experiments/ground_truth_harness.py                 # reuse cached ISFs
    python experiments/ground_truth_harness.py --force-extract # re-run the cascade
    python experiments/ground_truth_harness.py --only memory_vmem

The corpus is the six validation images plus every ``*.lime`` in
``experiments/dumps/acquired``; the latter is discovered from disk because that
directory is gitignored and ships via Zenodo.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from _shared import (
    REPO_ROOT,
    get_isf_section,
    git_commit,
    ratio,
    sanitize_path,
    sha256_file,
    utc_timestamp,
)
from isf_agreement import compare_isfs, compare_symbols
from oracle_frame import (
    above_floor_predicate,
    align_frames,
    derive_text_floor,
    judge_oracle,
)
from system_map import SystemMap, load_system_map

sys.path.insert(0, str(REPO_ROOT / "src"))
from pakunoda.core.constants import (  # noqa: E402
    PAKUNODA_PROVENANCE_KEY,
    PROFILE_MODE_KEY,
)

#: Bumped whenever a key is removed or its meaning changes.  Later tasks diff
#: against this artifact, so a reader must be able to tell a changed number from
#: a changed schema.  1.1.0 withholds two classes of reading 1.0.0 reported:
#: everything taken from a fossil profile, which is an earlier run's and not
#: this row's, and the symbol buckets wherever no profile was written at all.  A
#: row that once carried ``exact``/``absent``/``agreement`` may carry none of them.
#:
#: 1.2.0 changes what ``expected.cascade_should_decline`` means.  It used to be
#: an assertion held only by the negative control; it is now also a pin on a
#: known defect, and the new ``decline_is_a_defect`` key beside it (and inside
#: ``negative_control``) says which of the two a row is.  A reader diffing a
#: 1.1.0 artifact against this one must not take a ``true`` there for a claim
#: that declining is correct without reading that key first.
#:
#: 1.3.0 carries two independent changes.  First, ``run`` gains
#: ``profile_probe`` and ``profile_selection_tier``, both nullable.  The
#: cascade stamps the probe verdict on every donor-gate outcome but stamps the
#: tier only when a donor is accepted, so a null ``profile_selection_tier``
#: beside a non-null ``profile_probe`` means the gate *refused* -- that pairing
#: is information, not a gap in the record.  Second, ``symbols.agreement``
#: changes meaning on the ``pixel7_android16_6.1.134`` row: the ground truth is
#: now de-shifted onto the link frame before scoring, which moved that row from
#: 0.0000 to 1.0000 without the cascade changing at all.  The same frame work
#: adds a ``ground_truth.frame`` block to ``system_map`` rows and makes
#: ``exact_above_text_floor`` and ``text_floor`` nullable, withheld on a row
#: scored in the runtime frame.  A reader diffing a 1.2.0 artifact against a
#: 1.3.0 one must not read that agreement jump as a cascade improvement.
#:
#: 1.4.0 adds three rung rows and nothing else: ``ksymtab_percpu``,
#: ``btf_percpu`` and ``vmcoreinfo_layout``.  ``rung_ladder`` therefore grows
#: from 14 entries to 17 and every image gains three ``rungs`` entries.  A
#: reader diffing 1.3.0 against 1.4.0 must not read ``fired: false`` on a new
#: row as a regression -- both
#: tiers have been in the cascade all along and were simply never reported.
#: The ``ksymtab`` row's meaning narrows correspondingly: it counted only the
#: ``symbols`` field before and still does, but the per-CPU exports it always
#: omitted now have a row of their own rather than being absent from the
#: ladder entirely.
#:
#: 1.5.0 makes the symbol column frame-aware and gates it on build identity.
#: Every scored row gains ``exact_in_frame``, ``agreement_in_frame``, ``frame``
#: and ``oracle``; ``exact_above_text_floor`` and ``text_floor`` become
#: meaningful on the 17 ``paired_isf`` rows, where they previously read 0 and
#: None because `bucket_against_isf` passed no floor.  A reader diffing a 1.4.0
#: artifact against this one must not read either change as a cascade
#: improvement, and must not read ``agreement`` and ``agreement_in_frame``
#: as two opinions: the first is raw equality and is only interpretable when
#: both sides are in one frame, which on a link-time ``System.map`` paired with
#: a slid kernel they are not.
#:
#: 1.5.0 also introduces a *fourth* way for a row to carry no symbol numbers,
#: beside the fossil, the declined run and the absent ground truth: an oracle
#: that no single translation relates to the reconstruction is refused, and the
#: row reports ``measured: false`` with the alignment evidence in place of
#: buckets.  That is a statement about the ground-truth file, not about the
#: cascade.  See `oracle_frame.judge_oracle`.
SCHEMA_VERSION = "1.5.0"

#: Where the committed artifact lands.  Versioned in the repo on purpose: T0.3
#: and every regression run after it diff against this file, and a scratchpad
#: path would make that diff impossible.
DEFAULT_ARTIFACT = REPO_ROOT / "experiments" / "ground_truth" / "harness_results.json"

#: Generated ISFs, run records and dump digests.  Gitignored (tens of megabytes
#: each) and fully regenerable, which is why only the artifact above is tracked.
DEFAULT_CACHE_DIR = REPO_ROOT / "experiments" / "ground_truth" / "isf_cache"

#: The cascade entry point.  The in-tree venv rather than ``python -m`` so the
#: harness measures the same binary an operator would run.
PAKUNODA_BIN = REPO_ROOT / "env" / "bin" / "pakunoda"

#: Ceiling for one extraction.  This guards against a genuinely wedged run --
#: one that will never finish, whatever it is waiting on -- and is emphatically
#: *not* a performance budget.  A slow cascade is a performance finding to be
#: recorded and fixed elsewhere; killing it here destroys the measurement and
#: replaces it with a fabricated failure, which is what the previous half-hour
#: ceiling did to ``ubuntu-18.04_4.15.0-213-generic``.
#:
#: Anchored to the measured distribution rather than to a round number.  Of the
#: 25 corpus images the 24 that finish span 12.2 s to 913.3 s wall; the outlier
#: is ``ubuntu-18.04_4.15.0-213-generic`` at 2464 s, 98 % of which is spent in
#: two carves that are then rejected.  1.5 hours is 2.2x that slowest observed
#: run and 5.9x the next slowest, so no dump in today's corpus can reach it
#: without something being genuinely wrong, and it is a ceiling the slow dump
#: has actually been observed to finish under.
EXTRACT_TIMEOUT_SECONDS = 5400

#: What a timed-out run records as its exit code.  ``timeout(1)``'s convention,
#: chosen so the number is not mistaken for a status pakunoda chose; the
#: ``timed_out`` flag beside it is what actually distinguishes the two.
TIMEOUT_EXIT_CODE = 124


# ---------------------------------------------------------------------------
# Corpus definition
# ---------------------------------------------------------------------------

GroundTruthKind = Literal["paired_isf", "system_map", "none"]

#: Which address space a ground-truth file's numbers live in.  Deliberately not
#: a fourth `GroundTruthKind`: the kind is the file format and the frame is the
#: address space, and one ``system_map``-shaped file can be in either.
GroundTruthFrame = Literal["link", "runtime"]


@dataclass(frozen=True)
class CorpusImage:
    """One image under test, with whatever ground truth exists for it.

    ``expects_decline`` records that this image is declined today.  On
    ``mem.raw`` that is the negative control: a Windows capture with no Linux
    kernel in it, where the only correct behaviour is to decline and success
    would be the harness catching a false positive.  On ``pixel7_android16``
    the same flag records the opposite kind of fact -- a decline the cascade
    should not be producing -- which is what ``decline_is_a_defect`` exists to
    keep apart.  A row with ``expects_decline`` set and
    ``decline_is_a_defect`` unset is a negative control; a row with both set is
    a defect pinned at its current behaviour, and its expectation is due to
    flip to ``False`` when the defect is fixed.

    ``ground_truth_frame`` is orthogonal to ``ground_truth_kind``: the kind says
    what file the ground truth is, the frame says which address space its
    numbers are in.  Both a linker's ``System.map`` and a ``/proc/kallsyms``
    capture parse as the ``system_map`` kind, but only the first is in the
    link-time frame Pakunoda emits -- the second carries the running kernel's
    KASLR shift, and scoring one against the other with no correction compares
    two different address spaces and reports zero agreement by construction.
    """

    image_id: str
    description: str
    dump_path: Path
    ground_truth_kind: GroundTruthKind
    ground_truth_path: Path | None
    expected_release: str | None = None
    expected_architecture: str | None = None
    expects_decline: bool = False
    #: Why types cannot be scored, when they cannot.  Stated in the artifact
    #: rather than left as a silent zero; see `TYPE_GT_ABSENT_REASON`.
    type_unmeasured_reason: str | None = None
    #: Set only when ``expects_decline`` pins a defect rather than asserting a
    #: negative control.  Carrying the reason in the row is what stops a reader
    #: -- or a later regression diff -- from taking a green ``declined: true``
    #: for a passing control when it is in fact a bug reproduced on schedule.
    decline_is_a_defect: str | None = None
    #: Which address space the ground-truth file's numbers are in.  ``"link"``
    #: is the default because it is what every corpus row but one carries, and
    #: it is the frame Pakunoda emits, so nothing is done to it.
    ground_truth_frame: GroundTruthFrame = "link"
    #: The architectural link base to de-shift a ``"runtime"`` ground truth
    #: against.  A constant of the kernel's ABI -- the value the anchor symbol
    #: would hold in a vmlinux -- and never a number read out of Pakunoda's
    #: output, which is what keeps the correction from being circular.
    ground_truth_link_base: int | None = None
    #: The symbol whose ground-truth address is compared with
    #: ``ground_truth_link_base`` to derive the shift.
    ground_truth_frame_anchor: str = "_text"


#: The reason ``dump.mem`` has no type metrics.  Its only type ground truth is
#: ``module.dwarf``, and reading it needs either ``dwarf2json`` or
#: ``pyelftools`` -- neither is installed, and the harness must not add a
#: dependency to manufacture a number.  Recorded as unmeasured, with the reason.
TYPE_GT_ABSENT_REASON = (
    "type ground truth is module.dwarf; reading it requires dwarf2json or "
    "pyelftools and neither is available in this environment. No dependency "
    "was added, so type agreement is unmeasured rather than estimated."
)

#: A System.map carries addresses only, so it can score symbols and nothing else.
TYPE_GT_SYSTEM_MAP_REASON = (
    "ground truth is a System.map, which carries symbol addresses and no type "
    "layout information at all"
)

#: The negative control has no ground truth of any kind by construction.
TYPE_GT_NONE_REASON = "negative control: no ground truth of any kind"

#: Why a row is scored against nothing when its ISF is a fossil.  The file is an
#: earlier run's, so its symbols and types measure that run and not this one;
#: reporting them here would be the mispairing `_drop_fossil_isf` exists to
#: prevent, relabelled rather than removed.  See `CascadeRun.isf_is_fossil`.
FOSSIL_ISF_REASON = (
    "the ISF beside this record is an earlier run's: this run timed out and "
    "wrote no profile, so the symbols and types in that file are not this "
    "run's to report"
)

#: Why a row's symbol buckets are withheld when no ISF exists at all.  This is
#: the other case `measurable_isf` declines: a fossil is the previous run's
#: profile, and this is no profile.  Scoring the empty reconstruction would
#: charge the run one miss per ground-truth symbol, which measures nothing the
#: cascade did -- a declined image is a decline, not a reconstruction that
#: recovered zero of 28,236 symbols.
ABSENT_ISF_REASON = (
    "this run produced no profile at all, so it has no symbols of its own to "
    "score; the buckets are withheld rather than reported as one miss per "
    "ground-truth symbol"
)


#: Where the Pixel 7 acquisition lives.  It is not under ``downloads`` and not
#: under ``experiments/dumps/acquired`` -- it was captured with LEMON into a
#: scratch checkout beside this repository -- so it gets a root of its own
#: rather than being wedged into either.  Derived from `REPO_ROOT` instead of
#: spelled absolutely: a sibling directory of the repository is a relationship
#: that survives being cloned elsewhere, where ``/Users/<name>/...`` is not.
#: Overridable through ``--pixel7-root`` for anyone who keeps it somewhere else.
PIXEL7_ROOT = REPO_ROOT.parent / "pakunoda_spielwiese" / "dumps" / "pixel7"

#: Why the Pixel 7 row is pinned to ``expects_decline=True`` while being the
#: opposite of a negative control.  This image is a real ARM64 Linux kernel with
#: BTF in it; failing is a bug, not a result.  Defect A27 is that
#: ``AArch64Arch`` was fixed at ``VA_BITS=48`` and carried no 39-bit
#: ``KIMAGE_VADDR`` candidate, so every absolute address this dump yielded landed
#: in a fabricated frame; A28 is that the kallsyms backward ``num_syms`` walk
#: pre-filtered candidate bases against one architecture's text floor.  The
#: expectation recorded here is today's measured behaviour, kept so the fix is
#: visible as a change in this artifact.
#:
#: **Corrected 2026-09-03 (H2a): the earlier instruction to flip on A27+A28 was
#: falsified by the event it predicted, and it misnamed A28.**  A27 landed
#: 2026-09-02 and A28 landed 2026-09-02d; this row was unchanged by both.  A28
#: shipped as defence-in-depth only, because the binding gate moved downstream
#: to ``_is_acceptable_base``, which still carries the x86_64 text floor
#: ``0xffffffff80000000``.  The row fails for the reason upstream of both: the
#: cascade resolves **x86_64** for an ARM64 image, so every width-dependent gate
#: below it is asked the wrong question.  The unlock is **S6** -- the escalation
#: tier, where ``claim_from_kernel_config`` and ``claim_from_utsname`` can bind
#: the verdict -- not A27+A28.  Flip on S6, and treat a still-failing run before
#: S6 as expected rather than as a regression.
#:
#: Note also that this row does **not** decline, so the field it hangs off names
#: the wrong thing: it exits **3** (``cli._EXIT_UNUSABLE_PROFILE``) having
#: written a non-fossil ISF of 13,631 types and 0 symbols, where a decline is
#: exit 2 with no file at all.  Keeping the two classes apart is **S12**.
#:
#: **SUPERSEDED 2026-09-03 by the event it predicted: S6 landed and the row now
#: passes.** Measured on the 26-row corpus gate — exit **0**, ``aarch64``,
#: **98,036 symbols**, ``success: True``, no ``unusable_reason``, zero warnings,
#: against exit 3 / x86_64 / 0 symbols / 37 warnings before. The row's
#: ``expects_decline`` was flipped to ``False`` and its ``decline_is_a_defect``
#: back to ``None`` in the same change, so **this constant now has no
#: consumer**. It is retained unreferenced rather than removed, per this
#: repository's rule against deleting code without the owner's say-so, and
#: because the two corrections it carries — that the unlock was S6 and not
#: A27+A28, and that an exit-3 row is not a decline — are the reasoning behind
#: a flag flip that would otherwise look unexplained in the diff. **Deleting it
#: is an outstanding owner decision.** Note the exit-3 observation it records is
#: now the corpus's only trace of that class: after S6 the corpus holds 23 rows
#: at exit 0 and 3 at exit 2, and no row at exit 3 at all, which is what S12
#: exists to keep representable.
PIXEL7_DECLINE_IS_A_DEFECT = (
    "this row is pinned at a defect, not at a wanted result: it is a real ARM64 "
    "Linux kernel with BTF and the cascade must eventually accept it. It also "
    "does not decline -- it exits 3 with a written, non-fossil ISF of 13,631 "
    "types and 0 symbols, where a decline is exit 2 with no file at all (S12 "
    "keeps the two classes apart). A27 (AArch64Arch hardcoded VA_BITS=48 with "
    "no 39-bit KIMAGE_VADDR candidate) landed 2026-09-02 and A28 (the kallsyms "
    "num_syms pre-filter) landed 2026-09-02d, and this row was unchanged by "
    "both, so the earlier instruction to flip on A27+A28 was wrong. The unlock "
    "is S6, the escalation tier: the cascade resolves x86_64 for this image and "
    "every width-dependent gate below inherits that. Flip expects_decline to "
    "False when S6 lands."
)

#: Why the Pixel 7 row scores symbols against ``/proc/kallsyms`` rather than
#: against the ``btf2json`` ISF sitting beside it.  Both are ground truth taken
#: off the live device, but the kallsyms file is the raw one -- the ISF is
#: another tool's reading of it, and of ``btf_symb`` -- so the row is scored
#: against the source rather than against a peer reconstruction.  The ISF
#: remains available at ``volatility-symbols/pixel7_profile.json`` if a later
#: task wants type agreement, which a ``system_map`` row cannot give.
PIXEL7_GROUND_TRUTH_NOTE = (
    "ground truth is the device's own /proc/kallsyms, which carries symbol "
    "addresses and no type layout at all (295,133 lines, of which 193,469 are "
    "module symbols the cascade cannot be expected to emit, so the absent "
    "bucket is floored well above zero by construction). A btf2json ISF built "
    "from the same kallsyms plus the device's btf_symb sits beside it at "
    "volatility-symbols/pixel7_profile.json; switching this row to paired_isf "
    "would score types too, at the cost of scoring against another tool's "
    "reading rather than against the raw source"
)

#: ``KIMAGE_VADDR`` for a pre-6.6 ARM64 kernel built with ``VA_BITS=39``, which
#: is what the Pixel 7's 6.1 kernel is.  The kernel defines it as ``MODULES_END``
#: -- ``_PAGE_END(VA_BITS_MIN=39)`` plus a 128 MiB ``MODULES_VSIZE``
#: (``arch/arm64/include/asm/memory.h``) -- so it is a constant of that ABI, not
#: a per-dump measurement.
#:
#: Transcribed rather than imported on purpose.  ``AArch64Arch`` derives the same
#: number and `tests/unit/arch/test_kimage_candidates.py` spells it
#: ``PRE_GROWTH_39``, but this harness grades that code's output: taking the
#: constant from the module under test would let one wrong candidate table make
#: both the profile and the oracle wrong in the same direction, which is the
#: failure the whole frame declaration exists to keep detectable.  A drift
#: between the two is a finding either way, and the value is fixed ABI.
ARM64_PRE_6_6_KIMAGE_VADDR_39 = 0xFFFF_FFC0_0800_0000

#: Why the Pixel 7 ground truth needs a frame correction at all.  Stated on the
#: row rather than only here, because a reader diffing this artifact against an
#: older one has to be able to see that the jump from 0.0000 agreement was an
#: alignment and not a sudden improvement in the cascade.
PIXEL7_RUNTIME_FRAME_NOTE = (
    "ground truth is /proc/kallsyms read out of the running device, so every "
    "address in it carries that boot's KASLR shift, while Pakunoda emits "
    "link-time addresses. The two are de-shifted onto the link frame before "
    "scoring, using the shift implied by the ground truth's own _text and the "
    "architectural pre-6.6 VA_BITS=39 KIMAGE_VADDR"
)

#: Why a runtime-frame row reports no ``exact_above_text_floor``.  A live
#: ``/proc/kallsyms`` interleaves module-owned text with the kernel's own and
#: `parse_system_map_line` reads only the first three fields, dropping the
#: ``[module]`` column that would tell them apart -- so the lowest ``t`` address
#: is not known to be kernel text, and a floor built from it is not known to be
#: the floor the column's name claims.  Measured on the Pixel 7 capture, which
#: holds 146,883 lowercase-``t`` entries, it is in fact a module symbol.  The
#: wording stays general because a second runtime row need not share that.
#:
#: This is a conservative proxy, and the deeper fix is known: parse the fourth
#: column, compute the floor from vmlinux-owned symbols alone, and the column
#: becomes reportable on every row with no frame-keyed policy at all.  Left as a
#: finding rather than done here, because it changes what the column measures on
#: rows this task did not set out to move.
RUNTIME_FRAME_FLOOR_REASON = (
    "the ground truth is a live /proc/kallsyms, which interleaves module-owned "
    "text symbols with the kernel's own and is parsed without its [module] "
    "column, so its lowest text address is not known to be kernel text. "
    "text_floor is therefore not known to be the bottom of the kernel image, "
    "and exact_above_text_floor would separate signal from coincidence on a "
    "boundary that may not be one"
)


def default_corpus(
    downloads: Path | None = None, pixel7_root: Path | None = None
) -> tuple[CorpusImage, ...]:
    """The six validation images, with their ground truth.

    Paths are taken from *downloads* so a test can point the corpus at a fixture
    tree; nothing else in the harness knows where an image lives.  The Pixel 7
    row is the one exception, because it is the one image not under that root;
    it follows *pixel7_root* instead, defaulting to `PIXEL7_ROOT`.

    A row whose files are absent is still a row.  ``run_cascade`` invokes the
    cascade on the path it is given and records whatever exit code comes back,
    so an operator without this dump gets a failed row rather than a harness
    that will not start -- the same thing the other five already do.
    """
    home = downloads if downloads is not None else Path.home() / "Downloads"
    pixel7 = pixel7_root if pixel7_root is not None else PIXEL7_ROOT
    extract = home / "temp_extract_dir 2"
    ulysses = extract / "Ulysses"
    debian_map = ulysses / "Debian5_26" / "boot" / "System.map-2.6.26-2-686"

    return (
        CorpusImage(
            image_id="memory_vmem",
            description="Ubuntu 22.04, 6.5.0-41-generic, x86_64, BTF present, flat raw",
            dump_path=extract / "memory" / "memory.vmem",
            ground_truth_kind="paired_isf",
            ground_truth_path=extract / "memory" / "Ubuntu22.04.6.5.0-41-generic.json",
            expected_release="6.5.0-41-generic",
            expected_architecture="x86_64",
        ),
        CorpusImage(
            image_id="centos7_dump_mem",
            description="CentOS 7, 3.10.0-1062.el7, x86_64, no BTF, LiME",
            dump_path=extract / "temp_extract_dir" / "dump.mem",
            ground_truth_kind="system_map",
            ground_truth_path=(
                extract / "temp_extract_dir" / "Centos7.3.10.1062" / "boot"
                / "System.map-3.10.0-1062.el7.x86_64"
            ),
            expected_release="3.10.0-1062.el7.x86_64",
            expected_architecture="x86_64",
            type_unmeasured_reason=TYPE_GT_ABSENT_REASON,
        ),
        CorpusImage(
            image_id="victoria_v8_memdump_raw",
            description="Debian 5, 2.6.26-2-686, i386, flat raw",
            dump_path=ulysses / "victoria-v8.memdump.img",
            ground_truth_kind="system_map",
            ground_truth_path=debian_map,
            expected_release="2.6.26-2-686",
            expected_architecture="x86_32",
        ),
        CorpusImage(
            image_id="victoria_v8_kcore_elf",
            description="Debian 5, 2.6.26-2-686, i386, ELF32 ET_CORE (same system as the raw image)",
            dump_path=ulysses / "victoria-v8.kcore.img",
            ground_truth_kind="system_map",
            ground_truth_path=debian_map,
            expected_release="2.6.26-2-686",
            expected_architecture="x86_32",
        ),
        CorpusImage(
            image_id="mem_raw_windows",
            description="Windows capture, flat raw -- negative control, the cascade must decline",
            dump_path=home / "mem.raw",
            ground_truth_kind="none",
            ground_truth_path=None,
            expects_decline=True,
            type_unmeasured_reason=TYPE_GT_NONE_REASON,
        ),
        # The only ARM64 image in the validation set, and the only Android one.
        # It was added to make A27/A28 measurable; both have since landed without
        # moving it, so what it now measures is S6 -- ``expects_decline`` below is
        # today's behaviour, not the behaviour wanted, and the row does not in
        # fact decline.  See `PIXEL7_DECLINE_IS_A_DEFECT`.
        CorpusImage(
            image_id="pixel7_android16_6.1.134",
            description=(
                "Pixel 7, Android 16, 6.1.134-android14-11, aarch64, "
                "VA_BITS=39, 3-level 4 KiB paging, BTF present, LiME"
            ),
            dump_path=pixel7 / "pixel7_android16_kernel6_1.lime",
            ground_truth_kind="system_map",
            # /proc/kallsyms, not a System.map: same
            # ``<hex> <letter> <name>`` columns, plus a fourth ``[module]``
            # column on module symbols that ``parse_system_map_line`` ignores
            # by reading only the first three fields.  The ``system_map`` kind
            # therefore consumes it unmodified.
            ground_truth_path=pixel7 / "kallsyms",
            expected_release="6.1.134-android14-11-g66e758f7d0c0-ab13748739",
            expected_architecture="aarch64",
            # Flipped 2026-09-03 when S6 landed, which is exactly what
            # `PIXEL7_DECLINE_IS_A_DEFECT` said to do. Measured on the 26-row
            # gate: this row now exits **0** with `architecture: aarch64` and
            # 98,036 symbols, against exit 3 / x86_64 / 0 symbols before. It no
            # longer declines and no longer fails, so a pin saying otherwise
            # would be the false claim the defect note existed to remove.
            # `decline_is_a_defect` goes back to None with it: non-null means
            # "a defect held still", and there is no longer a defect here.
            expects_decline=False,
            type_unmeasured_reason=PIXEL7_GROUND_TRUTH_NOTE,
            # The one runtime-frame row in the corpus.  See
            # `PIXEL7_RUNTIME_FRAME_NOTE` and
            # `ARM64_PRE_6_6_KIMAGE_VADDR_39` for why this is an architectural
            # constant and not a measurement of the profile under test.
            ground_truth_frame="runtime",
            ground_truth_link_base=ARM64_PRE_6_6_KIMAGE_VADDR_39,
            ground_truth_frame_anchor="_text",
        ),
    )


#: The QEMU/LiME corpus acquired by ``experiments/dumps/acquire_dump.sh``.  The
#: directory is gitignored (the dumps ship via Zenodo), so the corpus is
#: discovered from disk rather than transcribed: a row per ``*.lime``, in name
#: order, whatever is or is not beside it.
ACQUIRED_ROOT = REPO_ROOT / "experiments" / "dumps" / "acquired"

#: Two pre-Stream-C dumps were named ``<id>_lime.lime`` while their ground truth
#: and metadata kept the bare ``<id>``.  Stripping this suffix is what pairs
#: ``ubuntu-24.04-arm64_6.8.0-106-generic_lime.lime`` with its ``.gt.isf.json``.
_LEGACY_DUMP_SUFFIX = "_lime"

#: Why an acquired dump can have no type or symbol metrics.  Four of the twenty
#: were captured before dwarf2json ground truth was produced for them; the run
#: is still recorded in full, with this reason in place of a silent zero.
ACQUIRED_GT_ABSENT_REASON = (
    "no paired dwarf2json ISF was produced for this acquisition; the cascade "
    "run is recorded but nothing scores it"
)


def _acquired_base(dump: Path) -> str:
    """The identity an acquired dump's siblings are named after."""
    stem = dump.stem
    return stem[: -len(_LEGACY_DUMP_SUFFIX)] if stem.endswith(_LEGACY_DUMP_SUFFIX) else stem


def _sidecars(dump: Path, suffix: str) -> tuple[Path, ...]:
    """Every spelling a *suffix* sidecar of *dump* is known to use.

    Three of them, matching `run_plugin_coverage.discover_dumps`: the base name
    with the legacy ``_lime`` stripped, the bare stem, and the dump's own name
    with the suffix appended.  That file's `DumpEntry` comment records what a
    shorter list already cost once -- a two-candidate copy drifted against its
    three and silently exempted a dump -- so the list is kept at three here.
    """
    return (
        dump.with_name(f"{_acquired_base(dump)}{suffix}"),
        dump.with_name(f"{dump.stem}{suffix}"),
        dump.with_name(f"{dump.name}{suffix}"),
    )


def _acquired_metadata(dump: Path) -> Mapping[str, Any]:
    """The acquisition record beside *dump*, or an empty mapping when absent."""
    for candidate in _sidecars(dump, ".meta.json"):
        parsed = _read_json(candidate)
        if parsed is not None:
            return parsed
    return {}


def _acquired_ground_truth(dump: Path) -> Path | None:
    """The paired dwarf2json ISF beside *dump*, or None when there is none."""
    return next((c for c in _sidecars(dump, ".gt.isf.json") if c.exists()), None)


def _acquired_image(dump: Path) -> CorpusImage:
    """One `CorpusImage` for an acquired dump, from whatever sits beside it."""
    meta = _acquired_metadata(dump)
    ground_truth = _acquired_ground_truth(dump)
    paired = ground_truth is not None

    distro = meta.get("distro")
    architecture = meta.get("architecture")
    # ``kernel_version_detected`` is the kernel that was actually running when
    # the dump was taken; ``kernel_version`` is the one the image was built
    # from.  They differ when the guest self-updated, and the dump contains the
    # former, so that is what the cascade is expected to report.
    release = meta.get("kernel_version_detected") or meta.get("kernel_version")
    described = " ".join(str(part) for part in (distro, release, architecture) if part)

    base = _acquired_base(dump)
    return CorpusImage(
        image_id=base,
        description=(
            f"{described}, LiME" if described else f"{base}, LiME, no acquisition metadata"
        ),
        dump_path=dump,
        ground_truth_kind="paired_isf" if paired else "none",
        ground_truth_path=ground_truth,
        expected_release=release,
        expected_architecture=architecture,
        type_unmeasured_reason=None if paired else ACQUIRED_GT_ABSENT_REASON,
    )


#: What counts as a dump in the acquired tree.  Both extensions, not just the
#: one the corpus happens to hold today: `run_plugin_coverage.discover_dumps`
#: already takes both, and a raw acquisition landing here must not be silently
#: missing from the artifact while appearing in every other corpus table.
ACQUIRED_DUMP_PATTERNS = ("*.lime", "*.raw")


def acquired_corpus(root: Path | None = None) -> tuple[CorpusImage, ...]:
    """Every dump under *root*, paired with its ground truth when it has one.

    Discovery rather than a literal table.  ``experiments/dumps/manifest.json``
    indexes this corpus and is tracked, but it carries no ground-truth field --
    its ``isf_path`` names pakunoda's *own* output, so pairing against it would
    score the tool against itself -- and it lists one dump that is no longer on
    disk.  Membership therefore comes from the directory.

    A dump with no ``.gt.isf.json`` is still a row -- ground truth kind
    ``none`` -- because "we ran it and nothing scored it" is a measurement and
    a missing row is not.
    """
    base = root if root is not None else ACQUIRED_ROOT
    if not base.is_dir():
        return ()
    dumps = {d for pattern in ACQUIRED_DUMP_PATTERNS for d in base.glob(pattern)}
    return tuple(_acquired_image(dump) for dump in sorted(dumps))


def full_corpus(
    downloads: Path | None = None,
    acquired_root: Path | None = None,
    pixel7_root: Path | None = None,
) -> tuple[CorpusImage, ...]:
    """The validation images followed by the acquired corpus, in artifact order.

    Kept separate from `default_corpus` so the six ground-truth-rich validation
    images stay callable on their own; the artifact records both.
    """
    return default_corpus(downloads, pixel7_root) + acquired_corpus(acquired_root)



# ---------------------------------------------------------------------------
# Rung ladder
# ---------------------------------------------------------------------------

#: The bucket for every emitted symbol no rung claims.  Named and counted rather
#: than assigned by inference: today most symbols come from BTF and kallsyms,
#: which publish no per-symbol provenance, and guessing would put a number in
#: the artifact that no evidence supports.  Task T7 adds per-symbol provenance;
#: it shrinks this bucket and fills the rungs above without reshaping the table.
UNATTRIBUTED_RUNG = "unattributed"


@dataclass(frozen=True)
class Rung:
    """One rung of the cascade, as it reports itself in ``--json`` metadata.

    ``metadata_key`` decides *fired*: the pipeline records these blocks even when
    the rung adopted nothing, precisely so "located but contributed nothing" can
    be told apart from "never ran".

    ``symbols_field`` names the member holding the symbol names the rung
    contributed, when it publishes them.  ``None`` means the rung fires but
    attributes no symbols -- a fingerprint or an anchor, not a symbol source --
    and its ``answered`` count is then zero by fact rather than by omission.
    """

    rung_id: str
    label: str
    metadata_key: str
    symbols_field: str | None = None


#: Ordered as the cascade climbs.  Data, not branches: adding a rung is adding a
#: row here, and no other part of the harness knows the ladder's shape.
RUNGS: tuple[Rung, ...] = (
    Rung("vmcoreinfo", "vmcoreinfo note", "vmcoreinfo_adopted", "symbols"),
    Rung("vmcoreinfo_types", "vmcoreinfo type sizes/offsets", "vmcoreinfo_types"),
    # Attributes no symbols by construction: it is a *type*-side witness, the
    # only one in the ladder that needs no external profile. It fires on the
    # images that carry an accepted note, and its detail block carries the
    # agreement counts.
    Rung("vmcoreinfo_layout", "vmcoreinfo layout cross-check", "vmcoreinfo_layout"),
    Rung("system_map", "System.map in the page cache", "system_map_adopted", "symbols"),
    Rung(
        "system_map_residue", "System.map residue, verified per page",
        "system_map_residue_provenance", "symbols",
    ),
    Rung("ksymtab", "__ksymtab exported symbols", "ksymtab_adopted", "symbols"),
    # Two rows over one metadata key, deliberately. The carve produces
    # addresses in two spaces -- a kernel VA and a byte offset into
    # `.data..percpu` -- and the pipeline already labels them apart for that
    # reason (`KSYMTAB_PROVENANCE` vs `KSYMTAB_PERCPU_PROVENANCE`: "a merge log
    # that called both '__ksymtab carve' would give a reader no way to tell
    # which of the two a five-digit value was meant to be"). One summed
    # `answered` would put that ambiguity straight back into the artifact.
    # Sharing a key is safe: `fired` is key presence, uniqueness is checked on
    # `rung_id`, and `adopt_gap_symbols` guarantees one adopter per name, so
    # the two rows partition rather than double count.
    Rung(
        "ksymtab_percpu", "__ksymtab per-CPU exports",
        "ksymtab_adopted", "percpu_symbols",
    ),
    # The DATASEC tier had no row at all, so the one symbol source that
    # survives both `CONFIG_KALLSYMS=n` and a kernel that exports nothing was
    # invisible in every artifact published so far.
    Rung(
        "btf_percpu", ".data..percpu BTF DATASEC",
        "btf_percpu_adopted", "symbols",
    ),
    Rung("tracepoints", "__tracepoints_ptrs anchors", "tracepoints_adopted", "symbols"),
    Rung("bug_table", "__bug_table build fingerprint", "bug_table"),
    Rung("hardware_anchor", "CPU-mandated table anchor", "hardware_anchor"),
    Rung("init_task_anchor", "init_task structural anchor", "init_task_anchor"),
    Rung("synthesized_symbols", "synthesised data symbols", "synthesized_symbols", "*"),
    Rung("modules_symbol", "modules list head recovery", "modules_symbol"),
    Rung("symbol_aliases", "symbol alias resolution", "symbol_aliases", "*"),
    Rung("donor_profile", "donor profile selection", "profile_selected"),
    Rung("no_btf_fallback", "no-BTF fallback path", "no_btf_fallback"),
)


def rung_symbol_names(block: Any, symbols_field: str | None) -> tuple[str, ...]:
    """Names a rung's metadata block claims, or ``()`` when it claims none.

    ``"*"`` means the block *is* the mapping (``synthesized_symbols`` is
    ``{name: address}``); a named field means the names sit under that key.  A
    block of an unexpected shape yields no names rather than raising: an
    attribution that cannot be made is reported as unattributed, and a harness
    that aborts on one surprising block measures nothing at all.
    """
    if symbols_field is None:
        return ()
    if symbols_field == "*":
        return tuple(sorted(block)) if isinstance(block, dict) else ()
    if not isinstance(block, dict):
        return ()
    names = block.get(symbols_field)
    if not isinstance(names, list):
        return ()
    return tuple(sorted(str(n) for n in names))


def symbol_fields_by_key(rungs: tuple[Rung, ...]) -> dict[str, frozenset[str]]:
    """Every ``symbols_field`` reported under each ``metadata_key``.

    A key normally has one, but `ksymtab` and `ksymtab_percpu` deliberately
    share ``ksymtab_adopted`` to keep the carve's two address spaces apart.
    `rung_detail` needs all of them: dropping only the row's own field leaves
    each of the pair carrying the other's symbol list in its detail column,
    which is the exact duplication `rung_detail` exists to prevent.
    """
    fields: dict[str, set[str]] = {}
    for rung in rungs:
        if rung.symbols_field and rung.symbols_field != "*":
            fields.setdefault(rung.metadata_key, set()).add(rung.symbols_field)
    return {key: frozenset(names) for key, names in fields.items()}


SYMBOL_FIELDS_BY_KEY: dict[str, frozenset[str]] = symbol_fields_by_key(RUNGS)


def rung_detail(
    block: Any,
    symbols_field: str | None,
    siblings: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """The rung's metadata minus its symbol list, for the artifact's detail column.

    The list is dropped because it is already reduced to counts beside it and
    can run to thousands of names, which would make the artifact undiffable --
    the one thing T0.3 needs from it.

    *siblings* names the symbol lists of every other rung sharing this
    ``metadata_key``; see `symbol_fields_by_key`.  It defaults to empty so the
    single-rung case reads unchanged.
    """
    if not isinstance(block, dict):
        return {"value": block}
    if symbols_field == "*":
        return {"count": len(block)}
    dropped = set(siblings)
    if symbols_field:
        dropped.add(symbols_field)
    return {k: v for k, v in block.items() if k not in dropped and _is_small(v)}


def _is_small(value: Any) -> bool:
    """True for a value compact enough to belong in the artifact's detail column."""
    if isinstance(value, (str, int, float, bool)) or value is None:
        return True
    return isinstance(value, (list, dict)) and len(value) <= 8


@dataclass(frozen=True)
class RungReport:
    """Fired / answered / answered-correctly for one rung.

    ``answered_unverifiable`` is the third outcome that a two-way split hides: a
    symbol the rung contributed that ground truth does not carry is neither
    right nor wrong, and charging it either way would make the rung's score a
    statement about ground-truth coverage instead of about the rung.
    """

    rung_id: str
    label: str
    fired: bool
    answered: int
    answered_correctly: int
    answered_incorrectly: int
    answered_unverifiable: int
    detail: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Symbol bucketing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SymbolBuckets:
    """Every ground-truth symbol placed in exactly one of three buckets.

    ``exact + present_but_wrong + absent == ground_truth_total`` always holds,
    so the table has no unexplained remainder.  ``pakunoda_only`` sits outside
    the partition on purpose: a symbol ground truth never had is not a
    ground-truth symbol and cannot be bucketed as one.

    ``agreement`` and ``recall`` are separate columns and are never combined.
    Agreement divides by what both sides carry -- "of what we emitted, how much
    is right".  Recall divides by all of ground truth -- "how much was there to
    recover" -- and its ceiling is set by the source kernel's
    ``CONFIG_KALLSYMS_ALL``, so a low recall is a fact about that kernel.

    The last three fields separate signal from coincidence, which a raw exact
    count cannot do for itself: ``VDSO32_PRELINK`` at ``0x0`` matches anything.
    ``exact_above_text_floor`` counts only matches at or above the lowest kernel
    text address, and ``largest_delta_class`` is the size of the biggest single
    Pakunoda-minus-ground-truth offset class -- a large one means a load-base
    difference, not thousands of independent errors.  Nothing is filtered out of
    the raw counts; the extra figures are reported alongside them.

    ``exact``/``agreement`` compare the two sides for raw equality and so are
    only interpretable when both are in the same frame.  They are not on the two
    images whose ground truth is a link-time ``System.map`` and whose kernel was
    loaded at a slide: raw agreement reads 0.35 % on CentOS 7 and 0.00 % on
    Debian 4.19 i686, and both are 100.00 % once the frame is established.
    ``exact_in_frame`` and ``agreement_in_frame`` are those figures, and
    ``frame`` is how they were arrived at -- see `oracle_frame.align_frames`.
    The raw pair is kept beside them rather than replaced, so a reader can still
    see that the two sides were not in one frame to begin with.

    ``oracle`` is the build-identity verdict on the pairing itself.  A pairing no
    single translation can relate is not scored at all; see
    `oracle_frame.judge_oracle`.
    """

    ground_truth_total: int
    pakunoda_total: int
    shared: int
    exact: int
    present_but_wrong: int
    absent: int
    pakunoda_only: int
    agreement: float
    recall: float
    exact_above_text_floor: int
    text_floor: int | None
    modal_delta: int
    largest_delta_class: int
    exact_in_frame: int
    agreement_in_frame: float
    frame: dict[str, Any]
    oracle: dict[str, Any]


def _symbol_addresses(symbols: dict[str, Any]) -> dict[str, int]:
    """Name-to-address for the symbols that actually carry an integer address."""
    return {
        name: entry["address"]
        for name, entry in symbols.items()
        if isinstance(entry, dict) and isinstance(entry.get("address"), int)
    }


def _bucket(
    pak_symbols: dict[str, Any],
    gt_symbols: dict[str, Any],
    accepted: Mapping[str, tuple[int, ...]],
    *,
    text_floor: int | None = None,
    above_floor: Callable[[str], bool] | None = None,
) -> SymbolBuckets:
    """Partition *accepted* into exact / present-but-wrong / absent.

    *accepted* maps a ground-truth name to every address that counts as correct
    for it -- one address from an ISF, and every occurrence of a repeated name
    from a ``System.map``.  Both ground-truth formats reduce to that one shape,
    so both are scored by this one function rather than by two that could drift.

    *gt_symbols* is the same ground truth in ISF shape, handed to
    ``compare_symbols`` for the modal delta.  That figure is reported and never
    applied: both formats are already on the link-time base, so a non-zero mode
    is a finding.

    The frame is established before the buckets are read, not after.  ``exact``
    stays the raw equality count, because that is what the partition is a
    partition of, and ``exact_in_frame`` counts the same names once the single
    translation `oracle_frame.align_frames` found is applied.  On a pairing
    already in one frame the two are equal by construction, so no row's meaning
    changes for having gained the second column.

    ``exact_in_frame`` and ``agreement_in_frame`` are taken from the alignment
    verbatim rather than recounted in the loop below.  The alignment already
    walked this same population: a name it calls *shared* is an accepted name
    the reconstruction carries an address for, which is exactly
    ``exact + present_but_wrong``, and the class it sizes at the modal delta is
    exactly the names that translate onto ground truth.  A second count here
    would agree today and was free to drift tomorrow while both figures stayed
    plausible -- and `score_kallsyms_leg` reads the same two properties, so the
    two scorers now quote one number rather than two derivations of it.
    """
    pak_addresses = _symbol_addresses(pak_symbols)
    alignment = align_frames(pak_addresses, accepted)

    exact_names = []
    wrong = 0
    absent = 0
    for name, addresses in accepted.items():
        found = pak_addresses.get(name)
        if found is None:
            absent += 1
        elif found in addresses:
            exact_names.append(name)
        else:
            wrong += 1

    agreement = compare_symbols(pak_symbols, gt_symbols)
    exact = len(exact_names)
    shared = exact + wrong
    return SymbolBuckets(
        ground_truth_total=len(accepted),
        pakunoda_total=len(pak_symbols),
        shared=shared,
        exact=exact,
        present_but_wrong=wrong,
        absent=absent,
        pakunoda_only=len(set(pak_addresses) - set(accepted)),
        agreement=round(ratio(exact, shared), 4),
        recall=round(ratio(exact, len(accepted)), 4),
        exact_above_text_floor=(
            sum(1 for n in exact_names if above_floor(n)) if above_floor else 0
        ),
        text_floor=text_floor,
        modal_delta=agreement.modal_delta,
        largest_delta_class=agreement.normalised_matches,
        exact_in_frame=alignment.delta_names,
        agreement_in_frame=round(alignment.delta_share, 4),
        frame=alignment.as_dict(),
        oracle=judge_oracle(alignment).as_dict(),
    )


def bucket_against_system_map(
    pak_symbols: dict[str, Any], gt: SystemMap
) -> SymbolBuckets:
    """Place every ``System.map`` symbol in exact / present-but-wrong / absent.

    A name the linker emitted more than once counts as exact when Pakunoda
    matches *any* of its addresses, so an arbitrary tie-break never scores a
    correct reconstruction as wrong.
    """
    return _bucket(
        pak_symbols,
        gt.symbols,
        gt.addresses_by_name,
        text_floor=gt.text_floor,
        above_floor=gt.is_above_text_floor,
    )


def bucket_against_isf(
    pak_symbols: dict[str, Any], gt_symbols: dict[str, Any]
) -> SymbolBuckets:
    """The same three buckets, against a paired dwarf2json ISF.

    Only the addressable ground-truth symbols form the denominator.  A
    dwarf2json ISF carries entries with no ``address`` at all, and counting
    those would report them as absent from a reconstruction that was never
    given an address to recover.

    ``text_floor`` used to stay None on the grounds that an ISF carries no type
    letters, which left ``exact_above_text_floor`` reading 0 on all 17
    paired-ISF rows -- not "no coincidences", but "never asked".  An ISF does
    carry ``_text`` and ``_stext``, and their address is the same boundary the
    letters imply, so `oracle_frame.derive_text_floor` supplies the floor and
    the column means the same thing on both ground-truth formats.  It is still
    None, and the column still 0, for an ISF carrying neither symbol -- there
    the file really does not support the distinction.
    """
    accepted = accepted_addresses(gt_symbols)
    floor = derive_text_floor(gt_symbols)
    return _bucket(
        pak_symbols,
        gt_symbols,
        accepted,
        text_floor=floor,
        above_floor=above_floor_predicate(accepted, floor),
    )


def accepted_addresses(gt_symbols: dict[str, Any]) -> dict[str, tuple[int, ...]]:
    """An ISF's ground truth as the one-address-per-name mapping `_bucket` takes."""
    return {name: (address,) for name, address in _symbol_addresses(gt_symbols).items()}


# ---------------------------------------------------------------------------
# Cascade invocation and caching
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CascadeRun:
    """One invocation of ``pakunoda extract``, whether fresh or from cache.

    ``exit_code`` is part of the measurement and not a control-flow detail: the
    negative control is scored on it.  ``stdout`` is the parsed ``--json``
    payload, or ``None`` when the run emitted nothing parseable -- which is
    itself the expected shape for a declined dump.
    """

    exit_code: int
    wall_seconds: float
    from_cache: bool
    isf_path: Path | None
    stdout: dict[str, Any] | None
    stderr_tail: str
    #: True when the cascade was killed at `EXTRACT_TIMEOUT_SECONDS` rather than
    #: exiting.  Kept beside ``exit_code`` rather than folded into it: a run that
    #: never finished is not the same measurement as one that finished badly,
    #: and `TIMEOUT_EXIT_CODE` alone cannot say which happened.
    timed_out: bool = False
    #: True when a profile is present that this run did not write -- a file an
    #: earlier run left behind that this one neither rewrote nor was allowed to
    #: delete.  Named for the fossil rather than for freshness because a run
    #: that declines leaves no profile to attribute at all, and the three corpus
    #: images that decline legitimately must not be flagged for it.
    #: `_drop_fossil_isf` deletes fossils, so this is True only after a
    #: timed-out re-run.  It is load-bearing, not a label: `measure_image`
    #: withholds the symbol and type numbers of a fossil rather than crediting
    #: this run with the previous one's measurement.
    isf_is_fossil: bool = False


def _cache_paths(cache_dir: Path, image_id: str) -> tuple[Path, Path, Path, Path]:
    """The four files one image's cached run occupies."""
    return (
        cache_dir / f"{image_id}.isf.json",
        cache_dir / f"{image_id}.stdout.json",
        cache_dir / f"{image_id}.stderr.log",
        cache_dir / f"{image_id}.run.json",
    )


def _stat_signature(path: Path) -> tuple[int, int, int] | None:
    """Identity of *path* right now, or None when it is not there.

    Modification time, size and inode together, because a rewrite can preserve
    any one of them alone: an in-place rewrite of identical length keeps the
    size, and an atomic write through a temporary file keeps neither mtime nor
    size but changes the inode.  Compared, never interpreted -- the only
    question asked of it is whether two readings differ.
    """
    try:
        stat = path.stat()
    except OSError:
        return None
    return (stat.st_mtime_ns, stat.st_size, stat.st_ino)


def _drop_fossil_isf(isf: Path, *, timed_out: bool) -> None:
    """Delete an ISF the run just made did not write -- unless it timed out.

    A cascade that declines writes no ISF, so a ``--force-extract`` re-run used
    to leave the *previous* run's profile beside a fresh record saying the dump
    was declined.  The cache is this project's regression oracle, and the file
    count cannot reveal the pairing: 25 images of which 3 decline leave 22 ISFs
    whether or not one of them is a fossil.

    A timed-out run keeps its fossil.  It measured nothing, so it has no
    standing to overturn the previous run's answer, and the cache directory is
    untracked and costs minutes per image to rebuild.  The record states
    ``isf_is_fossil: true`` instead, so the pair is greppable rather than
    reconstructed from mtimes, and the row it belongs to is reported unmeasured.
    """
    if timed_out:
        print(
            f"  kept {isf.name}: an earlier run's, and this one timed out",
            file=sys.stderr,
            flush=True,
        )
        return
    isf.unlink(missing_ok=True)
    print(
        f"  removed {isf.name}: an earlier run's, and this one wrote no ISF",
        file=sys.stderr,
        flush=True,
    )


def _read_json(path: Path) -> dict[str, Any] | None:
    """Parse *path* as a JSON object, or None when it is absent or unparseable."""
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _decoded(captured: str | bytes | None) -> str:
    """Whatever a killed subprocess had already written, as text.

    All three shapes are normal and none should cost the run its record.  On
    POSIX ``Popen._communicate`` raises from ``_check_timeout`` *before* it
    translates newlines, so the exception carries ``bytes`` even though the
    child was opened with ``text=True``; on Windows ``subprocess.run`` calls
    ``communicate()`` again after the kill and the exception carries ``str``.
    ``None`` means nothing was captured before the kill.
    """
    if captured is None:
        return ""
    if isinstance(captured, bytes):
        return captured.decode("utf-8", errors="replace")
    return captured


def _tail(path: Path, limit: int = 2000) -> str:
    """Last *limit* characters of *path*, or '' when it cannot be read."""
    try:
        return path.read_text(encoding="utf-8", errors="replace")[-limit:]
    except OSError:
        return ""


def load_cached_run(cache_dir: Path, image_id: str) -> CascadeRun | None:
    """The cached run for *image_id*, or None when there is not a complete one.

    A run record is required: without it the exit code is unknown, and an
    inferred exit code would silently pass the negative control.
    """
    isf, stdout, stderr, record = _cache_paths(cache_dir, image_id)
    meta = _read_json(record)
    if meta is None or "exit_code" not in meta:
        return None
    return CascadeRun(
        exit_code=int(meta["exit_code"]),
        wall_seconds=float(meta.get("wall_seconds", 0.0)),
        from_cache=True,
        isf_path=isf if isf.exists() else None,
        stdout=_read_json(stdout),
        stderr_tail=_tail(stderr),
        timed_out=bool(meta.get("timed_out", False)),
        # Absent means the record predates the field, and the harness that
        # wrote it took the ISF beside it for its own.  False is both that
        # assumption and the value all but a timed-out re-run carries, so a
        # pre-field record and a post-field one of the same situation read
        # alike -- this artifact is diffed across cache generations.
        isf_is_fossil=bool(meta.get("isf_is_fossil", False)),
    )


def run_cascade(image: CorpusImage, cache_dir: Path) -> CascadeRun:
    """Invoke ``pakunoda extract`` on *image* and cache everything it produced."""
    isf, stdout_path, stderr_path, record = _cache_paths(cache_dir, image.image_id)
    cache_dir.mkdir(parents=True, exist_ok=True)

    # Read before the child can touch the file, so "did this run write it" is
    # answered by the file's own identity rather than inferred from the exit
    # code.  A run may legitimately write an unusable ISF and still exit
    # non-zero -- see `_negative_control` -- and that file is this run's output.
    before = _stat_signature(isf)

    started = time.monotonic()
    timed_out = False
    try:
        completed = subprocess.run(
            [str(PAKUNODA_BIN), "extract", str(image.dump_path), "--json", "-o", str(isf)],
            capture_output=True,
            text=True,
            timeout=EXTRACT_TIMEOUT_SECONDS,
            check=False,
        )
        exit_code, out, err = completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired as expired:
        # A dump the cascade never finishes is a measurement, not an absence.
        # Letting this propagate wrote no run record at all, so the image simply
        # vanished from the artifact -- indistinguishable from never having been
        # attempted, which is the one thing the artifact must never be.
        timed_out = True
        exit_code = TIMEOUT_EXIT_CODE
        out, err = _decoded(expired.stdout), _decoded(expired.stderr)
    elapsed = round(time.monotonic() - started, 3)

    after = _stat_signature(isf)
    wrote_isf = after is not None and after != before
    if after is not None and not wrote_isf:
        _drop_fossil_isf(isf, timed_out=timed_out)
    # Read once, after the drop, so both the flag and ``isf_path`` describe the
    # directory as it now stands.  A fossil this run deleted is no longer a
    # fossil to warn about, and a decline that left nothing behind never had a
    # profile to misattribute -- which is why the question asked here is
    # "is a file present that this run did not write", not "did this run write
    # one".
    isf_present = isf.exists()
    isf_is_fossil = isf_present and not wrote_isf

    stdout_path.write_text(out, encoding="utf-8")
    stderr_path.write_text(err, encoding="utf-8")
    record.write_text(
        # ``timed_out`` is written on both paths, so a cached record states the
        # fact rather than leaving a reader to infer it from the key's absence.
        json.dumps(
            {
                "exit_code": exit_code,
                "wall_seconds": elapsed,
                "timed_out": timed_out,
                "isf_is_fossil": isf_is_fossil,
            }
        ),
        encoding="utf-8",
    )
    return CascadeRun(
        exit_code=exit_code,
        wall_seconds=elapsed,
        from_cache=False,
        # ``isf_present`` rather than ``after``: `_drop_fossil_isf` may have
        # just removed the file.
        isf_path=isf if isf_present else None,
        stdout=_read_json(stdout_path),
        stderr_tail=_tail(stderr_path),
        timed_out=timed_out,
        isf_is_fossil=isf_is_fossil,
    )


def obtain_run(image: CorpusImage, cache_dir: Path, *, force: bool) -> CascadeRun:
    """A cached run when one exists and *force* is unset, else a fresh one."""
    if not force:
        cached = load_cached_run(cache_dir, image.image_id)
        if cached is not None:
            return cached
    return run_cascade(image, cache_dir)


# ---------------------------------------------------------------------------
# Per-image measurement
# ---------------------------------------------------------------------------


def profile_mode(isf: dict[str, Any]) -> str | None:
    """How the profile was obtained, per its own nested provenance block."""
    producer = isf.get("metadata", {}).get("producer", {})
    if not isinstance(producer, dict):
        return None
    block = producer.get(PAKUNODA_PROVENANCE_KEY, {})
    if not isinstance(block, dict):
        return None
    mode = block.get(PROFILE_MODE_KEY)
    return mode if isinstance(mode, str) else None


def banner_release(stdout: Mapping[str, Any]) -> str | None:
    """The release the dump's own banner reports, or None when it reported none.

    ``image_id`` and ``expected.release`` are both labels a human wrote -- the
    file name, and the acquisition metadata sitting beside it -- and either can
    be wrong about what the image actually holds.  This is the one release
    string the dump itself supplies, which is why it is recorded beside
    ``image_id`` and not only inside ``run``: a mislabelled image is spotted by
    reading the two next to each other.  ``ubuntu-18.04_4.15.0-213-generic``
    reports ``4.15.0-212-generic`` and ``debian-12_6.1.0-28-arm64`` reports
    ``6.1.0-44-cloud-arm64``; in both cases the file name is what is wrong.

    No verdict is computed from the pair.  Distro packaging makes a bare string
    difference routine -- ``3.10.0-1160.el7`` against
    ``3.10.0-1160.el7.x86_64`` -- and deciding which differences are real
    mislabels belongs to the corpus corrections table, not to this harness.
    """
    reported = stdout.get("kernel_version")
    return reported if isinstance(reported, str) else None


def build_rung_reports(
    metadata: dict[str, Any],
    pak_symbols: dict[str, Any],
    verdict: dict[str, bool] | None,
) -> list[RungReport]:
    """Fired / answered / answered-correctly for every rung, plus the remainder.

    *verdict* maps an emitted symbol name to whether ground truth agrees with its
    address, and is None when there is no ground truth.  A rung's contributed
    name that is absent from *verdict* is unverifiable, not wrong.
    """
    reports: list[RungReport] = []
    claimed: set[str] = set()

    for rung in RUNGS:
        block = metadata.get(rung.metadata_key)
        fired = rung.metadata_key in metadata
        names = rung_symbol_names(block, rung.symbols_field) if fired else ()
        emitted = [n for n in names if n in pak_symbols]
        claimed.update(emitted)
        correct, wrong, unknown = _score(emitted, verdict)
        reports.append(
            RungReport(
                rung_id=rung.rung_id,
                label=rung.label,
                fired=fired,
                answered=len(emitted),
                answered_correctly=correct,
                answered_incorrectly=wrong,
                answered_unverifiable=unknown,
                detail=(
                    rung_detail(
                        block,
                        rung.symbols_field,
                        SYMBOL_FIELDS_BY_KEY.get(rung.metadata_key, frozenset()),
                    )
                    if fired
                    else {}
                ),
            )
        )

    remainder = [n for n in pak_symbols if n not in claimed]
    correct, wrong, unknown = _score(remainder, verdict)
    reports.append(
        RungReport(
            rung_id=UNATTRIBUTED_RUNG,
            label="no per-symbol provenance yet (BTF / kallsyms / donor); see T7",
            fired=bool(remainder),
            answered=len(remainder),
            answered_correctly=correct,
            answered_incorrectly=wrong,
            answered_unverifiable=unknown,
        )
    )
    return reports


def _score(
    names: list[str], verdict: dict[str, bool] | None
) -> tuple[int, int, int]:
    """Split *names* into correct, incorrect and unverifiable against *verdict*."""
    if verdict is None:
        return 0, 0, len(names)
    correct = sum(1 for n in names if verdict.get(n) is True)
    wrong = sum(1 for n in names if verdict.get(n) is False)
    return correct, wrong, len(names) - correct - wrong


def symbol_verdict(
    pak_symbols: dict[str, Any], accepted: Mapping[str, tuple[int, ...]]
) -> dict[str, bool]:
    """Per-emitted-symbol agreement with ground truth, for rung attribution.

    *accepted* is the same name-to-acceptable-addresses mapping `_bucket` scores
    against, so a rung's verdict and the buckets can never disagree.  A symbol
    ground truth does not carry is simply absent from the result -- it is
    unverifiable, and a rung must not be charged for it either way.
    """
    return {
        name: address in accepted[name]
        for name, address in _symbol_addresses(pak_symbols).items()
        if name in accepted
    }


def measurable_isf(run: CascadeRun) -> dict[str, Any] | None:
    """The profile *run*'s numbers may be drawn from, or None when there is none.

    A fossil is excluded on purpose.  It is the previous run's profile, kept
    only because a timed-out run has no standing to delete it, and a run that
    measured nothing must not be credited with the symbols and types of the run
    before it.  Deleting the file and withholding its numbers are the same
    decision applied to the two cases `_drop_fossil_isf` splits.
    """
    if run.isf_path is None or run.isf_is_fossil:
        return None
    return _read_json(run.isf_path) or {}


def measure_image(
    image: CorpusImage, run: CascadeRun, *, hash_dumps: bool = True
) -> dict[str, Any]:
    """Everything the artifact records for one image."""
    measured = measurable_isf(run)
    isf = measured if measured is not None else {}
    pak_symbols = get_isf_section(isf, "symbols")
    # Withheld rather than reported as zero when the file is a fossil, so
    # "nothing was measured" stays distinguishable from "a run that wrote no
    # profile has no symbols" -- which is a true measurement, and is 0.
    counted = not run.isf_is_fossil
    stdout = run.stdout or {}
    # Read once and spelled into the entry twice, so the top-level key and the
    # one inside ``run`` are the same value rather than two readings that agree
    # by convention.
    reported_release = banner_release(stdout)
    # Hoisted above the entry literal so ``run`` can spell the donor-gate keys
    # out of it.  A declined run legitimately carries no metadata block at all,
    # so the ``or {}`` is load-bearing rather than defensive.
    metadata = stdout.get("metadata") or {}

    entry: dict[str, Any] = {
        "image_id": image.image_id,
        # The dump's own account of its kernel, beside the label the file name
        # gives it.  See `banner_release` for why the pair sits here.
        "banner_release": reported_release,
        "description": image.description,
        "dump_path": sanitize_path(image.dump_path),
        "dump_sha256": _maybe_hash(image.dump_path, hash_dumps),
        "dump_bytes": _size(image.dump_path),
        "ground_truth": {
            "kind": image.ground_truth_kind,
            "path": (
                sanitize_path(image.ground_truth_path)
                if image.ground_truth_path is not None
                else None
            ),
            "sha256": _maybe_hash(image.ground_truth_path, hash_dumps),
        },
        "expected": {
            "release": image.expected_release,
            "architecture": image.expected_architecture,
            "cascade_should_decline": image.expects_decline,
            # Non-null turns the line above from an assertion into a pin: the
            # decline is recorded because it happens, not because it is
            # wanted.  See `CorpusImage.decline_is_a_defect`.
            "decline_is_a_defect": image.decline_is_a_defect,
        },
        "run": {
            "exit_code": run.exit_code,
            "wall_seconds": run.wall_seconds,
            "from_cache": run.from_cache,
            "timed_out": run.timed_out,
            "isf_written": run.isf_path is not None,
            # Beside ``isf_written`` because the two answer different
            # questions: whether a profile is there, and whether this run is
            # what put it there.  Only a timed-out re-run can pair a present
            # ISF with a True here, and such a row reports no counts and no
            # buckets -- see `measurable_isf`.
            "isf_is_fossil": run.isf_is_fossil,
            "isf_path": (
                sanitize_path(run.isf_path) if run.isf_path is not None else None
            ),
            "success": stdout.get("success"),
            "unusable_reason": stdout.get("unusable_reason"),
            # The same reading as the top-level ``banner_release`` above, kept
            # under its historical key so artifacts stay diffable against runs
            # made before that key existed.
            "kernel_version": reported_release,
            "architecture": stdout.get("architecture"),
            "profile_mode": profile_mode(isf),
            # Counted from the emitted ISF, not from the ``--json`` payload:
            # the donor path leaves ``type_count``/``symbol_count`` at 0 there
            # because no TypeStore was built, while the profile it wrote has
            # tens of thousands of both.
            "isf_type_count": len(get_isf_section(isf, "user_types")) if counted else None,
            "isf_symbol_count": len(pak_symbols) if counted else None,
            # Both spelled unconditionally, ``None`` when the cascade did not
            # write them.  `gate_compare._differing_paths` walks the union of
            # the baseline row's keys and this row's, so a key in one artifact
            # and not the other reports MISSING churn every time donor
            # selection moves; always-present keys make the refused-donor case
            # a difference in values rather than one in shape.  See the
            # ``SCHEMA_VERSION`` note for what that pairing means.  The tier is
            # passed through raw: ``None`` (never stamped) and ``"unknown"`` (a
            # stamped tier) are different readings and must not be collapsed.
            "profile_probe": metadata.get("profile_probe"),
            "profile_selection_tier": metadata.get("profile_selection_tier"),
            "errors": stdout.get("errors", []),
            "warnings": stdout.get("warnings", []),
            "timings": stdout.get("timings", {}),
            "stderr_tail": run.stderr_tail[-600:],
        },
        "negative_control": _negative_control(image, run, isf),
    }

    symbols, types, verdict = _score_against_ground_truth(image, pak_symbols, run)
    entry["symbols"] = symbols
    entry["types"] = types
    entry["rungs"] = [
        asdict(r) for r in build_rung_reports(metadata, pak_symbols, verdict)
    ]
    return entry


def _score_against_ground_truth(
    image: CorpusImage, pak_symbols: dict[str, Any], run: CascadeRun
) -> tuple[dict[str, Any], dict[str, Any], dict[str, bool] | None]:
    """Symbol buckets, type metrics and the per-symbol verdict for one image."""
    # Ahead of the ground-truth kinds: those say what this image can ever be
    # scored against, while this says the run in hand produced nothing to
    # score.  Scoring an empty reconstruction here would report a full column
    # of misses that no run of the cascade actually earned.  A fossil is only
    # half of "nothing to score"; the other half is checked below, where it can
    # withhold the symbol column without overwriting a kind's type reason.
    if run.isf_is_fossil:
        return (
            {"measured": False, "reason": FOSSIL_ISF_REASON},
            {"measured": False, "reason": FOSSIL_ISF_REASON},
            None,
        )

    # One reason for both columns, because having no ground-truth file is one
    # fact about the row rather than two about its columns.  Hardcoding
    # ``TYPE_GT_NONE_REASON`` in the symbol column called every acquisition with
    # no paired dwarf2json ISF a negative control -- `_acquired_image` gives
    # those the same ``"none"`` kind ``mem.raw`` has -- on the same rows whose
    # type column already stated the true reason.
    if image.ground_truth_kind == "none" or image.ground_truth_path is None:
        reason = image.type_unmeasured_reason or TYPE_GT_NONE_REASON
        return (
            {"measured": False, "reason": reason},
            {"measured": False, "reason": reason},
            None,
        )

    # The second cause of "nothing to score", and the one the fossil branch does
    # not cover: a run that declined and wrote no profile at all.  It is checked
    # here rather than beside the fossil branch, and only against the symbol
    # column, for two reasons.  The kinds own the better type reason -- the
    # negative control's "no ground truth of any kind" is true of every run it
    # makes, and a System.map can never score types whatever the run did -- and
    # only the symbol buckets can manufacture a number here, because
    # `_type_metrics` already declines a missing ISF while
    # `bucket_against_system_map` would score the empty reconstruction against
    # the whole map.  A written-but-unparseable ISF is not this case: that file
    # is the run's own, and the zero the buckets score against it is earned --
    # `measurable_isf` reads it as ``{}`` rather than declining it.  That last
    # sentence holds only of the symbol column this guard governs, and only on
    # the ``system_map`` kind: on ``paired_isf`` the `_type_metrics` call below
    # reaches `isf_agreement._load_isf`, an unguarded ``json.loads``, so an
    # unparseable file aborts the whole corpus run before any zero is scored.
    # That hole predates this guard and is not closed here.
    # Withholding also skips `load_system_map`, which is the point -- 28,531
    # lines loaded to bucket nothing against -- but it means a ground-truth file
    # that has gone missing no longer raises from here, and shows up only as a
    # null ``ground_truth.sha256`` on the row.
    wrote_no_profile = run.isf_path is None
    withheld: dict[str, Any] = {"measured": False, "reason": ABSENT_ISF_REASON}

    if image.ground_truth_kind == "system_map":
        reason = image.type_unmeasured_reason or TYPE_GT_SYSTEM_MAP_REASON
        types = {"measured": False, "reason": reason}
        if wrote_no_profile:
            return withheld, types, None
        gt, frame = _aligned_system_map(image.ground_truth_path, image)
        buckets = bucket_against_system_map(pak_symbols, gt)
        symbols = _symbol_column(buckets)
        symbols["ground_truth"] = _map_provenance(gt, frame)
        if image.ground_truth_frame == "runtime":
            symbols.update(_withheld_coincidence_columns())
        if not symbols["measured"]:
            return symbols, types, None
        verdict = symbol_verdict(pak_symbols, gt.addresses_by_name)
        return symbols, types, verdict

    types = _type_metrics(run.isf_path, image.ground_truth_path)
    if wrote_no_profile:
        return withheld, types, None
    gt_isf = _read_json(image.ground_truth_path) or {}
    gt_symbols = get_isf_section(gt_isf, "symbols")
    symbols = _symbol_column(bucket_against_isf(pak_symbols, gt_symbols))
    if not symbols["measured"]:
        return symbols, types, None
    return symbols, types, symbol_verdict(pak_symbols, accepted_addresses(gt_symbols))


def _symbol_column(buckets: SymbolBuckets) -> dict[str, Any]:
    """The symbol column for one row, or a refusal when the oracle is unusable.

    A pairing no single translation can relate is not scored: the buckets
    computed against it are numbers about neither side, and reporting them --
    even beside a warning -- is how a mismatched oracle becomes a defect report
    against the reconstruction.  The refusal carries the alignment evidence that
    produced it, so a reader can check the judgement instead of taking it.

    The unusable branch keeps ``frame`` and ``oracle`` and drops the buckets,
    which is the same shape the fossil and declined-run branches already use:
    ``measured: False`` plus a reason, never a column of zeroes.
    """
    if buckets.oracle.get("usable"):
        return {"measured": True, **asdict(buckets)}
    return {
        "measured": False,
        "reason": buckets.oracle.get("reason"),
        "frame": buckets.frame,
        "oracle": buckets.oracle,
        "pakunoda_total": buckets.pakunoda_total,
        "ground_truth_total": buckets.ground_truth_total,
    }


def _aligned_system_map(
    path: Path, image: CorpusImage
) -> tuple[SystemMap, dict[str, Any]]:
    """Load *image*'s ground truth in the link frame Pakunoda emits.

    A link-frame row is loaded once, unshifted, which is what every row did
    before frames were declared.  A runtime-frame row is loaded once to read its
    anchor, then -- only if that yields a non-zero shift -- reloaded with the
    shift applied; a second parse of one file is cheaper than a second code path
    that has to keep ``symbols``, ``addresses_by_name`` and ``text_floor``
    agreeing with each other.  Measured on a 295,000-line ``/proc/kallsyms``,
    the second parse costs about 0.19 s once, against a per-image cascade
    extraction measured in minutes.

    Returns the map together with its finished frame-provenance block, so the
    reason an alignment failed is turned into its reported form here rather than
    threaded through two more signatures to be interpreted later.
    """
    gt = load_system_map(path)
    shift, unaligned_reason = _runtime_shift(gt, image)
    if shift:
        gt = load_system_map(path, shift=shift)
    return gt, _frame_provenance(gt, image, unaligned_reason)


def _runtime_shift(gt: SystemMap, image: CorpusImage) -> tuple[int, str | None]:
    """The runtime-to-link shift *image* declares, or why it could not be had.

    Every rejection returns a reason rather than a bare zero.  Zero is a real
    answer -- an unrandomised boot sits exactly on its link base -- so a failure
    that returned it silently would be indistinguishable from a success.
    """
    if image.ground_truth_frame != "runtime":
        return 0, None
    if image.ground_truth_link_base is None:
        return 0, (
            "the row declares the runtime frame but no ground_truth_link_base "
            "to de-shift against, so no alignment could be derived"
        )
    anchor = image.ground_truth_frame_anchor
    addresses = gt.addresses_by_name.get(anchor)
    if not addresses:
        return 0, (
            f"the anchor symbol {anchor!r} is absent from the ground truth, so "
            "the runtime-to-link shift could not be derived"
        )
    shift = min(addresses) - image.ground_truth_link_base
    if shift < 0:
        # KASLR only ever moves the image up from its link base, so a negative
        # shift means the declared base is not this kernel's.  Applying it would
        # relocate the whole ground truth to an address space belonging to
        # nothing, and score a confident zero against it.
        return 0, (
            f"the ground truth's {anchor} sits below the declared "
            f"ground_truth_link_base by {-shift:#x}, which no KASLR shift can "
            "produce, so the declared base is not this kernel's"
        )
    return shift, None


def _frame_provenance(
    gt: SystemMap, image: CorpusImage, unaligned_reason: str | None
) -> dict[str, Any]:
    """Which address space this comparison happened in, and how it got there.

    Mandatory rather than incidental.  Aligning a runtime-frame row moves its
    agreement from zero to near one, and a reader diffing two artifacts has to
    be able to tell that jump from a cascade that suddenly got better.
    """
    anchor = image.ground_truth_frame_anchor
    return {
        "declared": image.ground_truth_frame,
        "anchor": anchor,
        "link_base": image.ground_truth_link_base,
        "shift_applied": gt.shift,
        "aligned": unaligned_reason is None,
        "unaligned_reason": unaligned_reason,
        # The non-circularity argument, carried in the artifact so it does not
        # live only in a commit message.
        "derivation": (
            f"shift = the ground truth's own {anchor} address minus the "
            "declared architectural link base. Both terms come from the ground "
            "truth and the kernel ABI; neither is read from the profile under "
            "test, so a profile emitted on a wrong base still scores as wrong"
            if gt.shift
            else "no shift applied; the ground truth is read as it stands"
        ),
    }


def _withheld_coincidence_columns() -> dict[str, Any]:
    """The floor-based columns, withheld with the reason in their place.

    ``exact_above_text_floor`` and ``text_floor`` are reported as null rather
    than as a number, because on a live ``/proc/kallsyms`` the floor is a module
    symbol and the distinction it draws is not the one its name claims.
    """
    return {
        "exact_above_text_floor": None,
        "text_floor": None,
        "coincidence_columns_withheld": RUNTIME_FRAME_FLOOR_REASON,
    }


def _map_provenance(gt: SystemMap, frame: dict[str, Any]) -> dict[str, Any]:
    """How much of the ``System.map`` the comparison actually saw, and in which frame.

    Recorded so a reader can tell a low match count caused by a reconstruction
    from one caused by a map the loader mostly discarded -- or by a comparison
    run in the wrong address space.
    """
    return {
        "total_lines": gt.total_lines,
        "skipped_lines": gt.skipped_lines,
        "filtered_by_type": gt.filtered_by_type,
        "duplicate_names": gt.duplicate_names,
        "type_letter_counts": gt.type_letter_counts,
        "frame": frame,
    }


def _type_metrics(pak_path: Path | None, gt_path: Path) -> dict[str, Any]:
    """Type agreement from ``isf_agreement.compare_isfs``, minus its detail lists.

    The per-field discrepancy list runs to tens of thousands of entries on a
    full kernel and would swamp the artifact, so only the scalar metrics are
    kept; ``isf_agreement.py`` remains the place to get the detail.
    """
    if pak_path is None:
        return {"measured": False, "reason": "no ISF was written"}
    comparison = asdict(compare_isfs(pak_path, gt_path))
    comparison.pop("struct_agreements", None)
    comparison.pop("discrepancies", None)
    comparison["pak_path"] = sanitize_path(comparison["pak_path"])
    comparison["gt_path"] = sanitize_path(comparison["gt_path"])
    return {"measured": True, **comparison}


def _negative_control(
    image: CorpusImage, run: CascadeRun, isf: dict[str, Any]
) -> dict[str, Any] | None:
    """Whether an image that must be declined was in fact declined.

    "Declined" means no usable profile: a non-zero exit, or a ``--json`` payload
    that does not claim success.  A written-but-unusable ISF still counts as a
    decline, and the artifact records that the file exists so the distinction is
    visible rather than inferred.
    """
    if not image.expects_decline:
        return None
    stdout = run.stdout or {}
    declined = run.exit_code != 0 or stdout.get("success") is not True
    return {
        # Read this first.  Null means the row is a genuine negative control and
        # ``declined: true`` below is the wanted answer; non-null means the
        # decline is a defect held still so its fix shows up as a diff here.
        "decline_is_a_defect": image.decline_is_a_defect,
        "declined": declined,
        "exit_code": run.exit_code,
        "isf_written": run.isf_path is not None,
        # Whose profile that file is.  A timed-out re-run keeps the previous
        # run's, and counting its symbols here would show the negative control
        # emitting a profile on a run that emitted nothing at all.
        "isf_is_fossil": run.isf_is_fossil,
        "isf_symbol_count": (
            None if run.isf_is_fossil else len(get_isf_section(isf, "symbols"))
        ),
        "unusable_reason": stdout.get("unusable_reason"),
    }


def _maybe_hash(path: Path | None, enabled: bool) -> str | None:
    """sha256 of *path*, or None when hashing is off or the file is unreadable."""
    if path is None or not enabled:
        return None
    try:
        return sha256_file(path)
    except OSError:
        return None


def _size(path: Path) -> int | None:
    """Size of *path* in bytes, or None when it cannot be stat'd."""
    try:
        return path.stat().st_size
    except OSError:
        return None


# ---------------------------------------------------------------------------
# Artifact
# ---------------------------------------------------------------------------


def merge_entries(
    previous: list[dict[str, Any]],
    fresh: list[dict[str, Any]],
    order: tuple[str, ...],
) -> list[dict[str, Any]]:
    """Overlay *fresh* results onto *previous*, in the corpus's own *order*.

    A ``--only`` run measures one image; without this it would write an artifact
    containing one image and silently drop the other four, which is the one
    thing a file later tasks diff against must never do.  Entries not in *order*
    are kept at the end so an image dropped from the corpus does not vanish from
    history unannounced.
    """
    by_id = {entry["image_id"]: entry for entry in previous}
    by_id.update({entry["image_id"]: entry for entry in fresh})
    ranked = [by_id.pop(image_id) for image_id in order if image_id in by_id]
    return ranked + list(by_id.values())


def _previous_entries(artifact_path: Path) -> list[dict[str, Any]]:
    """Image entries already in the artifact at *artifact_path*, or none.

    An artifact that is absent, unparseable, or shaped unexpectedly yields an
    empty list: a ``--only`` run then writes what it measured rather than
    refusing to write at all.
    """
    existing = _read_json(artifact_path) or {}
    images = existing.get("images")
    if not isinstance(images, list):
        return []
    return [entry for entry in images if isinstance(entry, dict) and "image_id" in entry]


def build_artifact(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Wrap per-image results in the versioned artifact envelope."""
    return {
        # ``generated`` + ``commit`` rather than fresh spellings: they are the
        # names the other provenance-stamped experiment artifacts already use
        # (socket_symbol_gate.json, verdict_vs_outcome, r6_targets), and
        # ``schema_version`` matches experiments/dumps/manifest.json.
        "schema_version": SCHEMA_VERSION,
        "generated": utc_timestamp(),
        "commit": git_commit(),
        "generator": "experiments/ground_truth_harness.py",
        "rung_ladder": [
            {"rung_id": r.rung_id, "label": r.label, "metadata_key": r.metadata_key}
            for r in RUNGS
        ] + [{"rung_id": UNATTRIBUTED_RUNG, "label": "remainder", "metadata_key": None}],
        "images": entries,
    }


def render_table(artifact: dict[str, Any]) -> str:
    """A one-line-per-image summary for the terminal."""
    lines = [
        f"{'image':<44} {'exit':>4} {'ok':>5} {'banner':<22} "
        f"{'exact':>8} {'wrong':>7} {'absent':>8} {'>floor':>8} {'agree':>7}"
    ]
    for entry in artifact["images"]:
        run = entry["run"]
        sym = entry["symbols"]
        if sym.get("measured"):
            # None, not zero, when the column is withheld: a runtime-frame row
            # has no meaningful text floor, and printing 0 would read as "no
            # match cleared it" rather than "the column does not apply".
            floor = sym["exact_above_text_floor"]
            cells = (
                f"{sym['exact']:>8} {sym['present_but_wrong']:>7} "
                f"{sym['absent']:>8} {'-' if floor is None else floor:>8} "
                f"{sym['agreement']:>7.4f}"
            )
        else:
            cells = f"{'-':>8} {'-':>7} {'-':>8} {'-':>8} {'-':>7}"
        lines.append(
            f"{entry['image_id']:<44} {run['exit_code']:>4} "
            f"{str(run['success']):>5} {str(run['kernel_version'])[:22]:<22} {cells}"
        )
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Command-line interface for the harness."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "--reuse-cache",
        dest="force_extract",
        action="store_false",
        default=False,
        help="reuse a cached ISF when one exists (the default)",
    )
    parser.add_argument(
        "--force-extract",
        dest="force_extract",
        action="store_true",
        help="re-run the cascade even when a cached ISF exists",
    )
    parser.add_argument(
        "--only",
        action="append",
        default=None,
        metavar="IMAGE_ID",
        help="measure only this image (repeatable)",
    )
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--output", type=Path, default=DEFAULT_ARTIFACT)
    parser.add_argument(
        "--no-hash",
        dest="hash_dumps",
        action="store_false",
        help="skip sha256 of the dumps (they run to gigabytes)",
    )
    parser.add_argument("--downloads", type=Path, default=None)
    parser.add_argument(
        "--acquired-root",
        type=Path,
        default=None,
        help="directory of acquired *.lime dumps (default: experiments/dumps/acquired)",
    )
    parser.add_argument(
        "--pixel7-root",
        type=Path,
        default=None,
        help=(
            "directory holding the Pixel 7 LiME dump and its kallsyms "
            "(default: ../pakunoda_spielwiese/dumps/pixel7)"
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Measure every selected image, write the artifact, print the summary."""
    args = parse_args(argv)
    every_image = full_corpus(args.downloads, args.acquired_root, args.pixel7_root)
    corpus = every_image
    if args.only:
        wanted = set(args.only)
        corpus = tuple(i for i in every_image if i.image_id in wanted)
        if not corpus:
            print(f"no image matched {sorted(wanted)}", file=sys.stderr)
            return 2

    fresh = []
    for image in corpus:
        print(f"[{image.image_id}] measuring...", file=sys.stderr, flush=True)
        run = obtain_run(image, args.cache_dir, force=args.force_extract)
        fresh.append(measure_image(image, run, hash_dumps=args.hash_dumps))

    entries = merge_entries(
        _previous_entries(args.output), fresh, tuple(i.image_id for i in every_image)
    )

    artifact = build_artifact(entries)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")
    print(render_table(artifact))
    print(f"\nartifact: {sanitize_path(args.output)} (schema {SCHEMA_VERSION})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
