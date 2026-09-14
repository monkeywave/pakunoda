"""Volatility 3 bugs that make a plugin fail on a profile that is perfectly good.

`generators.isf_validator.document_plugin_readiness` answers exactly one question --
does this profile supply what a plugin looks up? -- and a plugin can fail
without the answer being "no". ``linux.kallsyms.Kallsyms`` raises
``TypeError`` on every x86_64 kernel since 4.19 because Volatility hands a
plain ``int`` to a function that accepts only a ``Pointer``; no ISF, ours or
dwarf2json's, can make that call succeed. Until this module existed the two
kinds of failure were indistinguishable in our own sweeps, and we spent a
session hunting a profile gap that was not there.

**This registry is a deliberate sibling of `core.vol3_contract.PLUGIN_CONTRACTS`,
not an extension of it.** A contract states what we owe Volatility; a defect
states what Volatility owes itself. Merging them would let an upstream bug
excuse a missing symbol, which is the precise confusion the split prevents:
`document_plugin_readiness` reads this table for annotation only and its verdicts are
computed as if the table were empty.

**The admission rule.** An entry is admitted only when the failure reproduces
against a *dwarf2json ground-truth* ISF. That is what stops the table becoming
an excuse bucket. A failure that does not reproduce on ground truth is our bug,
stays BROKEN in the readiness gate, and does not belong here.

`DefectEvidence` names the one honest exception. Several entries below were
read out of Volatility's source and reasoned to a conclusion rather than
reproduced against a dwarf2json ISF -- some because no dump in our corpus sits
in the kernel window that reaches the code, one because two other entries in
this very table mask it. "Not reproduced" means *not reproduced on ground
truth*, which is narrower than "never executed": two of them have since been
run against a Pakunoda profile of a real 7.0 image, one raising exactly the
predicted exception and one proving the predicted exception does not fire on
our own profiles at all. Each says which in its ``evidence_note``. Admitting
them silently alongside the ground-truth reproductions would launder an
argument into a measurement, so they carry `DefectEvidence.SOURCE_READ` and
every consumer can tell the two apart. `tests/unit/core/test_upstream_defects.py` enforces that
each entry names its evidence in the shape its class requires.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from pakunoda.core.vol3_contract import (
    ANY_ARCH,
    ANY_RELEASE,
    DEFAULT_VOL_BUILD,
    KernelRange,
    VolatilityRange,
    VolBuild,
    # Scope is asked and answered identically here, and restating the two-line
    # rule is how the two modules would come to disagree about "applies".
    scope_applies,
)

if TYPE_CHECKING:
    from pakunoda.core.version_utils import Release

#: A defect in the framework rather than in one plugin, spelled as a constant
#: so a table entry reads as a deliberate breadth rather than a missing name.
#: No entry claims it yet; the field exists because the automagic stacker and
#: the symbol-table constructor fail ahead of every plugin, and pinning one of
#: those to a single plugin name would misreport it thirty times.
ANY_PLUGIN = "*"


class DefectEvidence(Enum):
    """How strongly an entry's presence in this table is supported.

    `GROUND_TRUTH_RUN` is the admission rule met in full: the failure was
    executed against a dwarf2json ISF, with no Pakunoda artefact anywhere in
    the run. `SOURCE_READ` is strictly weaker and means exactly one thing --
    *not reproduced on ground truth*, which is what the admission rule asks
    for. It does not mean the code path has never been executed: two entries
    here were reached on a real 7.0 image against a Pakunoda profile, which
    establishes the behaviour but not the rule, so they stay `SOURCE_READ`.
    Only a reproduction on a dwarf2json ISF promotes an entry.
    """

    GROUND_TRUTH_RUN = "ground-truth-run"
    SOURCE_READ = "source-read"


@dataclass(frozen=True)
class UpstreamDefect:
    """One Volatility bug, the scope it bites in, and the evidence for it.

    ``signature`` is a regular expression matched against a failing plugin's
    stderr, and it is ``None`` for the two defects that produce no diagnostic
    at all: a wrong PREL32 anchor and a wrong module window both return
    plausible data and exit zero. A silent defect cannot be recognised from a
    log, which is why the field admits ``None`` rather than carrying a pattern
    that would never fire; such an entry is still reported by
    `defects_for_plugin`, where the scope rather than the output decides.
    """

    plugin: str
    summary: str
    issue_url: str | None
    vol3_range: VolatilityRange
    kernel_range: KernelRange
    arch_scope: frozenset[str]
    signature: str | None
    patch: str | None
    evidence: DefectEvidence
    evidence_note: str

    @property
    def reproduced_on_ground_truth(self) -> str:
        """What was run on a dwarf2json ISF, empty when nothing was.

        The admission rule as a single readable value. It is a property rather
        than a stored field so that it cannot say "reproduced" about an entry
        whose `evidence` is `DefectEvidence.SOURCE_READ`; the underlying prose
        lives in ``evidence_note``, which is truthful for both classes.
        """
        if self.evidence is not DefectEvidence.GROUND_TRUTH_RUN:
            return ""
        return self.evidence_note

    def targets(self, plugin: str | None) -> bool:
        """Whether this entry speaks about *plugin*, ``None`` meaning any plugin.

        Shared by `applies_to` and `match_stderr` so a framework-wide entry
        cannot be visible to one of them and invisible to the other.
        """
        return plugin is None or self.plugin in (plugin, ANY_PLUGIN)

    def asked_by(self, build: VolBuild) -> bool:
        """Whether *build* of Volatility carries this defect at all.

        Named after `vol3_contract.TypeRequirement.asked_by`, which asks the
        same question of the same `VolatilityRange`: one predicate, one name.
        """
        return self.vol3_range.contains(build)

    def applies_to(
        self,
        plugin: str,
        release: Release | None = None,
        arch: str | None = None,
        build: VolBuild = DEFAULT_VOL_BUILD,
    ) -> bool:
        """Whether this defect can bite *plugin* on this kernel, arch and build."""
        if not self.targets(plugin):
            return False
        if not self.asked_by(build):
            return False
        return scope_applies(self.kernel_range, self.arch_scope, release, arch)

    def matches(self, stderr: str) -> bool:
        """Whether *stderr* carries this defect's fingerprint."""
        if self.signature is None:
            return False
        return re.search(self.signature, stderr) is not None

    def as_dict(self) -> dict[str, str | None]:
        """The JSON shape a report emits, evidence class included.

        The class is carried alongside the prose so a machine reader can tell a
        reproduced defect from a source-read one without parsing English.
        """
        return {
            "summary": self.summary,
            "issue_url": self.issue_url,
            "patch": self.patch,
            "evidence": self.evidence.value,
            "evidence_note": self.evidence_note,
        }


#: The one in-repo fix, named once because both PREL32 entries below cite it.
#: Paths in this table are relative to the repository root.
_PREL32_PATCH = "patches/vol3-kernel_symbol-prel32.patch"

#: The oldest build the PREL32 defects are *established* on, not the release
#: that introduced them. Open-ended above because 2.28.2 -- the newest build on
#: this machine -- still carries them.
#:
#: The lower bound is pip 2.27.0, and it is 2.27.0 rather than 2.27.1 on a
#: source read of the build this repo actually installs. This window used to
#: open at 2.27.1 with a comment saying the defects "predate 2.27.1 in the
#: source" while declining to say so in the data -- which was harmless only
#: while `core.vol3_contract.DEFAULT_VOL_BUILD` sat above it. Once the default
#: moved to the pinned `VOL_PIP` (see that constant for why), a window opening
#: at 2.27.1 reported the pinned build as carrying *no* PREL32 defect, which is
#: false.
#:
#: What was read, in ``framework/symbols/linux/extensions/__init__.py`` of
#: ``volatility3==2.27.0`` as installed in this repo's venv: ``kernel_symbol.
#: _offset_to_ptr`` is ``return (self.vol.offset + off) & long_mask`` -- a
#: plain ``int``, anchored on the struct base -- and ``_do_get_name`` hands
#: that int to ``utility.pointer_to_string``. That is defect one and defect two
#: below, verbatim. The two GROUND_TRUTH_RUN reproductions remain what they
#: say they are: runs on 2.27.1 and 2.28.2. 2.27.0 is carried on the source
#: read, which is the same standard the SOURCE_READ entries in this table are
#: admitted on.
_MEASURED_BUILDS = VolatilityRange(introduced=(2, 27, 0))

#: ``CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`` arrived in 4.19 and is the default on
#: x86_64 and arm64 from that release on, so the window is a kernel window and
#: not an architecture one.
_PREL32_KERNELS = KernelRange(introduced=(4, 19))

#: Linux 7.0 made the kallsyms address table *self*-relative -- each entry is
#: decoded as ``addr = &offsets[i] + offsets[i]`` through ``offset_to_ptr`` --
#: and deleted ``kallsyms_relative_base`` outright (commit a081b5789255, Ard
#: Biesheuvel, first released in v7.0). Volatility models two container shapes
#: only, absolute and relative-to-a-base, so the window opens at the first
#: release that carries the third one.
_SELF_RELATIVE_KALLSYMS_KERNELS = KernelRange(introduced=(7, 0))

#: Commit 37ade54f386c (Petr Pavlu, first released in v6.19) removed the
#: ``module`` field from ``struct taint_flag``, which Volatility's taint helper
#: reads unconditionally. Open-ended above: the field has not come back.
_TAINT_FLAG_KERNELS = KernelRange(introduced=(6, 19))

#: The taint defect is one bug reached through two plugins, so the prose is
#: written once. Keying it per plugin rather than on `ANY_PLUGIN` is deliberate:
#: the helper is called with ``is_module=True`` by exactly these two, and a
#: framework-wide entry would warn about thirty plugins the bug cannot touch.
_TAINT_FLAG_SUMMARY = (
    "utilities/tainting.py:94 does 'if is_module and not taint_flag.module: "
    "continue' in _module_flags_taint_post_4_10_rc1, but 6.19 removed the "
    "module field from struct taint_flag, so on a profile that reports a real "
    "taint_flags element count the member lookup raises AttributeError for "
    "every module whose taints are rendered. This is UNREACHABLE on a "
    "Pakunoda profile: we emit taint_flags as a zero-length array "
    "(vol3_contract.py:1014-1023), _get_kernel_taint_flags_list returns the "
    "empty list, and the falsy check at tainting.py:131 routes to "
    "_module_flags_taint_pre_4_10_rc1, which iterates the framework's own "
    "linux_constants.TAINT_FLAGS Python objects -- whose .module is a Python "
    "attribute -- and never touches the kernel struct"
)

#: One bug reached two ways prints one traceback, so the fingerprint is
#: written once beside the prose both entries already share.
_TAINT_FLAG_SIGNATURE = r"AttributeError:.*taint_flag\.module"

_TAINT_FLAG_NOTE = (
    "not reproduced: the corpus holds no dwarf2json ground-truth ISF for a "
    "6.19 kernel, and the admission rule is a reproduction on ground truth "
    "rather than an argument, so this stays SOURCE_READ. What has been "
    "measured is the negative. On a Pakunoda profile of a real "
    "7.0.0-30-generic image, stock Volatility 2.28.2 ran linux.lsmod.Lsmod to "
    "completion and printed a full module table with no error, because the "
    "zero-length taint_flags array routes the call to the pre-4.10 helper. An "
    "operator who sees this annotation on Pakunoda output should NOT conclude "
    "the taint column is wrong -- it is not. The entry describes what happens "
    "to a profile carrying a real element count, i.e. a dwarf2json ISF of a "
    "6.19-or-later kernel, which is precisely the case the corpus cannot "
    "supply. Established by reading framework/symbols/linux/utilities/"
    "tainting.py:94 (reached unguarded from "
    "utilities/modules.py:1702-1705 via ModuleDisplayPlugin.columns_results, "
    "which is how linux.lsmod.Lsmod gets there without naming taints at all, "
    "and directly from modxview.py:139 and :147) against Linux "
    "commit 37ade54f386c (Petr Pavlu, first released in v6.19), which deleted "
    "taint_flag.module, and against objects/__init__.py:993, where a missing "
    "member raises 'AggregateType has no attribute'. No ISF, ours or "
    "dwarf2json's, can supply a field the kernel no longer defines"
)

#: Every known Volatility defect, in declaration order.
UPSTREAM_DEFECTS: tuple[UpstreamDefect, ...] = (
    UpstreamDefect(
        plugin="linux.kallsyms.Kallsyms",
        summary=(
            "kernel_symbol._offset_to_ptr returns a plain int and passes it to "
            "utility.pointer_to_string, which raises TypeError on anything that "
            "is not a Pointer, so no PREL32 symbol name can be read at all"
        ),
        issue_url="https://github.com/volatilityfoundation/volatility3/issues/1808",
        vol3_range=_MEASURED_BUILDS,
        kernel_range=_PREL32_KERNELS,
        arch_scope=ANY_ARCH,
        signature=r"TypeError: pointer_to_string takes a Pointer",
        patch=_PREL32_PATCH,
        evidence=DefectEvidence.GROUND_TRUTH_RUN,
        evidence_note=(
            "vol.py -s <dir holding linux-6.14.0-37-generic-x86-64-vm.json> "
            "-f ~/Downloads/x86_64_ipsec_dump.lime linux.kallsyms.Kallsyms "
            "raises the identical TypeError against that pure dwarf2json ISF, "
            "with no Pakunoda artefact in the run; measured on 2.27.1 and 2.28.2"
        ),
    ),
    UpstreamDefect(
        plugin="linux.kallsyms.Kallsyms",
        summary=(
            "kernel_symbol._offset_to_ptr anchors a PREL32 offset on the struct "
            "base instead of the member's own address, so name resolves 4 bytes "
            "short and namespace 8, silently"
        ),
        issue_url=None,
        vol3_range=_MEASURED_BUILDS,
        kernel_range=_PREL32_KERNELS,
        arch_scope=ANY_ARCH,
        signature=None,
        patch=_PREL32_PATCH,
        evidence=DefectEvidence.GROUND_TRUTH_RUN,
        evidence_note=(
            "masked by the TypeError above until that is fixed; with only the "
            "TypeError fixed, 0 module symbols resolve as exported on "
            "~/Downloads/x86_64_ipsec_dump.lime under its dwarf2json ISF, and "
            "1232 do once the anchor is fixed as well"
        ),
    ),
    UpstreamDefect(
        plugin="linux.kallsyms.Kallsyms",
        summary=(
            "_cmp_symbol_name returns None for a symbol whose name is "
            "unreadable, and the binary search in "
            "_search_kernel_symbol_object_by_name then evaluates 'result > 0', "
            "so the fallback crashes the caller it was written to protect"
        ),
        issue_url=None,
        vol3_range=_MEASURED_BUILDS,
        kernel_range=_PREL32_KERNELS,
        arch_scope=ANY_ARCH,
        signature=(
            r"TypeError: '>' not supported between instances of "
            r"'NoneType' and 'int'"
        ),
        patch=_PREL32_PATCH,
        evidence=DefectEvidence.SOURCE_READ,
        evidence_note=(
            "not reproduced, and unreachable today for a reason this table "
            "itself records: _cmp_symbol_name returns None only when "
            "kernel_symbol.get_name() returns None, which needs an "
            "InvalidAddressException, and _do_get_name raises the TypeError of "
            "the first entry above before it ever reads memory. No dump can "
            "reach this branch until the first two entries are patched. "
            "Established by reading framework/symbols/linux/kallsyms.py around "
            "line 1146 against get_name()'s own exception handler"
        ),
    ),
    UpstreamDefect(
        plugin="linux.kallsyms.Kallsyms",
        summary=(
            "kallsyms.py:1419 calls bpf_prog.get_addr_region(); the method is "
            "named get_address_region, so the 4.11-to-5.7 BPF branch raises "
            "AttributeError wherever it is reached"
        ),
        issue_url=None,
        vol3_range=_MEASURED_BUILDS,
        kernel_range=KernelRange(introduced=(4, 11), removed=(5, 7)),
        arch_scope=ANY_ARCH,
        signature=r"AttributeError:.*get_addr_region",
        patch=None,
        evidence=DefectEvidence.SOURCE_READ,
        evidence_note=(
            "not reproduced: no dump in the corpus sits in the 4.11-to-5.7 "
            "window that reaches the branch. Established by reading "
            "framework/symbols/linux/kallsyms.py:1419 against the method "
            "definition at framework/symbols/linux/extensions/__init__.py:2095"
        ),
    ),
    UpstreamDefect(
        plugin="linux.kallsyms.Kallsyms",
        summary=(
            "kallsyms.py:943-947 uses kas_config.module_addr_min and "
            "module_addr_max as values, but KASConfig builds both through "
            "_get_symbol_address, so they are addresses and the module window "
            "is wrong"
        ),
        issue_url=None,
        vol3_range=_MEASURED_BUILDS,
        # The true lower bound is 2.6.27, which `Release` cannot express: it
        # carries (major, minor) only. (2, 6) is the closest expressible bound
        # and over-includes 2.6.0 to 2.6.26. Widening an informational
        # annotation is the harmless direction; narrowing it to (2, 7) would
        # drop every kernel the defect actually bites in the 2.6 line.
        kernel_range=KernelRange(introduced=(2, 6), removed=(5, 19)),
        arch_scope=ANY_ARCH,
        signature=None,
        patch=None,
        evidence=DefectEvidence.SOURCE_READ,
        evidence_note=(
            "not reproduced: no dump in the corpus reaches the branch. "
            "Established by reading framework/symbols/linux/kallsyms.py:943-947 "
            "against KASConfig's own _get_symbol_address, and against the "
            "mod_tree branch immediately above it, which does dereference its "
            "struct and is the in-file counter-example"
        ),
    ),
    UpstreamDefect(
        plugin="linux.kallsyms.Kallsyms",
        summary=(
            "kallsyms.py:352 guards the only assignment to "
            "_kallsyms_relative_base on a truthy kas_config."
            "relative_base_address, so on 7.0 -- where kallsyms_relative_base "
            "no longer exists and the offsets are self-relative -- the "
            "attribute keeps the None it is initialised to at :289 and "
            "_get_symbol_address_by_index RAISES TypeError at :534-535, "
            "subtracting a negative offset from None. Self-relative offsets "
            "are range-checked to +/-2 GiB and are routinely negative, so the "
            "raising branch is reached almost immediately; a non-negative "
            "offset takes the :537-538 path instead and is returned as if it "
            "were absolute, which is a wrong address rather than a crash"
        ),
        issue_url=None,
        vol3_range=_MEASURED_BUILDS,
        kernel_range=_SELF_RELATIVE_KALLSYMS_KERNELS,
        arch_scope=ANY_ARCH,
        # Not silent: the dominant path raises, and the traceback names the
        # None operand, so a log can recognise it. The wrong-address path is
        # the quiet minority case and is not what this pattern looks for.
        signature=(
            r"TypeError: unsupported operand type\(s\) for -: "
            r"'NoneType' and 'int'"
        ),
        patch=None,
        evidence=DefectEvidence.SOURCE_READ,
        evidence_note=(
            "not reproduced: the corpus holds no dwarf2json ground-truth ISF "
            "for a 7.0 kernel, so the admission rule cannot be met and this "
            "entry stays SOURCE_READ. The crash itself is not hypothetical -- "
            "stock Volatility 2.28.2 raised exactly this TypeError from "
            "_get_symbol_address_by_index when linux.kallsyms.Kallsyms was run "
            "against a PAKUNODA profile of a real 7.0.0-30-generic image -- "
            "but a run on our own profile is not the ground-truth "
            "reproduction the admission rule asks for. Established by reading "
            "framework/symbols/linux/kallsyms.py:289, where "
            "_kallsyms_relative_base is initialised to None; :352, whose only "
            "two container shapes are absolute and relative-to-"
            "kallsyms_relative_base, so the assignment never runs; and "
            ":534-535, which evaluates '_kallsyms_relative_base - 1 - "
            "sym_addr' on that None. Read against Linux commit a081b5789255 "
            "(Ard Biesheuvel, first released in v7.0), which made the address "
            "table self-relative via offset_to_ptr and removed "
            "kallsyms_relative_base. No ISF, ours or dwarf2json's, can supply "
            "a symbol the kernel does not have"
        ),
    ),
    UpstreamDefect(
        plugin="linux.pslist.PsList",
        summary=(
            "on 8 of the 20 corpus dumps linux.pslist exits 0 and emits a "
            "header-only table with zero process rows, on dumps whose page "
            "tables a manual walk traverses in full"
        ),
        issue_url=None,
        # Dump-specific rather than kernel-specific: 5.14, 6.1, 6.8, 6.14 and
        # 6.19 all appear on both sides of the split, so no release window
        # separates the affected dumps from the working ones. Scoping this to
        # the affected releases would state a discriminator nobody has found.
        kernel_range=ANY_RELEASE,
        # 2.28.2 was never run against this failure; the window is left open
        # above because an informational note that under-warns is the worse
        # error, and (2, 27, 0) already excludes the 2.10.0 arm64 fork, whose
        # zero-row behaviour on aarch64 is a different and known limitation.
        vol3_range=VolatilityRange(introduced=(2, 27, 0)),
        arch_scope=ANY_ARCH,
        # Silent: Volatility exits 0, reports no error, and prints the header.
        signature=None,
        patch=None,
        evidence=DefectEvidence.GROUND_TRUTH_RUN,
        evidence_note=(
            "on the four affected dumps that carry a paired dwarf2json profile "
            "(AlmaLinux 9, Debian 12 x86_64, Fedora 40 x86_64, Rocky 9) the "
            "ground-truth profile returns the identical empty table, and the "
            "2026-07-28 rebuild measured identical pslist row counts across "
            "both arms on all 16 matched dumps. Measured on stock 2.27.0 and "
            "on the 2.27.1 checkout. The suspected mechanism -- "
            "LinuxIntelVMCOREINFOStacker instantiating intel.Intel32e rather "
            "than intel.LinuxIntel32e, so the protnone-aware page-table walk "
            "never runs and to_list() returns None -- is NOT part of this "
            "reproduction: it was traced on the Arch Linux dump, which has no "
            "ground-truth profile. If that mechanism is right the defect is "
            "framework-wide rather than pslist's, and this entry's plugin key "
            "understates it"
        ),
    ),
    UpstreamDefect(
        plugin="linux.lsmod.Lsmod",
        summary=_TAINT_FLAG_SUMMARY,
        issue_url=None,
        vol3_range=_MEASURED_BUILDS,
        kernel_range=_TAINT_FLAG_KERNELS,
        arch_scope=ANY_ARCH,
        signature=_TAINT_FLAG_SIGNATURE,
        patch=None,
        evidence=DefectEvidence.SOURCE_READ,
        evidence_note=_TAINT_FLAG_NOTE,
    ),
    UpstreamDefect(
        plugin="linux.malware.modxview.Modxview",
        summary=_TAINT_FLAG_SUMMARY,
        issue_url=None,
        vol3_range=_MEASURED_BUILDS,
        kernel_range=_TAINT_FLAG_KERNELS,
        arch_scope=ANY_ARCH,
        signature=_TAINT_FLAG_SIGNATURE,
        patch=None,
        evidence=DefectEvidence.SOURCE_READ,
        evidence_note=_TAINT_FLAG_NOTE,
    ),
)


def defects_for_plugin(
    plugin: str,
    release: Release | None = None,
    arch: str | None = None,
    build: VolBuild = DEFAULT_VOL_BUILD,
) -> tuple[UpstreamDefect, ...]:
    """Every registered defect that can bite *plugin* in this scope.

    Fails open on an unknown kernel or architecture, matching
    `core.vol3_contract`: the answer is informational, and withholding a
    warning because a banner would not parse helps nobody.
    """
    return tuple(
        defect
        for defect in UPSTREAM_DEFECTS
        if defect.applies_to(plugin, release, arch, build)
    )


def match_stderr(stderr: str, plugin: str | None = None) -> tuple[UpstreamDefect, ...]:
    """Every registered defect whose signature appears in *stderr*.

    Scope is deliberately not consulted. A signature is a fingerprint of the
    failure that actually happened, and a match that falls outside the recorded
    kernel window means the window is wrong, not the match. *plugin* narrows
    the search when the caller knows which plugin produced the text.
    """
    return tuple(
        defect
        for defect in UPSTREAM_DEFECTS
        if defect.targets(plugin) and defect.matches(stderr)
    )


#: What a defect with no upstream report shows where an issue number goes.
_UNREPORTED = "unreported"

#: What a defect with no in-repo patch shows where a patch path goes.
_UNPATCHED = "none yet"


def _issue_tag(defect: UpstreamDefect) -> str:
    """The issue reference as a sweep line shows it, ``#1808`` or ``unreported``."""
    if defect.issue_url is None:
        return _UNREPORTED
    return "#" + defect.issue_url.rstrip("/").rsplit("/", 1)[-1]


def annotation_lines(stderr: str, plugin: str | None = None) -> tuple[str, ...]:
    """One ``KNOWN-UPSTREAM`` line per defect recognised in *stderr*.

    The rendering lives here rather than in ``vol3_linux_plugin_tester.sh`` so
    that the sweep and any future consumer cannot disagree about what a match
    looks like, and so it is testable without running Volatility.
    """
    return tuple(
        f"KNOWN-UPSTREAM  {_issue_tag(defect)}  fix: {defect.patch or _UNPATCHED}"
        for defect in match_stderr(stderr, plugin)
    )


def main(argv: list[str]) -> int:
    """``python -m pakunoda.core.upstream_defects <plugin> <stderr-file>``.

    Prints one annotation line per recognised defect and exits 0 when it
    recognised at least one, 1 when it did not. The sweep script reads the exit
    status, so an unreadable file is reported as "not recognised" rather than
    as a crash: a defect lookup must never be able to fail a sweep.
    """
    if len(argv) != 2:
        print("usage: upstream_defects <plugin> <stderr-file>", file=sys.stderr)
        return 2
    plugin, path = argv
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            stderr = handle.read()
    except OSError:
        return 1
    lines = annotation_lines(stderr, plugin)
    for line in lines:
        print(line)
    return 0 if lines else 1


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main(sys.argv[1:]))
