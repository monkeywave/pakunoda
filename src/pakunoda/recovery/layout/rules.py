"""The static-anchor rule table: which word of which static instance names which member.

Data only. Every entry states a fact the kernel's own initialisers establish --
``init_task.fs`` is ``&init_fs``, ``init_mm.pgd`` is ``swapper_pg_dir``,
``init_task.comm`` reads ``"swapper/0"`` (bare ``"swapper"`` on 2.6.26) -- and
`anchors.recover_static_anchors`
checks each one against the image. The measurements behind the table are the
Phase-0 anchor spike (``experiments/layout_spikes/anchor_spike.py`` and its
``.out.txt`` files) on CentOS 7 3.10 and Debian 10 4.19.

Conventions the table relies on:

* ``targets`` are *names*; the solver matches the word against the union of
  the kallsyms addresses those names resolve to, because aliases at one
  address (``init_stack``/``init_thread_union``) are the rule, not the
  exception. A target that kallsyms does not carry simply contributes nothing;
  when kallsyms carries *none* of a rule's targets the solver refuses the rule
  as unnamed (e.g. a text-only table), never as a count mismatch in the window.
  Spellings only one architecture has are never written here: the solver
  widens a ``symbol`` rule's targets by `ArchDefinition.required_symbol_aliases`
  (x86_64's ``init_top_pgt`` for ``swapper_pg_dir``), and a ``boundary`` rule
  names a ``role`` that `ArchDefinition.init_mm_boundary_aliases` spells out.
* ``expect`` is the exact number of hits the rule needs. One hit pins an
  ``EXACT`` claim; more than one is only accepted when ``ordinal`` names the
  members in declaration order (``("real_cred", "cred")``), and then each gets
  an ``ORDINAL`` claim. Any other count is a refusal -- never a tie-break.
* ``inner_words`` says the matched word sits that many pointer-sized words
  *inside* the member (``pids[0].pid`` is two words into ``pids``).
* ``since``/``until`` are ``(major, minor)`` releases, ``until`` exclusive.
  A rule with either bound needs a known kernel version; without one it is
  refused rather than guessed.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal

# WINDOW_CAP is re-exported: `sizes` and `accessor_align` import it from here.
from pakunoda.core.layout_claims import IDLE_TASK_COMMS, TASK_COMM_LEN
from pakunoda.core.layout_claims import WINDOW_CAP as WINDOW_CAP

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.core.version_utils import Release

AnchorKind = Literal["symbol", "boundary", "self", "self_list", "interior", "string", "deref_hop"]
"""How the solver matches a rule.

``symbol``
    The word equals the address of one of ``targets`` (any alias), widened
    by the architecture's `required_symbol_aliases` for each target.
``boundary``
    A ``symbol`` match whose names the architecture lists under ``role`` in
    `init_mm_boundary_aliases` (``"start_code"``, ``"brk"``); ``targets``
    is None because the table never spells a port's labels itself.
``self``
    The word equals the instance's own address.
``self_list``
    A ``list_head`` member: self-pointing in the static initialiser, or live
    with a verified back-link from the pointee. Live lists need a reader that
    reaches the pointee; image-only readers see only the self-pointing ones.
``interior``
    The word points inside the instance named by ``targets[0]`` (resolved by
    the instance-specific helper, not by count).
``string``
    The bytes at the member equal one of ``targets`` plus a NUL. Each needle
    needs its own terminating NUL, so two spellings of one name
    (``"swapper"``/``"swapper/0"``) never both match at one offset, and a
    window holding both at different offsets counts two hits and refuses.
``deref_hop``
    Resolved by the ``kthreadd_task`` hop in `anchors`; listed so the table
    is the complete inventory of what the leg claims.
"""


@dataclass(frozen=True)
class AnchorRule:
    """One anchoring fact about a member of a static instance (see module docstring)."""

    struct: str
    member: str
    instance: str
    kind: AnchorKind
    targets: tuple[str, ...] | None = None
    since: Release | None = None
    until: Release | None = None
    expect: int = 1
    ordinal: tuple[str | None, ...] | None = None
    inner_words: int = 0
    width: int | None = None
    role: str | None = None

    def applies_to(self, release: Release | None) -> bool:
        """True when ``release`` lies in ``[since, until)``; bounded rules need a release."""
        if self.since is None and self.until is None:
            return True
        if release is None:
            return False
        if self.since is not None and release < self.since:
            return False
        return self.until is None or release < self.until

    @property
    def is_bounded(self) -> bool:
        return self.since is not None or self.until is not None

    def describe(self) -> str:
        """``struct.member`` or, for an ordinal set naming several, ``struct.{a,b,c}``."""
        named = [name for name in self.ordinal or () if name is not None]
        if len(named) < 2:
            return f"{self.struct}.{self.member}"
        return f"{self.struct}.{{{','.join(named)}}}"


#: The kallsyms name of each static instance the rules scan, and its struct.
INSTANCE_STRUCTS: Mapping[str, str] = MappingProxyType(
    {
        "init_task": "task_struct",
        "init_mm": "mm_struct",
        "init_nsproxy": "nsproxy",
        "init_cred": "cred",
        "init_struct_pid": "pid",
        "init_files": "files_struct",
    }
)

#: ``init_task.stack``: ``init_stack`` since THREAD_INFO_IN_TASK (4.9), the
#: ``init_thread_union`` alias on every kernel (both are linker labels at the
#: same address where both exist).
STACK_ALIASES = ("init_stack", "init_thread_union")

#: ``init_mm.pgd``: the top-level page table. x86_64 spells it
#: ``init_top_pgt``/``init_level4_pgt`` and declares both as its
#: `required_symbol_aliases`, which the solver adds at solve time.
PGD_SYMBOL = "swapper_pg_dir"

#: The `init_mm_boundary_aliases` roles of the two ``init_mm`` boundary rules.
START_CODE_ROLE = "start_code"
BRK_ROLE = "brk"

#: Declaration order of the three self-pointers in ``init_task``.
PARENT_TRIPLE = ("real_parent", "parent", "group_leader")

#: Declaration order of the two ``init_cred`` pointers in ``init_task``.
CRED_PAIR = ("real_cred", "cred")

#: The two ``list_head`` members of ``init_mm`` in declaration order: the
#: semaphore's wait list (unnamed here, nested) and ``mmlist``.
MM_LIST_PAIR: tuple[str | None, ...] = (None, "mmlist")

#: The two ``init_time_ns`` pointers in ``init_nsproxy``, 5.6 onwards.
TIME_NS_PAIR = ("time_ns", "time_ns_for_children")

#: What ``init_task.comm`` reads (`core.layout_claims.IDLE_TASK_COMMS`: ``"swapper/0"``,
#: bare ``"swapper"`` on 2.6.26). The two are mutually exclusive NUL-terminated
#: needles, so ``expect=1`` still refuses a window that holds both.
IDLE_COMM_SPELLINGS = IDLE_TASK_COMMS


_TASK_RULES: tuple[AnchorRule, ...] = (
    AnchorRule(
        "task_struct", "comm", "init_task", "string", IDLE_COMM_SPELLINGS, width=TASK_COMM_LEN
    ),
    AnchorRule("task_struct", "fs", "init_task", "symbol", ("init_fs",)),
    AnchorRule("task_struct", "files", "init_task", "symbol", ("init_files",)),
    AnchorRule("task_struct", "nsproxy", "init_task", "symbol", ("init_nsproxy",)),
    AnchorRule("task_struct", "signal", "init_task", "symbol", ("init_signals",)),
    AnchorRule("task_struct", "sighand", "init_task", "symbol", ("init_sighand",)),
    AnchorRule("task_struct", "stack", "init_task", "symbol", STACK_ALIASES),
    AnchorRule("task_struct", "sched_class", "init_task", "symbol", ("idle_sched_class",)),
    AnchorRule("task_struct", "sched_task_group", "init_task", "symbol", ("root_task_group",)),
    AnchorRule("task_struct", "cgroups", "init_task", "symbol", ("init_css_set",)),
    AnchorRule(
        "task_struct", "thread_pid", "init_task", "symbol", ("init_struct_pid",), since=(4, 19)
    ),
    AnchorRule(
        "task_struct",
        "pids",
        "init_task",
        "symbol",
        ("init_struct_pid",),
        until=(4, 19),
        expect=3,
        ordinal=("pids", None, None),
        inner_words=2,
    ),
    AnchorRule(
        "task_struct", "cred", "init_task", "symbol", ("init_cred",), expect=2, ordinal=CRED_PAIR
    ),
    AnchorRule("task_struct", "group_leader", "init_task", "self", expect=3, ordinal=PARENT_TRIPLE),
    AnchorRule("task_struct", "children", "init_task", "deref_hop", ("kthreadd_task",)),
    AnchorRule("task_struct", "sibling", "init_task", "deref_hop", ("kthreadd_task",)),
    AnchorRule("task_struct", "tasks", "init_task", "deref_hop", ("kthreadd_task",)),
    AnchorRule("task_struct", "ptraced", "init_task", "deref_hop", ("kthreadd_task",)),
    AnchorRule("task_struct", "ptrace_entry", "init_task", "deref_hop", ("kthreadd_task",)),
)

_MM_RULES: tuple[AnchorRule, ...] = (
    AnchorRule("mm_struct", "pgd", "init_mm", "symbol", (PGD_SYMBOL,)),
    AnchorRule("mm_struct", "start_code", "init_mm", "boundary", role=START_CODE_ROLE),
    AnchorRule("mm_struct", "end_code", "init_mm", "symbol", ("_etext",)),
    AnchorRule("mm_struct", "end_data", "init_mm", "symbol", ("_edata",)),
    AnchorRule("mm_struct", "brk", "init_mm", "boundary", role=BRK_ROLE),
    AnchorRule("mm_struct", "user_ns", "init_mm", "symbol", ("init_user_ns",), since=(4, 10)),
    # start_kernel's mm_init_owner(&init_mm, &init_task) was removed in v3.16 (dc6f6c97f1d3).
    AnchorRule("mm_struct", "owner", "init_mm", "symbol", ("init_task",), until=(3, 16)),
    AnchorRule("mm_struct", "mmlist", "init_mm", "self_list", expect=2, ordinal=MM_LIST_PAIR),
)

_NSPROXY_RULES: tuple[AnchorRule, ...] = (
    AnchorRule("nsproxy", "uts_ns", "init_nsproxy", "symbol", ("init_uts_ns",)),
    AnchorRule("nsproxy", "ipc_ns", "init_nsproxy", "symbol", ("init_ipc_ns",)),
    AnchorRule("nsproxy", "pid_ns", "init_nsproxy", "symbol", ("init_pid_ns",), until=(3, 11)),
    AnchorRule(
        "nsproxy",
        "pid_ns_for_children",
        "init_nsproxy",
        "symbol",
        ("init_pid_ns",),
        since=(3, 11),
    ),
    AnchorRule("nsproxy", "net_ns", "init_nsproxy", "symbol", ("init_net",)),
    AnchorRule("nsproxy", "cgroup_ns", "init_nsproxy", "symbol", ("init_cgroup_ns",), since=(4, 6)),
    AnchorRule(
        "nsproxy",
        "time_ns",
        "init_nsproxy",
        "symbol",
        ("init_time_ns",),
        since=(5, 6),
        expect=2,
        ordinal=TIME_NS_PAIR,
    ),
)

_CRED_RULES: tuple[AnchorRule, ...] = (
    AnchorRule("cred", "user", "init_cred", "symbol", ("root_user",)),
    AnchorRule("cred", "user_ns", "init_cred", "symbol", ("init_user_ns",)),
    AnchorRule("cred", "group_info", "init_cred", "symbol", ("init_groups",)),
)

_PID_RULES: tuple[AnchorRule, ...] = (
    AnchorRule("pid", "numbers", "init_struct_pid", "symbol", ("init_pid_ns",), inner_words=1),
)

_FILES_RULES: tuple[AnchorRule, ...] = (
    AnchorRule("files_struct", "fdt", "init_files", "interior", ("init_files",)),
    AnchorRule("files_struct", "fdtab", "init_files", "interior", ("init_files",)),
    AnchorRule("fdtable", "fd", "init_files", "interior", ("init_files",)),
    AnchorRule("files_struct", "fd_array", "init_files", "interior", ("init_files",)),
)

#: Every rule the anchor leg evaluates, grouped by instance in table order.
ANCHOR_RULES: tuple[AnchorRule, ...] = (
    _TASK_RULES + _MM_RULES + _NSPROXY_RULES + _CRED_RULES + _PID_RULES + _FILES_RULES
)


def rules_for(instance: str, release: Release | None) -> tuple[AnchorRule, ...]:
    """The rules scanning ``instance`` that apply at ``release``, in table order."""
    return tuple(
        rule for rule in ANCHOR_RULES if rule.instance == instance and rule.applies_to(release)
    )


def unapplied_bounded_rules(release: Release | None) -> tuple[AnchorRule, ...]:
    """Version-bounded rules that could not be applied for want of a release."""
    if release is not None:
        return ()
    return tuple(rule for rule in ANCHOR_RULES if rule.is_bounded)
