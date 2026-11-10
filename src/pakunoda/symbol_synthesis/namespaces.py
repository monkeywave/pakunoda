"""The namespace family: ``net_namespace_list``, ``init_pid_ns`` and ``init_user_ns``.

Also home to `_published_derivation`, the symbol-table source the corroborated
recoveries (``iomem_resource`` included) check against.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from pakunoda.init_task import btf_member_offset
from pakunoda.recovery.list_sentinels import (
    NET_NAMESPACE_LIST_NO_ANCHOR_WARNING,
    recover_net_namespace_list,
    tolerating_list_poison2,
)
from pakunoda.symbol_synthesis.registry import bind_steps

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.core.translate import MapRegime, VirtualTranslator
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.context import _NamespaceInputs
    from pakunoda.symbol_synthesis.frames import _KaslrFrame
    from pakunoda.symbol_synthesis.pointer_chains import NsproxyChain, _ChainAnchors
    from pakunoda.symbol_synthesis.readers import _PhysMemory
    from pakunoda.symbol_synthesis.registry import GapFillStep, GapFillStepClass
    from pakunoda.symbol_synthesis.reporting import _Publication


from pakunoda._logging import synthesis_logger as logger
from pakunoda.core.reads import phys_word_reader
from pakunoda.symbol_synthesis.pointer_chains import _dereference, _init_task_pointer
from pakunoda.symbol_synthesis.sources import (
    DerivationSource,
    _corroborate,
    _only_if_image_resident,
)

#: Filed when the agreed ``init_pid_ns`` address could not be inspected: the
#: structural gates that confirm it never ran, so it is not accepted.
PID_NAMESPACE_UNREADABLE_WARNING = (
    "'{symbol}' was withheld, not merely absent: the agreed address {value:#x} "
    "could not be read as a pid_namespace, so the level and child_reaper "
    "checks that confirm the *initial* namespace never ran."
)


#: Filed when the agreed ``init_pid_ns`` candidate is some other namespace.
#:
#: ``level`` is the depth in the pid-namespace hierarchy and the initial
#: namespace is its root (level 0); a container's namespace differs here.
PID_NAMESPACE_LEVEL_WARNING = (
    "'{symbol}' was withheld, not merely absent: the pid_namespace at "
    "{value:#x} has level={level}, and the initial namespace is the root of "
    "the hierarchy, so its level is 0. Volatility would walk a container's "
    "namespace as if it were the host's."
)


#: Filed when the agreed ``init_pid_ns`` candidate has no usable ``child_reaper``.
#:
#: Every live pid_namespace has a task that inherits its orphans (PID 1 for the
#: initial one), so a candidate without a plausible ``child_reaper`` is not one.
PID_NAMESPACE_CHILD_REAPER_WARNING = (
    "'{symbol}' was withheld, not merely absent: the pid_namespace at "
    "{value:#x} has a child_reaper that does not read as a task_struct "
    "({detail}). Every live pid_namespace has one."
)


def _recover_net_namespace_list_step(
    init_net: DerivationSource,
    btf_table: BTFTypeTable,
    read_ptr: Callable[[int], int | None],
    translator: VirtualTranslator,
    out: _Publication,
) -> None:
    """Walk init_net's own ring to its one static node, or say why not.

    Vol3 sockstat needs `net_namespace_list` to report any socket. init_net is
    on the ring, so the sentinel is reached by walking rather than scanning. The
    other nodes are slab netns objects, so *translator* must be the walking one.
    Without an ``init_net`` the refusal carries that anchor's own reason.
    """
    name = "net_namespace_list"
    if init_net.va is None:
        out.one(name, None, f"{NET_NAMESPACE_LIST_NO_ANCHOR_WARNING} {init_net.silence}")
        return
    out.one(
        name,
        *recover_net_namespace_list(
            init_net.va,
            btf_table=btf_table,
            read_ptr=read_ptr,
            va_to_phys=translator.translate,
            in_image=translator.in_image_window,
        ),
    )


@dataclass(frozen=True)
class NetNamespaceListStep:
    """`_recover_net_namespace_list_step` as a registry step.

    Read through the *walking* translator: netns ring nodes are slab, and on
    an LA57 kernel (no default linear base) or a CONFIG_RANDOMIZE_MEMORY one
    (a default base that is wrong) only a verified walk reaches them.
    """

    name: ClassVar[str] = "net_namespace_list"
    init_net: DerivationSource
    btf_table: BTFTypeTable
    mem: _PhysMemory
    translator: VirtualTranslator

    @classmethod
    def bind(cls, ctx: _NamespaceInputs) -> NetNamespaceListStep:
        """Bind to the recovered ``init_net`` and the walking translator."""
        return cls(ctx.anchors.init_net, ctx.btf_table, ctx.mem, ctx.translator)

    def run(self, out: _Publication) -> None:
        """Walk init_net's ring and publish or refuse ``net_namespace_list``."""
        _recover_net_namespace_list_step(
            self.init_net,
            self.btf_table,
            tolerating_list_poison2(
                self.mem.ptr, phys_word_reader(self.mem.dump, self.mem.arch, swallow=(Exception,))
            ),
            self.translator,
            out,
        )


def _upid_zero_namespace(
    btf_table: BTFTypeTable,
    owner: DerivationSource,
    *,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> DerivationSource:
    """Read ``pid.numbers[0].ns`` out of the ``struct pid`` *owner* names.

    Not `_dereference`: ``numbers`` is an array of ``struct upid`` embedded in
    the object, so the wanted word is at ``pid + numbers_offset + ns_offset``.
    Index 0 is the outermost (initial) namespace, so no element stride is
    assumed, which keeps this correct whatever size ``struct upid`` has.
    """
    name = f"{owner.name} -> pid.numbers[0].ns"
    if owner.va is None:
        return DerivationSource(name, None, owner.silence)
    ns_at = _upid_zero_ns_offset(btf_table)
    if ns_at is None:
        return DerivationSource(name, None, _UPID_NS_UNDESCRIBED_SILENCE)
    pid_phys = va_to_phys(owner.va)
    if pid_phys is None:
        return DerivationSource(name, None, _PID_UNTRANSLATED_SILENCE.format(owner.va))
    va = read_ptr(pid_phys + ns_at)
    if va is None:
        return DerivationSource(name, None, _UPID_NS_UNREAD_SILENCE.format(ns_at))
    return DerivationSource(name, va)


#: `_upid_zero_namespace`'s silence when BTF lacks either member it adds up.
_UPID_NS_UNDESCRIBED_SILENCE = "BTF does not describe both 'pid.numbers' and 'upid.ns'"

#: `_upid_zero_namespace`'s silence when the ``struct pid`` (``{0}``) did not translate.
_PID_UNTRANSLATED_SILENCE = "struct pid at {0:#x} did not translate to a physical address"

#: `_upid_zero_namespace`'s silence when ``numbers[0].ns`` (at ``+{0}``) held no pointer.
_UPID_NS_UNREAD_SILENCE = "pid.numbers[0].ns (at +{0}) did not read as a kernel pointer"


def _upid_zero_ns_offset(btf_table: BTFTypeTable) -> int | None:
    """``offsetof(pid, numbers) + offsetof(upid, ns)``, or None if BTF lacks either."""
    numbers_off = btf_member_offset(btf_table, "pid", "numbers")
    ns_off = btf_member_offset(btf_table, "upid", "ns")
    if numbers_off is None or ns_off is None:
        return None
    return numbers_off + ns_off


def _reject_on_level(
    symbol: str,
    va: int,
    phys: int,
    btf_table: BTFTypeTable,
    read_u32: Callable[[int], int | None],
) -> str:
    """Reject a candidate namespace that is not the root of the hierarchy.

    Returns the refusal, or ``""`` when the gate passes or cannot run. A member
    BTF does not describe leaves the gate unrun rather than failing it: absent
    evidence is not evidence against.
    """
    level_off = btf_member_offset(btf_table, "pid_namespace", "level")
    if level_off is None:
        return ""
    level = read_u32(phys + level_off)
    if level is None:
        return PID_NAMESPACE_UNREADABLE_WARNING.format(symbol=symbol, value=va)
    if level != 0:
        return PID_NAMESPACE_LEVEL_WARNING.format(
            symbol=symbol,
            value=va,
            level=level,
        )
    return ""


def _reject_on_child_reaper(
    symbol: str,
    va: int,
    phys: int,
    btf_table: BTFTypeTable,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    regime: Callable[[int], MapRegime | None],
) -> str:
    """Reject a candidate namespace whose ``child_reaper`` is not a task.

    Returns the refusal, or ``""`` when the gate passes or cannot run. The test
    is deliberately weak -- a kernel pointer that resolves to readable memory --
    because the reaper is a slab ``task_struct`` and a stronger claim would
    reject honest candidates on partially captured dumps. A reaper that does not
    translate but that *regime* places in a kernel mapping is no evidence either
    way (on LA57 without a verified walk the linear base is unknown); only a
    pointer in no kernel mapping refuses.
    """
    reaper_off = btf_member_offset(btf_table, "pid_namespace", "child_reaper")
    if reaper_off is None:
        return ""
    reaper_va = read_ptr(phys + reaper_off)
    if reaper_va is None:
        return PID_NAMESPACE_CHILD_REAPER_WARNING.format(
            symbol=symbol,
            value=va,
            detail=f"the field at +{reaper_off} is not a kernel pointer",
        )
    if va_to_phys(reaper_va) is not None:
        return ""
    return _reject_untranslatable_reaper(symbol, va, reaper_va, regime)


def _reject_untranslatable_reaper(
    symbol: str,
    va: int,
    reaper_va: int,
    regime: Callable[[int], MapRegime | None],
) -> str:
    """The refusal for a ``child_reaper`` that did not translate, or ``""``.

    ``""`` -- no evidence either way -- while *regime* still places the
    reaper in a kernel mapping; only a pointer in no mapping at all refuses.
    """
    if regime(reaper_va) is not None:
        logger.debug(
            "%s: child_reaper=%#x is in a kernel mapping this dump cannot "
            "translate; the gate has no evidence either way",
            symbol,
            reaper_va,
        )
        return ""
    return PID_NAMESPACE_CHILD_REAPER_WARNING.format(
        symbol=symbol,
        value=va,
        detail=f"child_reaper={reaper_va:#x} does not translate to "
        f"physical memory and lies in no kernel mapping",
    )


def _reject_implausible_pid_namespace(
    symbol: str,
    va: int,
    *,
    btf_table: BTFTypeTable,
    read_ptr: Callable[[int], int | None],
    read_u32: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    regime: Callable[[int], MapRegime | None],
) -> str:
    """Return ``""`` when *va* reads as the initial pid_namespace, else why not.

    Structural cross-checks, applied only after `_corroborate` has accepted the
    address, and only able to take that acceptance away. They are not
    selectors: keeping the lone survivor of a weak filter over many candidates
    would fabricate an identity.
    """
    phys = va_to_phys(va)
    if phys is None:
        return PID_NAMESPACE_UNREADABLE_WARNING.format(symbol=symbol, value=va)
    return _reject_on_level(symbol, va, phys, btf_table, read_u32) or (
        _reject_on_child_reaper(
            symbol,
            va,
            phys,
            btf_table,
            read_ptr,
            va_to_phys,
            regime,
        )
    )


def _recover_pid_and_user_ns_step(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    chain: NsproxyChain,
    init_cred: DerivationSource,
    reads: _PhysMemory,
    translator: VirtualTranslator,
    *,
    image_window: tuple[int, int] | None,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
    out: _Publication,
) -> None:
    """Corroborate init_pid_ns, then init_user_ns from it and init_cred.

    init_user_ns is only as good as its anchors, so both go in as sources: a
    refused init_pid_ns or init_cred propagates its own reason rather than
    reading as an unexplained silence.
    """
    pid_ns_va, pid_ns_refusal = _recover_init_pid_ns(
        btf_table,
        init_task_phys,
        chain,
        read_ptr=reads.ptr,
        read_u32=reads.u32,
        va_to_phys=translator.translate,
        regime=translator.regime,
        image_window=image_window,
        symbols=symbols,
        reshift=reshift,
    )
    out.one("init_pid_ns", pid_ns_va, pid_ns_refusal)
    out.one(
        "init_user_ns",
        *_recover_init_user_ns(
            btf_table,
            pid_ns=DerivationSource("init_pid_ns", pid_ns_va, pid_ns_refusal),
            init_cred=init_cred,
            read_ptr=reads.ptr,
            va_to_phys=translator.translate,
            image_window=image_window,
            symbols=symbols,
            reshift=reshift,
        ),
    )


@dataclass(frozen=True)
class PidUserNsStep:
    """`_recover_pid_and_user_ns_step` as a registry step.

    `run` looks the function up by its module-global name at call time, so a
    patch of it takes effect. Read through the *walking* translator:
    ``struct pid`` and the child_reaper task are slab.
    """

    name: ClassVar[str] = "pid_user_ns"
    btf_table: BTFTypeTable
    init_task_phys: int
    chain: NsproxyChain
    init_cred: DerivationSource
    mem: _PhysMemory
    translator: VirtualTranslator
    image_window: tuple[int, int] | None
    symbols: Mapping[str, int] | None
    reshift: Callable[[int], int]

    @classmethod
    def bind(cls, ctx: _NamespaceInputs) -> PidUserNsStep:
        """Bind to the ``nsproxy`` chain, ``init_cred`` and the walking translator."""
        return cls(
            ctx.btf_table,
            ctx.init_task_phys,
            ctx.anchors.nsproxy,
            ctx.anchors.init_cred,
            ctx.mem,
            ctx.translator,
            ctx.image_window,
            ctx.symbols,
            ctx.frame.reshift,
        )

    def run(self, out: _Publication) -> None:
        """Corroborate and publish (or refuse) ``init_pid_ns`` and ``init_user_ns``."""
        _recover_pid_and_user_ns_step(
            self.btf_table,
            self.init_task_phys,
            self.chain,
            self.init_cred,
            self.mem,
            self.translator,
            image_window=self.image_window,
            symbols=self.symbols,
            reshift=self.reshift,
            out=out,
        )


def _namespace_steps(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    anchors: _ChainAnchors,
    mem: _PhysMemory,
    translator: VirtualTranslator,
    image_window: tuple[int, int] | None,
    symbols: Mapping[str, int] | None,
    frame: _KaslrFrame,
) -> tuple[GapFillStep, ...]:
    """The namespace family that follows slab pointers, bound in `NAMESPACE_STEPS` order.

    A positional wrapper for tests; the synthesis binds the `STEP_SPECS`
    namespace rows from `context._NamespaceInputs` directly. *translator* must
    be the walking one, because every object these steps follow is slab.
    """
    # Imported here so step modules have no module-level run-time import of
    # the binding contexts.
    from pakunoda.symbol_synthesis.context import _NamespaceInputs

    inputs = _NamespaceInputs(
        btf_table=btf_table,
        init_task_phys=init_task_phys,
        anchors=anchors,
        mem=mem,
        translator=translator,
        image_window=image_window,
        symbols=symbols,
        frame=frame,
    )
    return bind_steps(NAMESPACE_STEPS, inputs)


#: The namespace family, in order, as `_namespace_steps` binds it; equal to the
#: namespace rows of `synthesis.STEP_SPECS` (pinned by `test_symbol_families`).
NAMESPACE_STEPS: tuple[GapFillStepClass[_NamespaceInputs], ...] = (
    NetNamespaceListStep,
    PidUserNsStep,
)


def _published_derivation(
    symbol: str,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> DerivationSource:
    """The value an earlier rung already resolved, back in the runtime frame.

    Both namespaces are exported, so kallsyms or the ``__ksymtab`` carve has
    usually answered already. That is a reason to check against the value,
    not to stand down: `PakunodaConfig.verify_data_symbol_recovery` runs the
    recoveries exactly where the answer is known.

    *symbols* holds de-shifted ISF addresses while every other source reads
    live memory, so the value is re-shifted into the runtime frame.
    """
    name = f"the symbol table's '{symbol}'"
    if symbols is None:
        return DerivationSource(
            name,
            None,
            "no symbol table was supplied to the synthesis",
        )
    published = symbols.get(symbol)
    if published is None:
        return DerivationSource(
            name,
            None,
            f"'{symbol}' is not among the symbols this dump yielded",
        )
    return DerivationSource(name, reshift(published))


def _recover_init_pid_ns(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    chain: NsproxyChain,
    *,
    read_ptr: Callable[[int], int | None],
    read_u32: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    regime: Callable[[int], MapRegime | None],
    image_window: tuple[int, int] | None,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> tuple[int | None, str]:
    """Return the runtime VA of ``init_pid_ns``, or None and why it was refused.

    A hard requirement of ``linux.pidhashtable``, which walks whatever
    namespace it is handed, so a wrong answer is worse than none. Hence three
    derivations independent in the kernel's own bookkeeping, corroborated and
    then structurally checked: ``nsproxy.pid_ns_for_children`` (namespace
    assignment), ``pid.numbers[0].ns`` (PID allocation) and the symbol table.
    Before 4.19 there is no ``task_struct.thread_pid``; BTF's silence about it
    drops the second source, so no version test is written here.
    """
    sources = _init_pid_ns_sources(
        btf_table,
        init_task_phys,
        chain,
        read_ptr=read_ptr,
        va_to_phys=va_to_phys,
        image_window=image_window,
        symbols=symbols,
        reshift=reshift,
    )
    agreed, refusal = _corroborate("init_pid_ns", sources)
    if agreed is None:
        return None, refusal
    rejection = _reject_implausible_pid_namespace(
        "init_pid_ns",
        agreed,
        btf_table=btf_table,
        read_ptr=read_ptr,
        read_u32=read_u32,
        va_to_phys=va_to_phys,
        regime=regime,
    )
    return (None, rejection) if rejection else (agreed, "")


def _init_pid_ns_sources(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    chain: NsproxyChain,
    *,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    image_window: tuple[int, int] | None,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> list[DerivationSource]:
    """`_recover_init_pid_ns`'s three derivations, each kept only if image-resident.

    In order: ``nsproxy.pid_ns_for_children``, ``thread_pid``'s
    ``numbers[0].ns``, and the symbol table's value.
    """
    return [
        _only_if_image_resident(source, image_window)
        for source in (
            _dereference(
                btf_table,
                chain.as_source(),
                "nsproxy",
                "pid_ns_for_children",
                read_ptr=read_ptr,
                va_to_phys=va_to_phys,
            ),
            _upid_zero_namespace(
                btf_table,
                _init_task_pointer(btf_table, init_task_phys, "thread_pid", read_ptr),
                read_ptr=read_ptr,
                va_to_phys=va_to_phys,
            ),
            _published_derivation("init_pid_ns", symbols, reshift),
        )
    ]


def _recover_init_user_ns(
    btf_table: BTFTypeTable,
    *,
    pid_ns: DerivationSource,
    init_cred: DerivationSource,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
    image_window: tuple[int, int] | None,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> tuple[int | None, str]:
    """Return the runtime VA of ``init_user_ns``, or None and why it was refused.

    Same acceptance rule as ``init_pid_ns``. ``init_pid_ns.user_ns`` and
    ``init_cred.user_ns`` are written by different subsystems, so their
    agreement is evidence; *pid_ns* is a source so a refusal keeps its reason.
    """
    sources = [
        _only_if_image_resident(source, image_window)
        for source in (
            _dereference(
                btf_table,
                pid_ns,
                "pid_namespace",
                "user_ns",
                read_ptr=read_ptr,
                va_to_phys=va_to_phys,
            ),
            _dereference(
                btf_table,
                init_cred,
                "cred",
                "user_ns",
                read_ptr=read_ptr,
                va_to_phys=va_to_phys,
            ),
            _published_derivation("init_user_ns", symbols, reshift),
        )
    ]
    return _corroborate("init_user_ns", sources)
