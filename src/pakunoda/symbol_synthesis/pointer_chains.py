"""Pointer chains out of ``init_task``: ``nsproxy`` to ``init_net`` and one-hop globals.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from pakunoda.init_task import btf_member_offset

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.readers import _PhysMemory
    from pakunoda.symbol_synthesis.reporting import _Publication


from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.sources import DerivationSource, adopt_static_global


@dataclass(frozen=True)
class NsproxyChain:
    """Everything one walk of ``init_task.nsproxy`` is able to name.

    The walk used to return ``init_net`` alone and drop the intermediate
    ``nsproxy`` pointer on the floor. That made ``init_nsproxy`` -- a global
    Volatility types and dwarf2json emits -- unrecoverable for want of a read
    the module was already performing, and it cost the pid-namespace recovery
    its cheapest derivation, since ``nsproxy.pid_ns_for_children`` is one more
    dereference from a pointer that was already in hand.

    Two refusals rather than one, because the two symbols fail independently: a
    walk that reaches ``nsproxy`` and then finds ``nsproxy.net_ns`` NULL has
    *named* ``init_nsproxy`` and *refused* ``init_net``, and a single reason
    string cannot say that.
    """

    nsproxy_va: int | None
    nsproxy_refusal: str
    init_net_va: int | None
    init_net_refusal: str

    def as_source(self) -> DerivationSource:
        """The ``nsproxy`` pointer as a corroboration source."""
        return DerivationSource(
            "init_task.nsproxy",
            self.nsproxy_va,
            self.nsproxy_refusal,
        )


# ------------------------------------------------------------------
# Pointer-chain helpers
# ------------------------------------------------------------------


def _follow_nsproxy_to_init_net(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    _btf_member_offset: Any,
    _read_ptr: Any,
    _va_to_phys: Any,
) -> NsproxyChain:
    """Follow init_task.nsproxy -> nsproxy.net_ns, keeping both addresses.

    Returns a :class:`NsproxyChain`: the intermediate ``nsproxy`` pointer, the
    ``init_net`` pointer it leads to, and a refusal for each that is empty
    exactly when that address was found. Naming which of the four steps failed
    is the point of both refusals.

    The intermediate used to be discarded. It is `init_nsproxy` -- a global
    Volatility types and dwarf2json emits -- and it is also the cheapest of the
    three derivations of `init_pid_ns`, so throwing it away cost two symbols
    for no saving at all: the read had already happened.

    It returned a bare ``None`` until R26. Four distinct failures collapsed
    into one absent key, and because `net_namespace_list` is walked *from*
    `init_net`, that silence propagated: the walk was never entered, only the
    walk knew how to refuse, and 7 of the 20 corpus dumps abstained on
    `net_namespace_list` with no recorded cause at all -- the largest
    unexplained group in the first instrumented run. Naming the step is the
    difference between "this kernel does not describe nsproxy in BTF" and "the
    pointer was there but did not translate".
    """
    nsproxy_off = _btf_member_offset(btf_table, "task_struct", "nsproxy")
    if nsproxy_off is None:
        missing = "BTF does not describe 'task_struct.nsproxy'"
        return NsproxyChain(
            None,
            missing,
            None,
            (
                "BTF does not describe 'task_struct.nsproxy', so the chain to "
                "init_net has no first step."
            ),
        )
    nsproxy_va: int | None = _read_ptr(init_task_phys + nsproxy_off)
    if nsproxy_va is None:
        unread = f"the field at +{nsproxy_off} did not read as a kernel pointer"
        return NsproxyChain(
            None,
            unread,
            None,
            (
                f"init_task.nsproxy (at +{nsproxy_off}) did not read as a kernel "
                f"pointer, so init_net could not be reached."
            ),
        )
    return NsproxyChain(
        nsproxy_va,
        "",
        *_init_net_from_nsproxy(
            btf_table,
            nsproxy_va,
            _btf_member_offset,
            _read_ptr,
            _va_to_phys,
        ),
    )


def _init_net_from_nsproxy(
    btf_table: BTFTypeTable,
    nsproxy_va: int,
    _btf_member_offset: Any,
    _read_ptr: Any,
    _va_to_phys: Any,
) -> tuple[int | None, str]:
    """The second half of `_follow_nsproxy_to_init_net`: ``nsproxy.net_ns``.

    Returns ``init_net``'s VA and an empty refusal, or None and the refusal
    naming which of the last three steps failed.
    """
    nsproxy_phys = _va_to_phys(nsproxy_va)
    if nsproxy_phys is None:
        return None, _NSPROXY_UNTRANSLATED_REFUSAL.format(nsproxy_va)
    net_ns_off = _btf_member_offset(btf_table, "nsproxy", "net_ns")
    if net_ns_off is None:
        return None, _NET_NS_UNDESCRIBED_REFUSAL
    result: int | None = _read_ptr(nsproxy_phys + net_ns_off)
    if result is None:
        return None, _NET_NS_UNREAD_REFUSAL.format(net_ns_off)
    return result, ""


#: `_init_net_from_nsproxy`'s refusal when ``init_task.nsproxy`` (``{0}``) did
#: not translate.
_NSPROXY_UNTRANSLATED_REFUSAL = (
    "init_task.nsproxy={0:#x} could not be translated to a "
    "physical address; the nsproxy lives in a mapping regime this "
    "dump does not let us follow."
)

#: `_init_net_from_nsproxy`'s refusal when BTF lacks ``nsproxy.net_ns``.
_NET_NS_UNDESCRIBED_REFUSAL = (
    "BTF does not describe 'nsproxy.net_ns', so the second step of "
    "the chain to init_net cannot be taken."
)

#: `_init_net_from_nsproxy`'s refusal when ``nsproxy.net_ns`` (at ``+{0}``) held
#: no kernel pointer.
_NET_NS_UNREAD_REFUSAL = (
    "nsproxy.net_ns (at +{0}) did not read as a kernel "
    "pointer, so init_net could not be identified."
)


# ------------------------------------------------------------------
# One-hop static globals, and the corroboration rule for the rest
# ------------------------------------------------------------------


def _init_task_pointer(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    member: str,
    read_ptr: Callable[[int], int | None],
) -> DerivationSource:
    """Read one pointer member of ``init_task``, naming the step that failed.

    The shape every one-hop static global shares: ``init_task.fs`` reaches
    ``init_fs``, ``init_task.cred`` reaches ``init_cred``, ``init_task.nsproxy``
    reaches ``init_nsproxy``. Written once because the *reporting* is the half
    that gets copied wrong -- the read itself is three lines, while "BTF does
    not describe this member on this kernel" and "the member is there and held
    no kernel pointer" are the two findings a hand-written copy per symbol
    reliably collapses into one absent key.
    """
    name = f"init_task.{member}"
    offset = btf_member_offset(btf_table, "task_struct", member)
    if offset is None:
        return DerivationSource(
            name,
            None,
            f"BTF does not describe 'task_struct.{member}'",
        )
    va = read_ptr(init_task_phys + offset)
    if va is None:
        return DerivationSource(
            name,
            None,
            f"the field at +{offset} did not read as a kernel pointer",
        )
    return DerivationSource(name, va)


def _dereference(
    btf_table: BTFTypeTable,
    owner: DerivationSource,
    struct_name: str,
    member: str,
    *,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> DerivationSource:
    """Follow ``<struct_name>.<member>`` from whatever *owner* named.

    Composes rather than restarts: the result's name is the owner's with one
    more arrow on it, so a refusal three hops down still prints the whole route
    instead of its last step. A silent owner stays silent carrying its own
    reason, because the first thing that went wrong is the thing worth
    reporting -- restating it as "the second step could not be taken" is how a
    chain loses the only sentence that identified the cause.
    """
    name = f"{owner.name} -> {struct_name}.{member}"
    if owner.va is None:
        return DerivationSource(name, None, owner.silence)
    offset = btf_member_offset(btf_table, struct_name, member)
    if offset is None:
        return DerivationSource(name, None, f"BTF does not describe '{struct_name}.{member}'")
    owner_phys = va_to_phys(owner.va)
    if owner_phys is None:
        return DerivationSource(
            name, None, (f"{struct_name} at {owner.va:#x} did not translate to a physical address")
        )
    va = read_ptr(owner_phys + offset)
    if va is None:
        return DerivationSource(
            name, None, (f"{struct_name}.{member} (at +{offset}) did not read as a kernel pointer")
        )
    return DerivationSource(name, va)


# ------------------------------------------------------------------
# The synthesis's pointer-chain anchor steps (R251)
# ------------------------------------------------------------------


@dataclass(frozen=True)
class _ChainAnchors:
    """What the ``nsproxy`` walk and the one-hop globals hand to later steps.

    ``init_fs`` is kept, not discarded: its runtime VA anchors the
    ``super_blocks`` walk, which runs after the verified walker exists because
    the superblock ring is slab, reached through the linear map. ``init_cred``
    seeds ``init_user_ns``, and ``init_net`` the namespace, /proc/net and
    modules steps.
    """

    nsproxy: NsproxyChain
    init_net: DerivationSource
    init_fs: DerivationSource
    init_cred: DerivationSource


#: `recover_init_files`'s entry in `synthesis.SYNTHESIS_ORDER`.
INIT_FILES_STEP = "init_files"


def recover_init_files(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    mem: _PhysMemory,
    out: _Publication,
) -> None:
    """init_task.files -> files_struct, published as ``init_files`` (never refused)."""
    files_off = btf_member_offset(btf_table, "task_struct", "files")
    if files_off is None:
        return
    files_va = mem.ptr(init_task_phys + files_off)
    if files_va is not None:
        out.synthesized["init_files"] = out.de_shift(files_va)
        logger.debug(
            "Pointer-following: init_task.files=%#x -> init_files=%#x",
            files_va,
            out.synthesized["init_files"],
        )


#: `recover_borrowed_init_mm`'s entry in `synthesis.SYNTHESIS_ORDER`.
BORROWED_INIT_MM_STEP = "init_mm.active_mm"


def recover_borrowed_init_mm(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    mem: _PhysMemory,
    out: _Publication,
) -> int | None:
    """init_task.active_mm (else .mm) -> mm_struct, published as ``init_mm``; its runtime VA.

    init_task.mm is NULL because swapper is a kernel thread, so ``active_mm``
    is tried first. What it holds may be *borrowed* -- the last process's
    slab ``mm_struct`` -- which the ``swapper_pg_dir`` step settles: it
    overwrites this value in place (its dict slot is fixed here) or withdraws it.
    """
    for mm_field in ("active_mm", "mm"):
        mm_off = btf_member_offset(btf_table, "task_struct", mm_field)
        mm_va = None if mm_off is None else mem.ptr(init_task_phys + mm_off)
        if mm_va is not None:
            out.synthesized["init_mm"] = out.de_shift(mm_va)
            logger.debug(
                "Pointer-following: init_task.%s=%#x -> init_mm=%#x",
                mm_field,
                mm_va,
                out.synthesized["init_mm"],
            )
            return mm_va
    return None


#: `recover_init_net`'s entry in `synthesis.SYNTHESIS_ORDER`.
INIT_NET_STEP = "init_net"


def recover_init_net(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    mem: _PhysMemory,
    va_to_phys: Callable[[int], int | None],
    out: _Publication,
) -> NsproxyChain:
    """init_task.nsproxy -> nsproxy.net_ns -> net: publish or refuse ``init_net``.

    Vol3 sockstat needs init_net to access network namespace data.
    ``net_namespace_list`` is walked from init_net *after* the verified
    walker exists: the ring's other nodes are slab netns objects.
    """
    chain = _follow_nsproxy_to_init_net(
        btf_table,
        init_task_phys,
        btf_member_offset,
        mem.ptr,
        va_to_phys,
    )
    if chain.init_net_va is None:
        out.reporter.refuse("init_net", chain.init_net_refusal)
        return chain
    out.synthesized["init_net"] = out.de_shift(chain.init_net_va)
    logger.debug(
        "Pointer-following: init_task.nsproxy.net_ns=%#x -> init_net=%#x",
        chain.init_net_va,
        out.synthesized["init_net"],
    )
    return chain


#: `adopt_one_hop_globals`'s entry in `synthesis.SYNTHESIS_ORDER`.
ONE_HOP_GLOBALS_STEP = "one_hop_globals"


def adopt_one_hop_globals(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    mem: _PhysMemory,
    chain: NsproxyChain,
    image_window: tuple[int, int] | None,
    out: _Publication,
) -> _ChainAnchors:
    """Publish ``init_nsproxy``, ``init_fs`` and ``init_cred``, in that order.

    Bound to this point of the synthesis for two reasons. The residency gate
    every one of them shares needs *image_window*, which is settled with the
    ``swapper_pg_dir`` work; and ``init_nsproxy`` is the pointer the
    ``init_net`` walk has just read, so reading it a second time would be
    nothing but a second chance to disagree with ourselves. Each is read out of
    init_task, which is image-resident, so the image regime reaches them
    without waiting on a walk that may never be available. ``init_pid_ns``
    and ``init_user_ns`` do wait: their derivations dereference slab objects
    which on an LA57 or CONFIG_RANDOMIZE_MEMORY kernel only a verified walk
    translates.
    """
    adopt_static_global(out, image_window, "init_nsproxy", chain.as_source())
    init_fs = adopt_static_global(
        out,
        image_window,
        "init_fs",
        _init_task_pointer(btf_table, init_task_phys, "fs", mem.ptr),
    )
    init_cred = adopt_static_global(
        out,
        image_window,
        "init_cred",
        _init_task_pointer(btf_table, init_task_phys, "cred", mem.ptr),
    )
    init_net = DerivationSource("init_net", chain.init_net_va, chain.init_net_refusal)
    return _ChainAnchors(chain, init_net, init_fs, init_cred)
