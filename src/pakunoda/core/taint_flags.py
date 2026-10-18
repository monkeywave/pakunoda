"""Measuring ``TAINT_FLAGS_COUNT`` from the `taint_flags` array in memory.

This docstring is the one home of the rationale; `vol3_contract`, its `lsmod`
contract notes and ``experiments/derive_symbol_types.py`` point here.

Volatility reads `taint_flags` as ``list(kernel.object_from_symbol(...))`` and,
on an empty array, falls back to its own static pre-4.10 ``TAINT_FLAGS`` table
(``symbols/linux/utilities/tainting.py``), where ``'F'`` has ``module=False``
-- silently dropping ``FORCED_MODULE`` from module taints -- and which cannot
know a vendor's reserved entries. An over-long count is worse still: entries
past the real end are decoded as `taint_flag` structs and their garbage
``c_false`` bytes are appended to the reported taint string, which is why the
walk below stops at the *first* garbage entry. dwarf2json emits the real
``TAINT_FLAGS_COUNT``; the contract default here is a pre-settlement
placeholder ``count`` of 0 (see `vol3_contract`). This module replaces that 0,
on every emitting leg, with the count the kernel in hand actually has, read
out of the array itself; if it cannot be measured it stays 0, with a WARNING
and a provenance record.

The count is not a release constant, and no literal or version window fits.
Observed counts are 17, 18, 19, 20 and 32 and do not follow the release order:
mainline grew it 17 -> 18 -> 19 -> 20, while the 32 group is 3.10, 4.18 (RHEL 8)
and 5.14 (RHEL 9) -- enterprise backports -- because RHEL pads it to 32 with
``('?', '-')`` placeholders or, on CentOS 7, with two trailing all-zero entries
that dwarf2json still counts. So it is measured:
walk the entries until the first one that cannot be a `taint_flag`, and accept
the run only if its first sixteen ``c_true`` letters spell the one prefix every
kernel from 3.10 to 6.19 shares. That prefix is both an identity check (this
is `taint_flags`) and a frame check (the address was translated correctly).

The array is indexed by taint *bit*, so a vendor can define an entry after a
run of unused bits, which the designated initializer leaves all-zero. openSUSE
Leap 15.6 does exactly that: entries 0..19, eleven zero slots, then SUSE's
``[TAINT_NO_SUPPORT = 31] = {'n', ' ', true}``. So an all-zero slot is a *hole*,
not a terminator, while its index is below `_ENTERPRISE_FLAGS_COUNT`; the
count is the last valid entry's index plus one, and zero slots after it are
reported as `trailing_empty_slots` -- the measured count's uncertainty -- rather
than counted (except CentOS 7's zero tail, which the count absorbs, leaving
none trailing). Holes are harmless to Volatility (an all-zero entry has
``module`` 0 and is skipped); a dropped real entry or appended garbage is not.

The struct layout is read from the profile's own `taint_flag` user type and
never hardcoded: it is 3 bytes up to 6.10, 16 bytes with a `desc` pointer from
6.11, and loses `module` in 6.19.

On the 16-byte layouts an entry is little more than two printable bytes, so
ASCII or pointer data after the array would validate too, and when the span
is unknown the walk would count it. There the `desc` pointer is held to what
it must be -- a string literal in the kernel's own ``.rodata``: an upper-half
(kernel) address for its width, within `_DESC_WINDOW` of every other `desc` in
the run. That needs the pointer's byte order, read from the profile's own
``pointer`` base type; without one only a non-zero `desc` is asked for.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any, Literal

from pakunoda.core.isf_flatten import flatten_isf_fields, member_offset
from pakunoda.core.symbol_invariants import gap_to_next_symbol, isf_symbol_addresses

logger = logging.getLogger(__name__)

TAINT_FLAGS_SYMBOL = "taint_flags"
TAINT_FLAG_TYPE = "taint_flag"

#: ``PipelineResult.metadata`` key -- and provenance key under
#: ``metadata.producer.pakunoda`` -- holding `TaintFlagsMeasurement.to_metadata`.
#: Present whenever a leg settled the count, measured or not, because "emitted
#: 0 because the read was refused" and "the profile never had the symbol" are
#: different findings.
TAINT_FLAGS_COUNT_KEY = "taint_flags_count"

#: ``c_true`` of entries 0..15, identical on every kernel from 3.10 to 6.19:
#: P proprietary module, F forced module load, S CPU out of spec, R forced
#: rmmod, M machine check, B bad page, U user request, D kernel died (oops),
#: A overridden ACPI table, W warning, C staging ("crap") driver, I firmware
#: workaround, O out-of-tree module, E unsigned module, L soft lockup,
#: K live patch.
_STABLE_PREFIX = b"PFSRMBUDAWCIOELK"

#: RHEL's reserved-bit placeholder entry, ``('?', '-')``.
_PLACEHOLDER = (ord("?"), ord("-"))

#: The enterprise ``TAINT_FLAGS_COUNT``, the highest any kernel declares: RHEL
#: 8/9 pad ``include/linux/panic.h`` to 32 (CentOS 7 leaving the last two
#: entries zero), and SUSE's ``patches.suse/add-suse-supported-flag.patch`` sets
#: it to 32 with ``TAINT_NO_SUPPORT`` at bit 31. All-zero slots are bridged only
#: below it, and a RHEL zero tail is counted up to it.
_ENTERPRISE_FLAGS_COUNT = 32

#: ``c_false`` of every entry after the first: a space, or RHEL's ``'-'``
#: placeholder. Entry 0 (``'G'``) is covered by the `_STABLE_PREFIX` check.
_C_FALSE_AFTER_FIRST = (ord(" "), _PLACEHOLDER[1])

#: How one slot of the array classifies: a `taint_flag`, an all-zero hole, or
#: bytes that cannot be one.
_SlotKind = Literal["valid", "empty", "garbage"]

#: A symbol reader: ``(address, length) -> bytes``, or ``None`` on failure.
Reader = Callable[[int, int], "bytes | None"]

#: The `taint_flag` members this module reads, in declaration order.
_MEMBERS = ("c_true", "c_false", "module", "desc")

#: How far apart two `desc` pointers of one run may lie. Every `desc` is a
#: string literal of ``kernel/panic.c``, merged into the vmlinux ``.rodata``;
#: the real spreads are ~160 KiB (Arch 6.19) and ~330 KiB (Fedora 6.11). 64 MiB
#: is above any distribution kernel's whole ``.rodata`` -- so it never splits a
#: real run -- and still rejects a direct-map, vmalloc or module pointer, which
#: sit gigabytes from the image on 64-bit and hundreds of MiB on 32-bit.
_DESC_WINDOW = 64 << 20

#: A pointer's byte order, as an ISF base type's ``endian`` states it.
ByteOrder = Literal["little", "big"]


@dataclass(frozen=True)
class TaintFlagLayout:
    """Byte offsets of the `taint_flag` members, as the profile declares them.

    `module` is ``None`` from 6.19 on, and `desc` is ``None`` before 6.11.
    `byteorder` is the pointer's, when the profile states it; ``None`` means
    `desc` can only be checked for being non-zero.
    """

    size: int
    c_true: int
    c_false: int
    module: int | None
    desc: int | None
    pointer_size: int
    byteorder: ByteOrder | None = None


@dataclass(frozen=True)
class TaintFlagsMeasurement:
    """What `measure_taint_flags_count` found, and why it can be trusted.

    `count` is 0 exactly when the measurement was refused (an accepted run has
    at least sixteen entries), so it can be written into the descriptor
    unconditionally and `outcome` follows from it. `upper_bound` is the number
    of entries the read covered; `zero_tail_extended` records that the count
    was carried over CentOS 7's all-zero reserved entries to 32.

    `empty_slots_bridged`, `trailing_empty_slots` and `count_max` state the
    count's uncertainty (holes: see the module docstring). `flags` lists the
    ``c_true`` letters of the valid entries only.
    """

    count: int
    reason: str
    flags: str
    upper_bound: int | None
    zero_tail_extended: bool = False
    empty_slots_bridged: int = 0
    trailing_empty_slots: int = 0

    @property
    def count_max(self) -> int:
        """The largest count the bytes allow: `count` plus its trailing holes."""
        return self.count + self.trailing_empty_slots

    @property
    def outcome(self) -> Literal["measured", "unmeasured"]:
        """``"measured"`` when a count was accepted, else ``"unmeasured"``."""
        return "measured" if self.count > 0 else "unmeasured"

    def refusal_message(self) -> str | None:
        """The operator warning for a refused count, or ``None`` if measured."""
        if self.count > 0:
            return None
        return refusal_text(self.reason)

    def to_metadata(self) -> dict[str, Any]:
        """This measurement as a JSON-serialisable dict, with `outcome` and `count_max`."""
        fields = asdict(self)
        count = fields.pop("count")
        return {"count": count, "outcome": self.outcome, **fields, "count_max": self.count_max}


def refusal_text(reason: str) -> str:
    """The operator warning for a count refused for *reason*.

    Module-level so that a published record -- which keeps only the reason --
    can name the exact warning its measurement raised, and retract it.
    """
    return (
        f"{TAINT_FLAGS_SYMBOL}: count not measured ({reason}); emitted 0, "
        "so Volatility falls back to its static taint table."
    )


def taint_flag_layout(
    user_types: Mapping[str, Any], pointer_size: int, byteorder: ByteOrder | None = None
) -> TaintFlagLayout | None:
    """The `taint_flag` layout declared in *user_types*, or ``None``.

    ``None`` when the type is absent, has no positive size, lacks either
    character member, or declares a member that does not fit inside the
    struct -- a layout that cannot be trusted is no better than none.
    """
    declared = user_types.get(TAINT_FLAG_TYPE)
    if not isinstance(declared, Mapping):
        return None
    size = declared.get("size")
    if not isinstance(size, int) or size <= 0:
        return None
    fields = flatten_isf_fields(user_types, TAINT_FLAG_TYPE)
    c_true, c_false, module, desc = (_field_offset(fields, n) for n in _MEMBERS)
    if c_true is None or c_false is None:
        return None
    layout = TaintFlagLayout(size, c_true, c_false, module, desc, pointer_size, byteorder)
    return layout if _members_fit(layout) else None


def _members_fit(layout: TaintFlagLayout) -> bool:
    """Whether every declared member lies wholly inside the struct."""
    extents = [(layout.c_true, 1), (layout.c_false, 1), (layout.module, 1)]
    extents.append((layout.desc, layout.pointer_size))
    return all(off is None or off + width <= layout.size for off, width in extents)


def _field_offset(fields: Mapping[str, Any], name: str) -> int | None:
    """*name*'s non-negative byte offset in flattened *fields*, or ``None``."""
    offset = member_offset(fields, name)
    return offset if offset is not None and offset >= 0 else None


def measure_taint_flags_count(
    read: Reader, address: int, span: int | None, layout: TaintFlagLayout
) -> TaintFlagsMeasurement:
    """``TAINT_FLAGS_COUNT`` as read from the array at *address*.

    *span* is the distance to the next symbol, when known; it bounds the walk
    from above, and so does a cap of one entry per bit of an ``unsigned long``
    (the taint mask's width). The walk stops at the first garbage entry --
    the first, not the last, because stale bytes after the array's zero
    padding can happen to validate -- and at the first all-zero slot at or
    past `_ENTERPRISE_FLAGS_COUNT` (holes: see the module docstring).

    Unmeasured (count 0) when the read fails, when fewer than sixteen entries
    count, when the first sixteen do not spell `_STABLE_PREFIX`, and when
    every entry up to the cap validates -- a run with no terminator inside a
    bound that is not the symbol's own span has not been measured at all.
    """
    cap = layout.pointer_size * 8
    bound = min(span // layout.size, cap) if span is not None else cap
    raw = read(address, bound * layout.size)
    if raw is None or len(raw) < bound * layout.size:
        return _unmeasured("read of the array failed", bound)
    entries = [raw[i * layout.size : (i + 1) * layout.size] for i in range(bound)]
    cap_bounded = span is None or span // layout.size > cap
    return _judge_run(entries, _walk(entries, layout), layout, bound, cap_bounded=cap_bounded)


@dataclass(frozen=True)
class _Walk:
    """Where the slot walk stopped and what it passed over.

    `stopped_on` is the terminating slot's kind (``None``: the walk ran off
    the read), `count` the last valid index plus one.
    """

    count: int
    stopped_on: _SlotKind | None
    bridged: int
    trailing: int


def _walk(entries: list[bytes], layout: TaintFlagLayout) -> _Walk:
    """Walk *entries* slot by slot, bridging holes below the slot ceiling."""
    count = bridged = pending = 0
    for index, kind in enumerate(_slot_kinds(entries, layout)):
        if kind == "garbage" or (kind == "empty" and index >= _ENTERPRISE_FLAGS_COUNT):
            return _Walk(count, kind, bridged, pending)
        if kind == "empty":
            pending += 1
            continue
        count, bridged, pending = index + 1, bridged + pending, 0
    return _Walk(count, None, bridged, pending)


def _judge_run(
    entries: list[bytes],
    walk: _Walk,
    layout: TaintFlagLayout,
    bound: int,
    *,
    cap_bounded: bool,
) -> TaintFlagsMeasurement:
    """Accept or refuse the run of valid entries *walk* found in *entries*."""
    if walk.stopped_on is None and walk.trailing == 0 and cap_bounded:
        return _unmeasured(f"no terminator within the {bound}-entry cap", bound)
    count = walk.count
    if count < len(_STABLE_PREFIX):
        return _unmeasured(f"only {count} valid entries", bound)
    flags = "".join(chr(e[layout.c_true]) for e in entries[:count] if any(e))
    if flags[: len(_STABLE_PREFIX)].encode() != _STABLE_PREFIX:
        return _unmeasured(f"prefix {flags[:16]!r} is not the stable one", bound)
    return _accepted_run(entries, walk, layout, bound, count, flags, cap_bounded)


def _accepted_run(
    entries: list[bytes],
    walk: _Walk,
    layout: TaintFlagLayout,
    bound: int,
    count: int,
    flags: str,
    cap_bounded: bool,
) -> TaintFlagsMeasurement:
    """Measure a run `_judge_run` accepted: the RHEL zero tail, or the walk's count."""
    if _extends_over_zero_tail(entries, walk, layout):
        return TaintFlagsMeasurement(
            count=_ENTERPRISE_FLAGS_COUNT,
            reason="RHEL zero tail",
            flags=flags,
            upper_bound=bound,
            zero_tail_extended=True,
            empty_slots_bridged=walk.bridged,
        )
    return TaintFlagsMeasurement(
        count=count,
        reason=_run_reason(walk, cap_bounded=cap_bounded),
        flags=flags,
        upper_bound=bound,
        empty_slots_bridged=walk.bridged,
        trailing_empty_slots=walk.trailing,
    )


def _run_reason(walk: _Walk, *, cap_bounded: bool) -> str:
    """Why the walk ended where it did, with the holes it bridged."""
    if walk.stopped_on == "garbage":
        reason = "last valid entry before garbage"
    elif walk.stopped_on == "empty":
        reason = f"last valid entry before empty slots past {_ENTERPRISE_FLAGS_COUNT}"
    else:
        reason = "last valid entry before end of " + ("the cap" if cap_bounded else "span")
    return reason + (f", bridged {walk.bridged} empty slots" if walk.bridged else "")


def _slot_kinds(entries: list[bytes], layout: TaintFlagLayout) -> Iterator[_SlotKind]:
    """Each slot's `_SlotKind`, in order.

    A valid entry is also garbage when its `desc` would stretch the run's
    `desc` extent past `_DESC_WINDOW`: the run's strings all live in one
    ``.rodata``. Holes carry no `desc` and do not widen the extent.
    """
    extent: tuple[int, int] | None = None
    for index, entry in enumerate(entries):
        kind = _slot_kind(index, entry, layout)
        if kind == "valid":
            extent = _widen(extent, _desc_value(entry, layout))
            if extent is not None and extent[1] - extent[0] > _DESC_WINDOW:
                kind = "garbage"
        yield kind


def _slot_kind(index: int, entry: bytes, layout: TaintFlagLayout) -> _SlotKind:
    """Whether slot *index* holds a `taint_flag`, a hole, or garbage."""
    if not any(entry):
        return "empty"
    return "valid" if _is_valid_entry(index, entry, layout) else "garbage"


def _widen(extent: tuple[int, int] | None, value: int | None) -> tuple[int, int] | None:
    """*extent* grown to cover *value*; unchanged when *value* is ``None``."""
    if value is None:
        return extent
    if extent is None:
        return (value, value)
    return (min(extent[0], value), max(extent[1], value))


def _is_valid_entry(index: int, entry: bytes, layout: TaintFlagLayout) -> bool:
    """Whether *entry*, at slot *index*, could be a `taint_flag`.

    ``c_true`` is a visible character; ``c_false`` is a visible one or a space
    in entry 0, and one of `_C_FALSE_AFTER_FIRST` after it; `module` is a
    ``bool``. `desc` is a runtime VA, so it is frame-free
    to ask only that it lie in the upper (kernel) half of the address space --
    or, with no byte order to decode it by, that some byte is non-zero.
    """
    if not 0x21 <= entry[layout.c_true] <= 0x7E:
        return False
    if not _is_valid_c_false(index, entry[layout.c_false]):
        return False
    if layout.module is not None and entry[layout.module] not in (0, 1):
        return False
    if layout.desc is None:
        return True
    desc = _desc_value(entry, layout)
    if desc is None:
        return any(entry[layout.desc : layout.desc + layout.pointer_size])
    return _is_upper_half(desc, layout.pointer_size)


def _is_valid_c_false(index: int, c_false: int) -> bool:
    """Whether *c_false* can stand in slot *index*: see `_is_valid_entry`."""
    if index > 0:
        return c_false in _C_FALSE_AFTER_FIRST
    return 0x20 <= c_false <= 0x7E


def _desc_value(entry: bytes, layout: TaintFlagLayout) -> int | None:
    """*entry*'s `desc` pointer, or ``None`` without a `desc` or a byte order."""
    if layout.desc is None or layout.byteorder is None:
        return None
    raw = entry[layout.desc : layout.desc + layout.pointer_size]
    return int.from_bytes(raw, layout.byteorder)


def _is_upper_half(value: int, pointer_size: int) -> bool:
    """Whether *value* has its top bit set -- a kernel address on every port.

    Derived from the pointer width alone: the kernel owns the upper half of
    the address space on x86, ARM64, RISC-V and MIPS alike (the one exception,
    a 32-bit ``VMSPLIT_1G`` kernel, is then refused rather than miscounted).
    """
    return value >> (pointer_size * 8 - 1) == 1


def _extends_over_zero_tail(entries: list[bytes], walk: _Walk, layout: TaintFlagLayout) -> bool:
    """Whether a RHEL table ends in all-zero reserved entries up to 32.

    CentOS 7 declares ``TAINT_FLAGS_COUNT`` 32 but leaves entries 30 and 31
    all-zero. Only a run that already carries RHEL's ``('?', '-')`` placeholder
    qualifies, so mainline's zero padding after its last real entry does not.
    The walk passes empty slots only below 32, so its trailing holes reach
    exactly 32 precisely when every slot from `count` to 31 is all-zero.
    """
    if not walk.trailing or walk.count + walk.trailing != _ENTERPRISE_FLAGS_COUNT:
        return False
    return any(
        (entry[layout.c_true], entry[layout.c_false]) == _PLACEHOLDER
        for entry in entries[: walk.count]
    )


def _unmeasured(reason: str, bound: int | None) -> TaintFlagsMeasurement:
    """A count-0 measurement refused for *reason*."""
    return TaintFlagsMeasurement(0, reason, "", bound)


@dataclass(frozen=True)
class TaintFlagsTarget:
    """Where the `taint_flags` array sits and how to read it, from the ISF.

    Prepared once by `prepare_taint_flags` so that several readers can be
    tried without re-deriving the span or the layout.
    """

    address: int
    span: int | None
    layout: TaintFlagLayout

    def measure(self, read: Reader) -> TaintFlagsMeasurement:
        """`measure_taint_flags_count` of this array through *read*."""
        return measure_taint_flags_count(read, self.address, self.span, self.layout)


def prepare_taint_flags(isf: Mapping[str, Any], pointer_size: int) -> TaintFlagsTarget | None:
    """The `taint_flags` array *isf* declares, or ``None`` if unusable.

    ``None`` when the profile has no `taint_flags` symbol, when it is not an
    array of `taint_flag`, or when the `taint_flag` layout is unusable.
    """
    symbols = isf.get("symbols", {})
    entry = symbols.get(TAINT_FLAGS_SYMBOL)
    byteorder = _pointer_byteorder(isf)
    layout = taint_flag_layout(isf.get("user_types", {}), pointer_size, byteorder)
    if not _is_taint_flag_array(entry) or layout is None:
        return None
    span = gap_to_next_symbol(isf_symbol_addresses(symbols), TAINT_FLAGS_SYMBOL)
    return TaintFlagsTarget(entry["address"], span, layout)


def _pointer_byteorder(isf: Mapping[str, Any]) -> ByteOrder | None:
    """The ``endian`` of *isf*'s ``pointer`` base type, or ``None``."""
    pointer = (isf.get("base_types") or {}).get("pointer")
    endian = pointer.get("endian") if isinstance(pointer, Mapping) else None
    if endian == "little":
        return "little"
    return "big" if endian == "big" else None


def settle_taint_flags(
    isf: dict[str, Any],
    readers: Sequence[Reader],
    pointer_size: int,
    *,
    no_reader_reason: str = "no reader",
) -> TaintFlagsMeasurement | None:
    """Overwrite `taint_flags`'s array count in *isf* with a measured one.

    Each reader takes a VA in the frame of ``isf["symbols"]`` (a displaced
    reader works as well, since only the in-array offsets matter). They are
    tried in order and the first measured count wins; otherwise the last
    refusal stands, or -- with no readers at all -- a refusal for
    *no_reader_reason*, which the caller names because only it knows why it
    had nothing to read with. A no-op returning ``None`` when `prepare_taint_flags`
    finds nothing to settle. Otherwise the count is always overwritten -- with
    the measurement, or with 0 when it is refused, so that a count copied from
    a donor never survives unverified.
    """
    target = prepare_taint_flags(isf, pointer_size)
    if target is None:
        return None
    measurement = _first_measured(target, readers, no_reader_reason)
    entry = isf["symbols"][TAINT_FLAGS_SYMBOL]
    entry["type"] = {**entry["type"], "count": measurement.count}
    _log_measurement(measurement)
    return measurement


def _first_measured(
    target: TaintFlagsTarget, readers: Sequence[Reader], no_reader_reason: str
) -> TaintFlagsMeasurement:
    """The first measured count over *readers*, else the last refusal."""
    measurement = _unmeasured(no_reader_reason, None)
    for read in readers:
        measurement = target.measure(read)
        if measurement.outcome == "measured":
            break
    return measurement


def _is_taint_flag_array(entry: Any) -> bool:
    """Whether *entry* is a symbol typed as an array of ``struct taint_flag``."""
    if not isinstance(entry, Mapping) or not isinstance(entry.get("address"), int):
        return False
    descriptor = entry.get("type")
    if not isinstance(descriptor, Mapping) or descriptor.get("kind") != "array":
        return False
    subtype = descriptor.get("subtype")
    return subtype == {"kind": "struct", "name": TAINT_FLAG_TYPE}


def _log_measurement(measurement: TaintFlagsMeasurement) -> None:
    """Report *measurement*: info when measured, a warning when refused."""
    refusal = measurement.refusal_message()
    if refusal is not None:
        logger.warning(refusal)
        return
    logger.info(
        "%s: measured %d entries (%s): %s",
        TAINT_FLAGS_SYMBOL,
        measurement.count,
        measurement.reason,
        measurement.flags,
    )
