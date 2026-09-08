"""Tests for kernel config and vmcoreinfo scanners."""

from __future__ import annotations

import gzip
import struct
import tempfile
import zlib
from pathlib import Path

import pytest

from pakunoda.arch.kernel_config import NOT_SET
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import LIME_MAGIC
from pakunoda.core.vol3_contract import CONFIG_GATED_OPTIONS
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.kernel_config_scanner import KernelConfigScanner
from pakunoda.scanners.vmcoreinfo_scanner import VMCoreinfoScanner


def _write_temp(data: bytes) -> Path:
    f = tempfile.NamedTemporaryFile(delete=False, suffix=".raw")
    f.write(data)
    f.close()
    return Path(f.name)


def _ikconfig_blob(config_text: bytes) -> bytes:
    """One IKCFG_ST/IKCFG_ED pair around a gzipped config, as the kernel emits."""
    return b"IKCFG_ST" + gzip.compress(config_text) + b"IKCFG_ED"


def _truncated_gzip() -> bytes:
    """A gzip stream cut off mid-deflate, which `gzip.decompress` meets with
    `EOFError` -- not `BadGzipFile`, because the magic and header are intact.

    This is the shape a spliced blob takes: `_extract_config` reads a fixed 1 MB
    window with no regard for segment boundaries, so on a LiME capture the tail
    of a config can simply be absent from the window that found its head.
    """
    return gzip.compress(b"CONFIG_MIPS=y\nCONFIG_32BIT=y\n" * 64)[:32]


def _invalid_deflate() -> bytes:
    """A valid gzip header over a reserved deflate block type -> `zlib.error`.

    The first payload byte ``0x07`` is BFINAL=1 with BTYPE=11, the reserved
    value, so inflate rejects it as "invalid block type" on the first block
    header. `zlib.error` is not an `OSError`, so it escapes a narrower clause
    exactly as `EOFError` does.
    """
    return b"\x1f\x8b\x08\x00" + b"\x00" * 4 + b"\x00\xff" + b"\x07" + b"\x00" * 8


def _raw_image_with_config(config_text: bytes) -> bytes:
    """A flat raw capture holding one embedded config, padded on both sides."""
    return b"\x00" * 1000 + _ikconfig_blob(config_text) + b"\x00" * 1000


def _lime_image(segments: list[tuple[int, bytes]]) -> bytes:
    """A LiME capture of *segments*, each ``(physical_start, payload)``.

    Written out here rather than reused from a raw fixture because the point of
    the caller below is that a LiME capture's physical extent and its file
    length are different numbers.
    """
    out = b""
    for phys_start, payload in segments:
        out += struct.pack(
            "<IIQQQ", LIME_MAGIC, 1, phys_start, phys_start + len(payload) - 1, 0
        )
        out += payload
    return out


def _scan_config(data: bytes, suffix: str = ".raw") -> list:
    """Run the scanner over *data* and return its results."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"capture{suffix}"
        path.write_bytes(data)
        with MemoryDump(path) as dump:
            return KernelConfigScanner().scan(dump, None, PakunodaConfig())


class TestKernelConfigScanner:
    def test_find_config(self) -> None:
        config_text = b"CONFIG_DEBUG_INFO_BTF=y\nCONFIG_KALLSYMS=y\nCONFIG_X86_64=y\n"
        compressed = gzip.compress(config_text)
        marker = b"IKCFG_ST" + compressed + b"IKCFG_ED"
        data = b"\x00" * 1000 + marker + b"\x00" * 1000
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = KernelConfigScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                assert results[0].metadata.get("btf_enabled") is True
                assert results[0].metadata.get("kallsyms_enabled") is True
                assert results[0].metadata.get("config_arch") == "x86_64"
        finally:
            path.unlink()

    def test_no_config(self) -> None:
        data = b"\x00" * 4096
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = KernelConfigScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) == 0
        finally:
            path.unlink()

    def test_detects_randstruct_enabled(self) -> None:
        """A5: CONFIG_RANDSTRUCT=y must be surfaced as randstruct_enabled."""
        config_text = (
            b"CONFIG_DEBUG_INFO_BTF=y\n"
            b"CONFIG_KALLSYMS=y\n"
            b"CONFIG_X86_64=y\n"
            b"CONFIG_RANDSTRUCT=y\n"
        )
        compressed = gzip.compress(config_text)
        marker = b"IKCFG_ST" + compressed + b"IKCFG_ED"
        data = b"\x00" * 1000 + marker + b"\x00" * 1000
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = KernelConfigScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                assert results[0].metadata.get("randstruct_enabled") is True
                assert "randstruct_enabled" in results[0].evidence
        finally:
            path.unlink()

    def test_detects_randstruct_via_gcc_plugin(self) -> None:
        """Legacy kernels use CONFIG_GCC_PLUGIN_RANDSTRUCT."""
        config_text = (
            b"CONFIG_X86_64=y\n"
            b"CONFIG_GCC_PLUGIN_RANDSTRUCT=y\n"
        )
        compressed = gzip.compress(config_text)
        marker = b"IKCFG_ST" + compressed + b"IKCFG_ED"
        data = b"\x00" * 1000 + marker + b"\x00" * 1000
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = KernelConfigScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert results[0].metadata.get("randstruct_enabled") is True
        finally:
            path.unlink()

    def test_randstruct_absent_by_default(self) -> None:
        """No RANDSTRUCT config keys → randstruct_enabled is False (not None)."""
        config_text = b"CONFIG_X86_64=y\nCONFIG_DEBUG_INFO_BTF=y\n"
        compressed = gzip.compress(config_text)
        marker = b"IKCFG_ST" + compressed + b"IKCFG_ED"
        data = b"\x00" * 1000 + marker + b"\x00" * 1000
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = KernelConfigScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert results[0].metadata.get("randstruct_enabled") is False
        finally:
            path.unlink()

    # --- "off" and "never mentioned" are different answers -------------------
    #
    # Since 5.19 RANDSTRUCT is a Kconfig *choice*, so a modern kernel with
    # randomisation off emits no CONFIG_RANDSTRUCT at all and says so only via
    # CONFIG_RANDSTRUCT_NONE=y. Reading the absence as "off" happens to give the
    # right answer on `arch_6.19.10`, which is luck, not a property a hard-fail
    # gate may rest on: without BTF a randomised kernel makes every
    # field-offset heuristic produce silent garbage. `randstruct_stated` is what
    # separates "the kernel says it is off" from "this config never said".

    def test_a_config_that_never_mentions_randstruct_states_nothing(self) -> None:
        results = _scan_config(_raw_image_with_config(b"CONFIG_X86_64=y\n"))
        assert results[0].metadata.get("randstruct_enabled") is False
        assert results[0].metadata.get("randstruct_stated") is False

    def test_randstruct_none_is_a_statement_that_it_is_off(self) -> None:
        """Same `randstruct_enabled` as the test above, opposite `_stated`."""
        results = _scan_config(
            _raw_image_with_config(b"CONFIG_X86_64=y\nCONFIG_RANDSTRUCT_NONE=y\n")
        )
        assert results[0].metadata.get("randstruct_enabled") is False
        assert results[0].metadata.get("randstruct_stated") is True

    def test_randstruct_full_is_a_statement_that_it_is_on(self) -> None:
        results = _scan_config(
            _raw_image_with_config(b"CONFIG_X86_64=y\nCONFIG_RANDSTRUCT_FULL=y\n")
        )
        assert results[0].metadata.get("randstruct_enabled") is True
        assert results[0].metadata.get("randstruct_stated") is True
        assert "randstruct_enabled" in results[0].evidence

    # --- what the arch rung is handed ----------------------------------------

    def test_arch_config_carries_the_architecture_keys_only(self) -> None:
        """A real config holds ~10,500 options and only the architecture ones
        are worth carrying to `claim_from_kernel_config`. CONFIG_PRINTK is
        planted here as a stand-in for the other ~10,490."""
        results = _scan_config(
            _raw_image_with_config(
                b"CONFIG_X86_64=y\nCONFIG_X86=y\nCONFIG_64BIT=y\nCONFIG_PRINTK=y\n"
            )
        )
        arch_config = results[0].metadata.get("arch_config")
        assert arch_config == {
            "CONFIG_X86_64": "y",
            "CONFIG_X86": "y",
            "CONFIG_64BIT": "y",
        }
        assert "CONFIG_PRINTK" not in arch_config
        assert results[0].metadata.get("config_count") == 4

    def test_contract_config_carries_the_plugin_gated_keys_only(self) -> None:
        """The second projection, for the second consumer.

        `generators.isf_validator.document_plugin_readiness` asks whether a
        plugin's subject was built at all, and `core.vol3_contract` owns the
        list of options that decides it. Kept disjoint from ``arch_config``
        above because the two answer different questions -- widening the arch
        projection would make `claim_from_kernel_config` read keys it has no
        opinion about.

        The key name is asserted here rather than only through the pipeline
        stub that consumes it: this is the producing half, and without a test
        on it a rename would leave every test green while the feature died
        silently -- an empty reading excuses nothing, which looks exactly like
        a kernel that had the options on.
        """
        options = b"".join(
            b"# " + option.encode() + b" is not set\n"
            for option in sorted(CONFIG_GATED_OPTIONS)
        )
        results = _scan_config(
            _raw_image_with_config(b"CONFIG_X86_64=y\nCONFIG_PRINTK=y\n" + options)
        )

        contract_config = results[0].metadata.get("contract_config")
        assert contract_config == dict.fromkeys(sorted(CONFIG_GATED_OPTIONS), NOT_SET)
        assert "CONFIG_PRINTK" not in contract_config
        assert "CONFIG_X86_64" not in contract_config

    def test_an_option_that_is_on_is_carried_as_on(self) -> None:
        """The distinction the whole mechanism rests on.

        `parse_config_options` records ``# CONFIG_FOO is not set`` as `NOT_SET`
        and leaves an undefined option out entirely, so "off", "on" and "never
        mentioned" stay three different answers all the way to the checker --
        which excuses a contract on the first and refuses on the other two.
        """
        results = _scan_config(_raw_image_with_config(b"CONFIG_X86_64=y\nCONFIG_VT=y\n"))

        assert results[0].metadata.get("contract_config") == {"CONFIG_VT": "y"}

    def test_the_preamble_version_is_carried_beside_the_projection(self) -> None:
        """A11. The `ARCH_CONFIG_KEYS` projection drops every comment, and the
        preamble comment is the only line in the whole blob that names a
        *kernel* rather than a build option. Carried as its own key, because
        `arch_config` is a mapping of ``CONFIG_`` keys and the test above pins
        both its exact contents and `config_count`."""
        results = _scan_config(
            _raw_image_with_config(
                b"#\n# Automatically generated file; DO NOT EDIT.\n"
                b"# Linux/x86_64 6.19.11 Kernel Configuration\n#\n"
                b"CONFIG_X86_64=y\nCONFIG_X86=y\nCONFIG_64BIT=y\n"
            )
        )
        assert results[0].metadata.get("config_kernel_version") == "6.19.11"
        assert results[0].metadata.get("arch_config") == {
            "CONFIG_X86_64": "y",
            "CONFIG_X86": "y",
            "CONFIG_64BIT": "y",
        }

    def test_a_config_with_no_preamble_omits_the_key(self) -> None:
        """Absent rather than None, the same three-state discipline
        `parse_config_options` keeps: a blob carved without its header has
        stated nothing about which kernel it configures, which is not the same
        as naming a different one."""
        results = _scan_config(_raw_image_with_config(b"CONFIG_X86_64=y\n"))
        assert "config_kernel_version" not in results[0].metadata

    def test_the_preamble_does_not_disturb_the_option_count(self) -> None:
        """`config_count` counts options, and the four preamble lines are not
        options. Pinned because the alternative design -- smuggling the version
        into the option mapping under a synthetic key -- would move it."""
        results = _scan_config(
            _raw_image_with_config(
                b"#\n# Automatically generated file; DO NOT EDIT.\n"
                b"# Linux/x86_64 6.19.11 Kernel Configuration\n#\n"
                b"CONFIG_X86_64=y\nCONFIG_PRINTK=y\n"
            )
        )
        assert results[0].metadata.get("config_count") == 2

    def test_a_resolving_config_reports_the_abi_it_settled(self) -> None:
        """Byte order and width, not merely the architecture's name: on a MIPS
        image these are the two halves nothing else can answer."""
        results = _scan_config(
            _raw_image_with_config(b"CONFIG_X86_64=y\nCONFIG_X86=y\nCONFIG_64BIT=y\n")
        )
        assert results[0].metadata.get("config_arch") == "x86_64"
        assert results[0].metadata.get("config_endianness") == "little"
        assert results[0].metadata.get("config_pointer_size") == 8

    def test_a_byte_order_stated_only_as_a_comment_is_still_read(self) -> None:
        """The scanner parses through `parse_config_options`, not through a
        comprehension over lines holding ``=``.

        A little-endian arm64 config states its byte order *only* as
        ``# CONFIG_CPU_BIG_ENDIAN is not set``. A reader that skipped comments
        would see no byte order, abstain, and lose the architecture on every
        ARM64 and little-endian MIPS image -- while still passing every
        x86 test in this class, because x86 takes its order from the family.
        """
        results = _scan_config(
            _raw_image_with_config(
                b"CONFIG_ARM64=y\nCONFIG_64BIT=y\n# CONFIG_CPU_BIG_ENDIAN is not set\n"
            )
        )
        assert results[0].metadata.get("arch_config") == {
            "CONFIG_ARM64": "y",
            "CONFIG_64BIT": "y",
            "CONFIG_CPU_BIG_ENDIAN": "n",
        }
        assert results[0].metadata.get("config_arch") == "aarch64"
        assert results[0].metadata.get("config_endianness") == "little"

    def test_an_unmodelled_port_is_reported_by_name(self) -> None:
        """`config_arch` falls back to the ``uname -m`` spelling rather than
        going silent, so a decline downstream can say "this is an aarch64_be
        kernel" instead of "unknown architecture"."""
        results = _scan_config(
            _raw_image_with_config(
                b"CONFIG_ARM64=y\nCONFIG_64BIT=y\nCONFIG_CPU_BIG_ENDIAN=y\n"
            )
        )
        assert results[0].metadata.get("config_arch") == "aarch64_be"
        assert results[0].metadata.get("config_endianness") == "big"

    def test_decoys_ahead_of_the_real_config_do_not_exhaust_the_hit_cap(self) -> None:
        """Most `IKCFG_ST` hits are not configs.

        Every non-firing hit measured on the corpus is a page-cached copy of
        `scripts/extract-ikconfig`, whose source contains the literal. On
        `arch_6.19.10` four such decoys precede the first real config in
        physical order, so the former cap of 5 left almost no room. Six decoys
        here put the real config past that cap.
        """
        decoys = b"".join(b"IKCFG_ST" + b"\x00" * 64 for _ in range(6))
        data = decoys + _ikconfig_blob(b"CONFIG_X86_64=y\n") + b"\x00" * 64
        results = _scan_config(data)
        assert len(results) == 1
        assert results[0].metadata.get("config_arch") == "x86_64"

    # --- a corrupt blob costs one candidate, not the sweep --------------------
    #
    # `Scanner.scan` logs and RE-RAISES, so anything `_extract_config` fails to
    # catch does not merely lose that blob -- it aborts the scanner and takes
    # every good config found after it. `gzip.BadGzipFile` covers only a bad
    # magic; a stream whose header is intact fails later and differently, and
    # neither `EOFError` nor `zlib.error` is an `OSError`. Both are reachable
    # here because `read_chunk` reads a fixed 1 MB window with no regard for
    # segment boundaries, and the exposure is 64 hits over the whole image.

    @pytest.mark.parametrize(
        ("payload", "expected_error"),
        [(_truncated_gzip(), EOFError), (_invalid_deflate(), zlib.error)],
        ids=["truncated_stream", "invalid_deflate_block"],
    )
    def test_a_corrupt_blob_ahead_of_a_good_one_costs_only_itself(
        self, payload: bytes, expected_error: type[Exception]
    ) -> None:
        """Two blobs, the bad one first, and the good one still comes back.

        The ordering is the whole point: a corrupt blob *after* the last real
        config would pass against a scanner that aborted on it, so the bad
        stream is placed where an escaping exception would destroy a result
        that had already been found.
        """
        # Pinned so the fixture cannot quietly become a `BadGzipFile` -- which
        # the narrower clause already caught, and which would let this test pass
        # without exercising anything.
        with pytest.raises(expected_error):
            gzip.decompress(payload)
        assert not issubclass(expected_error, OSError), (
            "an OSError subclass would be caught by the narrower clause and "
            "this test would prove nothing"
        )

        image = (
            b"\x00" * 64
            + b"IKCFG_ST"
            + payload
            + b"IKCFG_ED"
            + b"\x00" * 64
            + _ikconfig_blob(b"CONFIG_X86_64=y\nCONFIG_KALLSYMS=y\n")
            + b"\x00" * 64
        )
        results = _scan_config(image)
        assert len(results) == 1
        assert results[0].metadata.get("config_arch") == "x86_64"
        assert results[0].metadata.get("kallsyms_enabled") is True

    def test_a_corrupt_blob_alone_is_reported_as_no_config(self) -> None:
        """The other half: a bad blob yields nothing rather than raising, so the
        test above cannot be passing because the corrupt stream decompressed."""
        image = b"\x00" * 64 + b"IKCFG_ST" + _truncated_gzip() + b"IKCFG_ED" + b"\x00" * 64
        assert _scan_config(image) == []

    def test_a_big_endian_mips_config_reports_big(self) -> None:
        """The mirror of the test above, so "little" cannot be a constant."""
        results = _scan_config(
            _raw_image_with_config(
                b"CONFIG_MIPS=y\nCONFIG_32BIT=y\nCONFIG_CPU_BIG_ENDIAN=y\n"
            )
        )
        assert results[0].metadata.get("config_endianness") == "big"
        assert results[0].metadata.get("config_pointer_size") == 4

    def test_the_sweep_covers_physical_memory_not_the_file_length(self) -> None:
        """The regions come from `physical_regions`, not `ScanRegion(0, len(dump))`.

        Those are different numbers on any format with holes, because the
        second bounds a *physical* range by a *file* length. This capture makes
        the difference decisive rather than cosmetic: two LiME segments, the
        second based at physical 0x100000, in a file of only ~8 KB. The config
        sits in the second segment, so the file-length clip covers none of it
        and the scanner would report nothing at all -- which is exactly what
        happened on `arch_6.19.10`, where the sweep found 3 hits and no config
        in an image holding 9 hits and two readable configs past the clip.
        """
        payload = _ikconfig_blob(b"CONFIG_X86_64=y\nCONFIG_KALLSYMS=y\n")
        far = 0x100000
        data = _lime_image(
            [(0, b"\x00" * 4096), (far, payload + b"\x00" * (4096 - len(payload)))]
        )
        assert len(data) < far, "the clip must be the thing that would exclude it"

        results = _scan_config(data, suffix=".lime")
        assert len(results) == 1
        assert results[0].offset >= far
        assert results[0].metadata.get("config_arch") == "x86_64"


class TestVMCoreinfoScanner:
    def test_find_vmcoreinfo(self) -> None:
        vmcoreinfo = (
            b"OSRELEASE=6.1.0-test\n"
            b"PAGESIZE=4096\n"
            b"SYMBOL(init_task)=ffffffff81c00000\n"
            b"SYMBOL(_text)=ffffffff81000000\n"
            b"OFFSET(task_struct.pid)=1304\n"
            b"SIZE(task_struct)=9792\n"
        )
        data = b"\x00" * 500 + vmcoreinfo + b"\x00" * 500
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = VMCoreinfoScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                r = results[0]
                assert r.metadata.get("osrelease") == "6.1.0-test"
                assert r.metadata.get("pagesize") == 4096
                syms = r.metadata.get("symbols", {})
                assert syms.get("init_task") == 0xFFFFFFFF81C00000
                offs = r.metadata.get("offsets", {})
                assert offs.get("task_struct", {}).get("pid") == 1304
        finally:
            path.unlink()

    def test_no_vmcoreinfo(self) -> None:
        data = b"\x00" * 4096
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = VMCoreinfoScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) == 0
        finally:
            path.unlink()

    def test_surfaces_phys_base_and_page_offset_base(self) -> None:
        """A8, corrected: phys_base comes from NUMBER(), page_offset_base is an address.

        A8 read both out of the ``SYMBOL()`` dict. Measured against the corpus,
        that was wrong in two different ways and the original form of this test
        could only pass on input no kernel produces.

        ``phys_base`` is emitted as ``VMCOREINFO_NUMBER(phys_base)`` -- decimal,
        under ``NUMBER()``. The literal ``SYMBOL(phys_base)`` occurs in no dump
        in the corpus, so the branch this test used to cover was unreachable.

        ``page_offset_base`` really is a ``VMCOREINFO_SYMBOL``, which is exactly
        why it must not be surfaced as a direct-map base: the value is the
        address of the variable, and the base is what is stored there. It is
        published under a name that says so, for a consumer holding the dump.

        The values below are the ones measured on ``debian-12-amd64``.
        """
        vmcoreinfo = (
            b"OSRELEASE=6.1.0-44-cloud-amd64\n"
            b"PAGESIZE=4096\n"
            b"NUMBER(phys_base)=9072279552\n"
            b"SYMBOL(page_offset_base)=ffff888000000000\n"
            b"SYMBOL(init_task)=ffffffff83c00000\n"
        )
        data = b"\x00" * 500 + vmcoreinfo + b"\x00" * 500
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = VMCoreinfoScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                r = results[0]
                assert r.metadata.get("phys_base") == 9072279552
                assert "phys_base_found" in r.evidence
                assert (
                    r.metadata.get("page_offset_base_symbol_va")
                    == 0xFFFF888000000000
                )
                assert "page_offset_base_symbol_found" in r.evidence
                # The trap the rename exists to prevent: nothing may hand a
                # consumer the variable's address under the base's name.
                assert "page_offset_base" not in r.metadata
        finally:
            path.unlink()

    def test_number_values_parse_in_every_radix_the_kernel_uses(self) -> None:
        """NUMBER() is mixed-radix and signed; KERNELOFFSET is bare hex.

        All five forms below appear together in a single real note. A parser
        that assumes one radix silently mis-reads the others, and reading
        ``KERNELOFFSET=40000`` as decimal would put the KASLR shift out by a
        factor of six.
        """
        vmcoreinfo = (
            b"OSRELEASE=6.1.0-44-cloud-arm64\n"
            b"NUMBER(MODULES_VADDR)=0xffff800000000000\n"
            b"NUMBER(VA_BITS)=48\n"
            b"NUMBER(PAGE_BUDDY_MAPCOUNT_VALUE)=-129\n"
            b"NUMBER(phys_base)=9072279552\n"
            b"KERNELOFFSET=40000\n"
        )
        data = b"\x00" * 64 + vmcoreinfo + b"\x00" * 64
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                results = VMCoreinfoScanner().scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                numbers = results[0].metadata["numbers"]
                assert numbers["MODULES_VADDR"] == 0xFFFF800000000000
                assert numbers["VA_BITS"] == 48
                assert numbers["PAGE_BUDDY_MAPCOUNT_VALUE"] == -129
                assert numbers["phys_base"] == 9072279552
                assert results[0].metadata["kernel_offset"] == 0x40000
        finally:
            path.unlink()

    def test_a_neighbouring_buffer_cannot_contribute_symbols(self) -> None:
        """The note stops at its NUL terminator, not at the end of the read.

        Reads are generous (16 KB) because notes vary in length, so whatever
        the page allocator placed after the terminator is inside the read. The
        old code deleted every NUL from the buffer before parsing, which
        spliced that neighbour into the note; here the neighbour carries a
        ``SYMBOL()`` line from a different kernel and must not appear.
        """
        note = (
            b"OSRELEASE=6.1.0-44-cloud-arm64\n"
            b"SYMBOL(init_uts_ns)=ffff8000099f0180\n"
        )
        neighbour = b"SYMBOL(init_uts_ns)=dead000000000000\n"
        data = b"\x00" * 64 + note + b"\x00" + neighbour + b"\x00" * 64
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                results = VMCoreinfoScanner().scan(dump, None, PakunodaConfig())
                assert len(results) >= 1
                assert results[0].metadata["symbols"] == {
                    "init_uts_ns": 0xFFFF8000099F0180
                }
        finally:
            path.unlink()

    def test_phys_base_absent_when_not_in_symbols(self) -> None:
        """When vmcoreinfo lacks phys_base, top-level field must not be set."""
        vmcoreinfo = (
            b"OSRELEASE=6.1.0-test\n"
            b"SYMBOL(init_task)=ffffffff81c00000\n"
        )
        data = b"\x00" * 500 + vmcoreinfo + b"\x00" * 500
        path = _write_temp(data)
        try:
            with MemoryDump(path) as dump:
                scanner = VMCoreinfoScanner()
                results = scanner.scan(dump, None, PakunodaConfig())
                r = results[0]
                assert "phys_base" not in r.metadata
                assert "phys_base_found" not in r.evidence
        finally:
            path.unlink()
