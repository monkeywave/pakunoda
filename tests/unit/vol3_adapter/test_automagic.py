"""Tests for `pakunoda.volatility3.automagic`.

Three behaviours are under test.

The first is a refusal, and it is the oldest: `PakunodaAutomagic` must not
contribute a profile Volatility 3 cannot load, and must not leave one behind in
Volatility's symbol store where a later run could pick it up.

The second is that it runs at all -- roadmap R100, three wiring defects that
between them meant `__call__` had never executed a single useful statement in
production. The rule that came out of R100 still governs this file: anything
Volatility's own contract touches is driven through the real object, never
through a mock that agrees with our reading of it. So these tests use a real
`MultiRequirement` root holding a real `ModuleRequirement`, the real unpatched
`AutomagicInterface.find_requirements`, a real `SqliteCache`, and a real
`LinuxBannerScanner` over a real (tiny) file on disk. Only `Pipeline.run` is
replaced, because producing a `PipelineResult` needs a multi-GB dump and a
minute.

The third is R101, the strategy change this file was rewritten for.
`PakunodaAutomagic` no longer waits for a translation layer and injects a symbol
table into it; it SEEDS Volatility's symbol store at priority 5, before
`LayerStacker` at 10, and lets stock Volatility do the rest. The four things
that makes true, each pinned below:

  * it runs between `SymbolCacheMagic` (0) and `LayerStacker` (10) --
    `TestPriority`;
  * it finds the dump without a layer, from
    `automagic.LayerStacker.single_location` -- `TestDumpUnderAnalysis`;
  * what it writes is genuinely on Volatility's ISF search path, proven by
    asking Volatility to enumerate it -- `TestSymbolSearchPath`;
  * it does not extract when Volatility already has a profile for the dump --
    `TestCostGate`.

Two safety properties are asserted for every test by the autouse
`isolated_volatility_environment` fixture: `constants.CACHE_PATH` and
`Path.home` are redirected into `tmp_path` and `volatility3.symbols.__path__`
is restored afterwards, and the *actual* ~/.cache/volatility3 tree is
snapshotted before and after. A test that writes into the developer's real
Volatility cache fails here rather than being discovered later as a
mysteriously poisoned banner index.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.pipeline import BrokenGate, PipelineResult, Vol3Loadability
from pakunoda.volatility3 import automagic as automagic_module

pytestmark = pytest.mark.skipif(
    not automagic_module.HAS_VOLATILITY,
    reason="volatility3 is an optional dependency and is not installed",
)

#: Resolved at import time, i.e. before any test redirects `Path.home`, so it
#: names the developer's genuine cache rather than a tmp_path stand-in. The
#: whole tree, not just `symbols/`: R101 also writes `identifier.cache`, and
#: that file is the one whose corruption the README tells users to fix by hand.
REAL_VOLATILITY_CACHE = Path.home() / ".cache" / "volatility3"

#: A real Fedora 41 banner, byte for byte as `LinuxBannerScanner` reports it --
#: i.e. up to but not including the `"\n\x00"` that terminates the symbol in
#: `.rodata`. Taken from `experiments/dumps/acquired/fedora-41_*.lime`.
BANNER = (
    b"Linux version 6.11.4-301.fc41.x86_64 "
    b"(mockbuild@9b6b61418589428cb880a7020233b56f) (gcc (GCC) 14.2.1 20240912 "
    b"(Red Hat 14.2.1-3), GNU ld version 2.43.1-2.fc41) #1 SMP PREEMPT_DYNAMIC "
    b"Sun Oct 20 15:02:33 UTC 2024"
)

#: The same banner as an ISF `linux_banner.constant_data` payload would carry
#: it. `ISFGenerator._emit_symbols` appends `b"\n\x00"`, and dwarf2json does the
#: same, so the store and the scanner never agree byte for byte -- which is what
#: `_banner_key` exists to reconcile.
BANNER_IN_ISF = BANNER + b"\n\x00"

ISF_DOCUMENT: dict[str, Any] = {
    "metadata": {"producer": {"name": "pakunoda"}},
    "base_types": {},
    "user_types": {},
    "symbols": {},
    "enums": {},
}

BOUND_CLASS = automagic_module.SYMBOL_CLASS

#: The `config_path` Volatility hands an automagic, and the tree that grows
#: under it. MEASURED against volatility3 2.27.0 on the real
#: `linux.pslist.PsList` requirement tree -- `find_requirements` returns exactly
#: this sub-path, with the plugin class name appearing twice because the runner
#: names the synthetic root after it.
PLUGIN_CONFIG_PATH = "plugins.PsList"
PARENT_PATH = "plugins.PsList.PsList.kernel"
SYMBOL_SUB_PATH = f"{PARENT_PATH}.symbol_table_name"

#: Where `_bind_symbol_tables` must write, i.e. where a `SymbolTableRequirement`
#: named `symbol_table_name` under `PARENT_PATH` reads its settings from.
CLASS_KEY = f"{SYMBOL_SUB_PATH}.class"
ISF_URL_KEY = f"{SYMBOL_SUB_PATH}.isf_url"
SYMBOL_MASK_KEY = f"{SYMBOL_SUB_PATH}.symbol_mask"

#: Where `LayerStacker` states which file this run is about.
SINGLE_LOCATION_KEY = "automagic.LayerStacker.single_location"

#: `Intel32e.address_mask`: `(1 << ceil(log2(2**48 - 1))) - 1`. Asserted as a
#: literal rather than recomputed from the layer, so a change in either
#: Volatility's formula or ours shows up as a failure instead of cancelling out.
INTEL64_ADDRESS_MASK = 0x0000FFFFFFFFFFFF


# --------------------------------------------------------------------------
# Isolation
# --------------------------------------------------------------------------


def _snapshot(root: Path) -> object:
    """A comparable description of every file under `root`, or None if absent."""
    if not root.exists():
        return None
    return sorted(
        (str(p.relative_to(root)), p.stat().st_size, p.stat().st_mtime_ns)
        for p in root.rglob("*")
        if p.is_file()
    )


@pytest.fixture(autouse=True)
def isolated_volatility_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Any:
    """Point Volatility's cache and symbol path into `tmp_path`, and prove it.

    `constants.CACHE_PATH` is what `_symbol_store_root` and
    `symbol_cache.load_cache_manager` both build on, so redirecting it is what
    keeps a test's `SqliteCache` and its seeded ISF out of the developer's real
    store. It is created here because `sqlite3.connect` will not create a
    missing parent directory, and volatility3's own constants module `makedirs`
    the real one at import time for the same reason.

    `volatility3.symbols.__path__` is a module-level list that
    `_ensure_on_symbol_search_path` appends to -- process-global state that
    would otherwise leak from one test into the next, and out of the test
    session into nothing at all, since it is not persisted. It is restored by
    content rather than by rebinding, because `-s` replaces the list object
    while the default case shares it with `constants.SYMBOL_BASEPATHS`.

    The final assertion is the safety net rather than the mechanism: if any of
    the redirections above is ever removed, a test that writes a banner into
    the real identifier cache fails here instead of silently poisoning it.
    """
    import volatility3.symbols
    from volatility3.framework import constants

    before = _snapshot(REAL_VOLATILITY_CACHE)

    cache_path = tmp_path / "vol3cache"
    cache_path.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(constants, "CACHE_PATH", str(cache_path))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

    original_search_path = list(volatility3.symbols.__path__)
    try:
        yield cache_path
    finally:
        volatility3.symbols.__path__[:] = original_search_path

    assert _snapshot(REAL_VOLATILITY_CACHE) == before, (
        f"a test modified the real Volatility cache at {REAL_VOLATILITY_CACHE}"
    )


@pytest.fixture
def seed_dir(isolated_volatility_environment: Path) -> Path:
    """The directory `_cache_isf` writes into, under the isolated cache."""
    return isolated_volatility_environment / "symbols" / "pakunoda"


@pytest.fixture
def identifier_cache(isolated_volatility_environment: Path) -> Any:
    """A real, empty `SqliteCache` where `load_cache_manager` will find it.

    Built with Volatility's own class rather than a stub: the cost gate and the
    refresh are both defined by what that class does with a real database file,
    and a stub would only assert that our reading of it matches our reading of
    it.
    """
    from volatility3.framework import constants
    from volatility3.framework.automagic import symbol_cache

    return symbol_cache.SqliteCache(
        str(isolated_volatility_environment / constants.IDENTIFIERS_FILENAME)
    )


# --------------------------------------------------------------------------
# Fixtures for the pipeline result
# --------------------------------------------------------------------------


def _expected_seed_name() -> str:
    """The banner-keyed filename `_cache_isf` derives for `BANNER`."""
    return f"{hashlib.sha256(BANNER).hexdigest()[:16]}-x86_64.json"


def _loadable() -> Vol3Loadability:
    return Vol3Loadability(document_valid=True, document_errors=(), broken_gates=())


def _broken_gate() -> Vol3Loadability:
    return Vol3Loadability(
        document_valid=True,
        document_errors=(),
        broken_gates=(
            BrokenGate(
                contract="volatility3.LinuxKernelIntermedSymbols",
                missing_count=22,
                first_missing="type file: no definition",
            ),
        ),
    )


def _invalid_document() -> Vol3Loadability:
    return Vol3Loadability(
        document_valid=False,
        document_errors=("'symbols' is a required property",),
        broken_gates=(),
    )


#: Distinguishes "caller said nothing about isf_json" from "caller said None".
#: `None` is a value under test -- a success flag with no document behind it --
#: so it cannot double as the default.
_UNSET = object()


def _result(
    loadability: Vol3Loadability | None,
    *,
    success: bool = True,
    isf_json: Any = _UNSET,
) -> PipelineResult:
    """A PipelineResult shaped like a real emitting leg's output."""
    return PipelineResult(
        success=success,
        isf_json=ISF_DOCUMENT if isf_json is _UNSET else isf_json,
        architecture=X86_64Arch(),
        banner_bytes=BANNER,
        kernel_version="6.11.4-301.fc41.x86_64",
        errors=[] if success else ["no BTF found", "no kallsyms found"],
        loadability=loadability,
    )


# --------------------------------------------------------------------------
# Real Volatility and real on-disk scaffolding
# --------------------------------------------------------------------------


def write_lime_file(path: Path, payload_size: int = 0x2000) -> Path:
    """Write a minimal but genuinely valid LiME image at `path`.

    Header is `<IIQQQ`: magic, version, start, end, reserved
    (framework/layers/lime.py:28). `end` is inclusive. Used where a test needs
    a `single_location` that names a file which really exists.
    """
    payload = b"\x00" * payload_size
    header = struct.pack("<IIQQQ", 0x4C694D45, 1, 0, payload_size - 1, 0)
    path.write_bytes(header + payload)
    return path


def write_dump_with_banner(path: Path, banner: bytes = BANNER) -> Path:
    """A raw image, 64 KB of zeroes with a real `linux_banner` inside it.

    Small enough to be free and real enough to be worth running:
    `_scan_banner` opens it with `MemoryDump`, `detect_format` classifies it as
    RAW, and `LinuxBannerScanner` finds the string with the same `mmap.find` +
    regex it uses on a 4 GB capture. The trailing `b"\\n\\x00"` is the genuine
    `.rodata` termination, which the scanner deliberately excludes from what it
    reports -- so a test using this file also exercises `_banner_key`.
    """
    image = bytearray(b"\x00" * 0x10000)
    payload = banner + b"\n\x00"
    image[0x1000 : 0x1000 + len(payload)] = payload
    path.write_bytes(bytes(image))
    return path


def write_isf_with_banner(path: Path, banner: bytes = BANNER) -> Path:
    """An ISF carrying `banner` where `LinuxIdentifier` looks for it.

    `LinuxIdentifier.get_identifier` reads
    `symbols.linux_banner.constant_data` and base64-decodes it
    (framework/automagic/symbol_cache.py:79-88). Nothing else in the document
    matters to the identifier index, which is why this stub is enough to make
    `SqliteCache.update()` record a real banner -> location row.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "metadata": {"producer": {"name": "test"}},
                "base_types": {},
                "user_types": {},
                "enums": {},
                "symbols": {
                    "linux_banner": {
                        "address": 0,
                        "type": {"kind": "base", "name": "char"},
                        "constant_data": base64.b64encode(
                            banner + b"\n\x00"
                        ).decode("ascii"),
                    }
                },
            }
        )
    )
    return path


def build_requirement_root() -> Any:
    """The plugin requirement root, built the way Volatility's runner builds it.

    `framework/automagic/__init__.py:126-131` wraps the plugin's requirements in
    a `MultiRequirement` named after the plugin class and passes THAT to every
    automagic. `linux.pslist.PsList` contributes a `ModuleRequirement`, which in
    turn adds the sibling `TranslationLayerRequirement("layer_name")` and
    `SymbolTableRequirement("symbol_table_name")`
    (framework/configuration/requirements.py:640-643).

    Built fresh per test: `unsatisfied` has documented side effects on the
    sub-requirement set (`_validate_class`), so a shared instance would leak
    state between tests.
    """
    from volatility3.framework.configuration import requirements

    root = requirements.MultiRequirement(name="PsList")
    root.add_requirement(
        requirements.ModuleRequirement(
            name="kernel", architectures=["Intel32", "Intel64"]
        )
    )
    return root


def symbol_requirement(root: Any) -> Any:
    """The `SymbolTableRequirement` inside `root`, with `construct` spied.

    A real requirement, not a mock, so `.name` and `unsatisfied` are the real
    contract; only `construct` is replaced, so that "pakunoda does not
    construct" is an assertion rather than an assumption.
    """
    requirement = root.requirements["kernel"].requirements["symbol_table_name"]
    requirement.construct = MagicMock(name="construct")
    return requirement


@pytest.fixture
def real_run(tmp_path: Path) -> Any:
    """A context and requirement tree shaped exactly as Volatility builds them.

    The dump filename contains a space on purpose: `Path.as_uri()`
    percent-encodes it, so every test using this fixture also proves the
    location decoding is real rather than a `.replace("file://", "")`.

    No layers are added, and that is the point of R101: at priority 5 there are
    none, and the automagic must work anyway.
    """
    from volatility3.framework import contexts

    dump = write_lime_file(tmp_path / "my dump.lime")
    context = contexts.Context()
    context.config[SINGLE_LOCATION_KEY] = dump.as_uri()

    root = build_requirement_root()
    magic = automagic_module.PakunodaAutomagic(
        context, "automagic.PakunodaAutomagic"
    )
    return SimpleNamespace(
        context=context,
        root=root,
        magic=magic,
        dump=dump,
        requirement=symbol_requirement(root),
        invoke=lambda: magic(context, PLUGIN_CONFIG_PATH, root),
    )


@pytest.fixture
def no_profile_known(monkeypatch: pytest.MonkeyPatch) -> None:
    """Force the cost gate open, for tests about what happens after it."""
    monkeypatch.setattr(
        automagic_module.PakunodaAutomagic,
        "_volatility_already_has_a_profile",
        staticmethod(lambda dump_path: False),
    )


def _extract(
    monkeypatch: pytest.MonkeyPatch, result: PipelineResult
) -> tuple[Any, Path | None]:
    """Drive `_try_extract` over `result`; return (magic, seeded path or None)."""
    from volatility3.framework import contexts

    monkeypatch.setattr(
        "pakunoda.pipeline.Pipeline.run",
        lambda self, dump_path, config=None: result,
    )
    magic = automagic_module.PakunodaAutomagic(
        contexts.Context(), "automagic.PakunodaAutomagic"
    )
    return magic, magic._try_extract(Path("/nonexistent/dump.lime"))


# --------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------


class TestBlockingVerdict:
    """`_blocking_verdict` maps a loadability to "refuse" or "proceed"."""

    def test_unassessed_is_treated_as_usable(self) -> None:
        # Not assessed is not the same as unusable: a hand-built PipelineResult
        # carries no evidence either way, and inventing a failure from silence
        # is the error this predicate exists to avoid.
        assert automagic_module._blocking_verdict(None) is None

    def test_loadable_verdict_does_not_block(self) -> None:
        assert automagic_module._blocking_verdict(_loadable()) is None

    def test_broken_gate_blocks_and_returns_the_verdict(self) -> None:
        verdict = _broken_gate()
        # The verdict itself comes back, not True, so the caller can log
        # `reason` without re-testing for None.
        assert automagic_module._blocking_verdict(verdict) is verdict

    def test_invalid_document_blocks(self) -> None:
        verdict = _invalid_document()
        assert automagic_module._blocking_verdict(verdict) is verdict


class TestBannerKey:
    """`_banner_key` reconciles the two spellings of one kernel's banner."""

    def test_the_scanned_and_stored_forms_normalise_equal(self) -> None:
        # This single assertion is the cost gate's correctness condition: the
        # scanner never reports the terminator, the store always includes it.
        assert automagic_module._banner_key(BANNER) == automagic_module._banner_key(
            BANNER_IN_ISF
        )

    def test_the_raw_forms_are_not_equal(self) -> None:
        # Stated separately, because if these ever were equal the test above
        # would pass with `_banner_key` deleted.
        assert BANNER != BANNER_IN_ISF

    def test_only_trailing_terminators_are_stripped(self) -> None:
        # A NUL or newline inside the banner is part of it; `rstrip` must not
        # reach past the tail.
        assert automagic_module._banner_key(b"a\nb\n\x00\n\x00") == b"a\nb"

    def test_a_banner_with_no_terminator_is_unchanged(self) -> None:
        assert automagic_module._banner_key(BANNER) == BANNER


class TestPriority:
    """R101: this automagic must run after the cache is built and before stacking.

    Asserted against the stock classes rather than against remembered numbers,
    so a Volatility release that renumbers `LayerStacker` fails here instead of
    silently putting pakunoda back on the wrong side of it.
    """

    def test_it_sits_strictly_between_the_cache_magic_and_the_stacker(self) -> None:
        from volatility3.framework.automagic import (
            construct_layers,
            stacker,
            symbol_cache,
        )

        priority = automagic_module.PakunodaAutomagic.priority

        assert symbol_cache.SymbolCacheMagic.priority < priority
        assert construct_layers.ConstructionMagic.priority < priority
        assert priority < stacker.LayerStacker.priority

    def test_the_running_order_puts_it_where_it_is_needed(self) -> None:
        """The ordering as Volatility computes it, not as we compute it.

        `automagic.available` sorts by priority and is what `vol.py` hands to
        the runner, so this is the only statement of the order that cannot
        disagree with the real one.
        """
        from volatility3.framework import automagic, contexts

        order = [type(a).__name__ for a in automagic.available(contexts.Context())]

        assert "PakunodaAutomagic" in order
        assert order.index("SymbolCacheMagic") < order.index("PakunodaAutomagic")
        assert order.index("PakunodaAutomagic") < order.index("LayerStacker")

    def test_it_is_excluded_from_the_other_operating_systems(self) -> None:
        assert automagic_module.PakunodaAutomagic.exclusion_list == ["mac", "windows"]


class TestDumpUnderAnalysis:
    """Finding the dump with no layers in existence."""

    def test_the_key_is_the_one_layerstacker_itself_reads(self, tmp_path: Path) -> None:
        """Cross-checked against a real `LayerStacker`, not against a literal.

        An automagic's `self.config` is `context.config` branched at its own
        `config_path`, so `LayerStacker.config["single_location"]`
        (framework/automagic/stacker.py:68,110) and the key this module builds
        must name the same cell. Asserting both sides catches a Volatility
        rename that a hardcoded string would sail past.
        """
        from volatility3.framework import contexts
        from volatility3.framework.automagic import stacker

        dump = write_lime_file(tmp_path / "x.lime")
        context = contexts.Context()
        context.config[SINGLE_LOCATION_KEY] = dump.as_uri()
        layer_stacker = stacker.LayerStacker(context, "automagic.LayerStacker")

        assert layer_stacker.config["single_location"] == dump.as_uri()
        assert automagic_module._dump_under_analysis(context) == dump

    def test_a_percent_encoded_location_resolves_to_the_real_path(
        self, real_run: Any
    ) -> None:
        """The dump name has a space; `as_uri()` encodes it as `%20`.

        A `.replace("file://", "")` would hand the pipeline a path that does
        not exist, with an error naming a path the user can see is nearly
        right.
        """
        found = automagic_module._dump_under_analysis(real_run.context)

        assert found == real_run.dump
        assert found is not None and found.is_file()
        assert "%" not in str(found)

    def test_a_missing_location_is_reported_not_guessed(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A UI may build the tree itself and never set it."""
        from volatility3.framework import contexts

        with caplog.at_level(logging.INFO, logger=automagic_module.__name__):
            assert automagic_module._dump_under_analysis(contexts.Context()) is None
        assert SINGLE_LOCATION_KEY in caplog.text

    def test_a_non_string_location_is_declined(self) -> None:
        from volatility3.framework import contexts

        context = contexts.Context()
        context.config[SINGLE_LOCATION_KEY] = 42

        assert automagic_module._dump_under_analysis(context) is None

    def test_a_remote_location_is_declined(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An `http://` location names no file this process can scan."""
        from volatility3.framework import contexts

        context = contexts.Context()
        context.config[SINGLE_LOCATION_KEY] = "http://example.com/dump.lime"

        with caplog.at_level(logging.WARNING):
            assert automagic_module._dump_under_analysis(context) is None
        assert "not a local file" in caplog.text


class TestSymbolSearchPath:
    """R101's central factual claim: Volatility will actually find what we write.

    The previous destination, `~/.cache/volatility3/symbols/pakunoda/`, was on
    the search path only when the user happened to point `-s` at it. These tests
    ask Volatility to enumerate its own symbol files and require the seeded one
    to appear.
    """

    def test_the_store_root_follows_volatilitys_cache_path(
        self, isolated_volatility_environment: Path
    ) -> None:
        assert (
            automagic_module._symbol_store_root()
            == isolated_volatility_environment / "symbols"
        )

    def test_volatility_enumerates_the_seeded_file(
        self, monkeypatch: pytest.MonkeyPatch, seed_dir: Path
    ) -> None:
        """The proof, stated in Volatility's own terms.

        `SqliteCache.update` indexes exactly
        `IntermediateSymbolTable.file_symbol_url("")`
        (framework/automagic/symbol_cache.py:301-305), so a file that appears
        there is a file Volatility will index, and one that does not is
        invisible no matter where it sits.
        """
        from volatility3.framework.symbols import intermed

        _, seeded = _extract(monkeypatch, _result(_loadable()))

        assert seeded is not None
        assert seeded.as_uri() in set(intermed.IntermediateSymbolTable.file_symbol_url(""))

    def test_an_ancestor_already_on_the_path_is_not_added_again(
        self, seed_dir: Path
    ) -> None:
        """Idempotence, and the reason the test is containment not equality.

        `file_symbol_url` recurses with `rglob`, so an entry that is an
        ancestor of the seed directory already covers it; appending anyway
        would make `update()` walk the same files twice.
        """
        import volatility3.symbols

        seed_dir.mkdir(parents=True, exist_ok=True)
        volatility3.symbols.__path__.append(str(seed_dir.parent.parent))
        before = list(volatility3.symbols.__path__)

        automagic_module._ensure_on_symbol_search_path(seed_dir)

        assert volatility3.symbols.__path__ == before

    def test_calling_it_twice_adds_one_entry(self, seed_dir: Path) -> None:
        import volatility3.symbols

        seed_dir.mkdir(parents=True, exist_ok=True)
        before = len(volatility3.symbols.__path__)

        automagic_module._ensure_on_symbol_search_path(seed_dir)
        automagic_module._ensure_on_symbol_search_path(seed_dir)

        assert len(volatility3.symbols.__path__) == before + 1
        assert str(seed_dir.parent) in volatility3.symbols.__path__

    def test_the_parent_is_added_not_the_leaf(self, seed_dir: Path) -> None:
        """`symbols/`, not `symbols/pakunoda/`.

        Volatility treats each search-path entry as a symbol root, and a future
        second seeding directory alongside `pakunoda/` should be found without
        another append.
        """
        import volatility3.symbols

        seed_dir.mkdir(parents=True, exist_ok=True)
        automagic_module._ensure_on_symbol_search_path(seed_dir)

        assert volatility3.symbols.__path__[-1] == str(seed_dir.parent)


class TestCostGate:
    """`_volatility_already_has_a_profile`: do not pay 60 s for nothing.

    At priority 5 this class runs on every Linux plugin invocation. The gate is
    the difference between a fallback and a tax.
    """

    def test_an_empty_index_does_not_even_scan(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """No known banners means nothing to compare against, so skip the sweep.

        This is the unknown-kernel case pakunoda exists for, and it is also the
        case where the scan would be pure waste.
        """
        def explode(dump_path: Path) -> bytes:
            raise AssertionError("the banner scan must be skipped")

        monkeypatch.setattr(automagic_module, "_scan_banner", explode)
        monkeypatch.setattr(automagic_module, "_cached_linux_banners", dict)

        assert not automagic_module.PakunodaAutomagic._volatility_already_has_a_profile(
            tmp_path / "unread.lime"
        )

    def test_a_known_banner_closes_the_gate(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(
            automagic_module,
            "_cached_linux_banners",
            lambda: {BANNER_IN_ISF: "file:///symbols/known.json"},
        )

        assert automagic_module.PakunodaAutomagic._volatility_already_has_a_profile(
            write_dump_with_banner(tmp_path / "known.raw")
        )

    def test_an_unknown_banner_leaves_the_gate_open(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(
            automagic_module,
            "_cached_linux_banners",
            lambda: {b"Linux version 3.10.0-1160.el7.x86_64\n\x00": "file:///x.json"},
        )

        assert not automagic_module.PakunodaAutomagic._volatility_already_has_a_profile(
            write_dump_with_banner(tmp_path / "unknown.raw")
        )

    def test_a_dump_with_no_banner_leaves_the_gate_open(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A capture whose `linux_banner` cannot be found is not a match.

        It is the degraded image pakunoda's fallbacks are for, so the honest
        answer is "no profile known", not "stand down".
        """
        monkeypatch.setattr(
            automagic_module,
            "_cached_linux_banners",
            lambda: {BANNER_IN_ISF: "file:///symbols/known.json"},
        )
        blank = tmp_path / "blank.raw"
        blank.write_bytes(b"\x00" * 0x10000)

        assert not automagic_module.PakunodaAutomagic._volatility_already_has_a_profile(
            blank
        )

    def test_non_bytes_index_keys_are_tolerated(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """`get_identifier_dictionary` can yield a `None` key.

        It writes `output[row["identifier"]] = row["location"]` for every row,
        including the ones with no identifier
        (framework/automagic/symbol_cache.py:472-478) -- which is why
        `LinuxIntelStacker` filters with `if x is not None` before scanning.
        """
        monkeypatch.setattr(
            automagic_module,
            "_cached_linux_banners",
            lambda: {None: "file:///a.json", "a string": "file:///b.json"},
        )

        assert not automagic_module.PakunodaAutomagic._volatility_already_has_a_profile(
            write_dump_with_banner(tmp_path / "d.raw")
        )

    def test_the_gate_cost_is_logged(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The gate runs on every invocation, so its price must be visible."""
        monkeypatch.setattr(
            automagic_module,
            "_cached_linux_banners",
            lambda: {BANNER_IN_ISF: "file:///symbols/known.json"},
        )

        with caplog.at_level(logging.INFO, logger=automagic_module.__name__):
            automagic_module.PakunodaAutomagic._volatility_already_has_a_profile(
                write_dump_with_banner(tmp_path / "known.raw")
            )

        assert "banner gate took" in caplog.text
        assert "already has" in caplog.text


class TestIdentifierIndex:
    """`_cached_linux_banners` and `_refresh_identifier_cache`, on a real cache."""

    def test_a_missing_cache_reads_as_no_banners(self) -> None:
        """`load_cache_manager` raises `ValueError` when the file is absent.

        That is "SymbolCacheMagic has not run", which is the same situation for
        pakunoda as an empty index, not an error to propagate.
        """
        assert automagic_module._cached_linux_banners() == {}

    def test_a_seeded_profile_becomes_visible_after_the_refresh(
        self, identifier_cache: Any, seed_dir: Path
    ) -> None:
        """The R101 step that makes writing the file mean anything.

        `SymbolCacheMagic` indexes the store at priority 0, before pakunoda
        writes; without this refresh `LinuxIntelStacker` at priority 10 reads a
        stale index and the seed is inert.
        """
        automagic_module._ensure_on_symbol_search_path(seed_dir)
        write_isf_with_banner(seed_dir / "seeded.json")

        assert BANNER_IN_ISF not in automagic_module._cached_linux_banners()

        automagic_module.PakunodaAutomagic._refresh_identifier_cache()

        assert automagic_module._cached_linux_banners()[BANNER_IN_ISF].endswith(
            "seeded.json"
        )

    def test_the_refreshed_index_closes_the_cost_gate(
        self, identifier_cache: Any, seed_dir: Path, tmp_path: Path
    ) -> None:
        """The two halves meet: what pakunoda seeds is what stands it down next time.

        End to end over real Volatility machinery and a real banner scan -- the
        ISF is indexed by `SqliteCache`, and the gate then recognises the same
        kernel in a raw image.
        """
        automagic_module._ensure_on_symbol_search_path(seed_dir)
        write_isf_with_banner(seed_dir / "seeded.json")
        automagic_module.PakunodaAutomagic._refresh_identifier_cache()

        assert automagic_module.PakunodaAutomagic._volatility_already_has_a_profile(
            write_dump_with_banner(tmp_path / "same-kernel.raw")
        )

    def test_a_missing_cache_is_warned_about_not_raised(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Seeding succeeded; only the re-indexing could not happen."""
        with caplog.at_level(logging.WARNING, logger=automagic_module.__name__):
            automagic_module.PakunodaAutomagic._refresh_identifier_cache()

        assert "could not" in caplog.text
        assert "identifier cache" in caplog.text


class TestSeeding:
    """`_try_extract`: reconstruct, gate on loadability, write, re-index."""

    def test_a_loadable_profile_is_written_and_indexed(
        self, monkeypatch: pytest.MonkeyPatch, identifier_cache: Any, seed_dir: Path
    ) -> None:
        _, seeded = _extract(monkeypatch, _result(_loadable()))

        assert seeded == seed_dir / _expected_seed_name()
        assert seeded is not None
        with open(seeded) as handle:
            assert json.load(handle) == ISF_DOCUMENT

    def test_the_refresh_is_part_of_seeding(
        self, monkeypatch: pytest.MonkeyPatch, seed_dir: Path
    ) -> None:
        """Writing without re-indexing would be a no-op for this run."""
        refresh = MagicMock()
        monkeypatch.setattr(
            automagic_module.PakunodaAutomagic,
            "_refresh_identifier_cache",
            staticmethod(refresh),
        )

        _extract(monkeypatch, _result(_loadable()))

        refresh.assert_called_once()

    def test_unassessed_loadability_is_seeded(
        self, monkeypatch: pytest.MonkeyPatch, seed_dir: Path
    ) -> None:
        # `loadability is None` means nobody looked. Refusing here would break
        # every caller that builds a PipelineResult by hand.
        _, seeded = _extract(monkeypatch, _result(None))

        assert seeded is not None and seeded.is_file()


class TestUnloadableProfileIsRefused:
    """The loadability gate. Unchanged behaviour, re-pinned on the new flow.

    R101 raises the stakes rather than lowering them: the destination is now
    guaranteed to be on Volatility's search path, so a poisoned entry is
    guaranteed to be found by a later run instead of merely liable to be.
    """

    def test_broken_gate_writes_nothing(
        self, monkeypatch: pytest.MonkeyPatch, seed_dir: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        with caplog.at_level(logging.WARNING, logger=automagic_module.__name__):
            _, seeded = _extract(monkeypatch, _result(_broken_gate()))

        assert seeded is None
        assert not seed_dir.exists()
        # Stronger than checking the leaf: `_cache_isf` calls
        # mkdir(parents=True), so a refusal that ran too late would leave the
        # whole chain behind even with no JSON in it.
        assert not seed_dir.parent.exists()
        # The reason is the whole finding: it names the contract, the count and
        # the first gap, so the log line alone diagnoses the run.
        assert "Volatility 3 cannot load this profile" in caplog.text
        assert "volatility3.LinuxKernelIntermedSymbols is BROKEN" in caplog.text
        assert "22 required item(s) missing" in caplog.text
        assert "type file: no definition" in caplog.text

    def test_a_refused_profile_is_never_indexed(
        self, monkeypatch: pytest.MonkeyPatch, identifier_cache: Any
    ) -> None:
        """No file, and no row pointing at one."""
        _extract(monkeypatch, _result(_broken_gate()))

        assert automagic_module._cached_linux_banners() == {}

    def test_refusal_is_logged_at_warning(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG, logger=automagic_module.__name__):
            _extract(monkeypatch, _result(_broken_gate()))

        refusals = [
            record
            for record in caplog.records
            if "cannot load this profile" in record.getMessage()
        ]
        assert [record.levelno for record in refusals] == [logging.WARNING]

    def test_invalid_document_writes_nothing(
        self, monkeypatch: pytest.MonkeyPatch, seed_dir: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        with caplog.at_level(logging.WARNING, logger=automagic_module.__name__):
            _, seeded = _extract(monkeypatch, _result(_invalid_document()))

        assert seeded is None
        assert not seed_dir.exists()
        assert "the ISF document fails validation" in caplog.text
        assert "'symbols' is a required property" in caplog.text

    def test_refusal_survives_a_full_real_run(
        self, monkeypatch: pytest.MonkeyPatch, real_run: Any, seed_dir: Path,
        no_profile_known: None,
    ) -> None:
        """The gate holds when reached the way Volatility reaches it."""
        monkeypatch.setattr(
            "pakunoda.pipeline.Pipeline.run",
            lambda self, dump_path, config=None: _result(_broken_gate()),
        )

        assert real_run.invoke() == []
        assert not seed_dir.exists()
        assert real_run.context.config.get(CLASS_KEY) is None
        assert real_run.context.config.get(ISF_URL_KEY) is None
        real_run.requirement.construct.assert_not_called()


class TestFailedExtraction:
    """The pre-existing gate keeps its behaviour."""

    def test_unsuccessful_run_reports_errors_and_seeds_nothing(
        self, monkeypatch: pytest.MonkeyPatch, seed_dir: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        with caplog.at_level(logging.WARNING, logger=automagic_module.__name__):
            _, seeded = _extract(
                monkeypatch, _result(None, success=False, isf_json=None)
            )

        assert seeded is None
        assert not seed_dir.exists()
        assert "Pakunoda extraction failed" in caplog.text
        assert "no BTF found" in caplog.text

    def test_success_without_isf_seeds_nothing(
        self, monkeypatch: pytest.MonkeyPatch, seed_dir: Path
    ) -> None:
        # `success=True` with no document must not reach the write:
        # `json.dump(None, ...)` would create a file holding the text "null",
        # which `SqliteCache.update` would then index as a banner-less ISF.
        _, seeded = _extract(monkeypatch, _result(_loadable(), isf_json=None))

        assert seeded is None
        assert not seed_dir.exists()


class TestBindSymbolTables:
    """What pakunoda writes into `context.config`, and what it deliberately does not."""

    def test_it_binds_the_class_and_the_seeded_file(self, real_run: Any) -> None:
        automagic_module.PakunodaAutomagic._bind_symbol_tables(
            real_run.context,
            [(PARENT_PATH, real_run.requirement)],
            Path("/symbols/pakunoda/seed.json"),
        )

        assert real_run.context.config[CLASS_KEY] == BOUND_CLASS
        assert real_run.context.config[ISF_URL_KEY] == (
            Path("/symbols/pakunoda/seed.json").as_uri()
        )

    def test_the_keys_are_the_ones_volatility_reads(self, real_run: Any) -> None:
        """Rebuilt from Volatility's own `path_join`, not from a literal.

        `IntermediateSymbolTable` reads its settings from
        `path_join(parent_path, requirement.name, ...)`, which is also where
        `SymbolFinder._banner_scan` writes them
        (framework/automagic/symbol_finder.py:157-163).
        """
        from volatility3.framework import interfaces

        automagic_module.PakunodaAutomagic._bind_symbol_tables(
            real_run.context, [(PARENT_PATH, real_run.requirement)], Path("/s.json")
        )
        join = interfaces.configuration.path_join

        assert join(PARENT_PATH, real_run.requirement.name, "class") == CLASS_KEY
        assert real_run.context.config[CLASS_KEY] == BOUND_CLASS
        # And nothing was left in the automagic's own, unread corner.
        assert real_run.context.config.get("automagic.PakunodaAutomagic.class") is None

    def test_symbol_mask_is_deliberately_not_written(self, real_run: Any) -> None:
        """At priority 5 there is no layer, so there is no correct value.

        `LinuxSymbolFinder` at 40 supplies it from the layer that by then
        exists. Writing a guess here would be worse than writing nothing --
        see the next test.
        """
        automagic_module.PakunodaAutomagic._bind_symbol_tables(
            real_run.context, [(PARENT_PATH, real_run.requirement)], Path("/s.json")
        )

        assert real_run.context.config.get(SYMBOL_MASK_KEY) is None

    def test_it_does_not_construct(self, real_run: Any) -> None:
        """Construction needs the mask, and the mask needs the layer."""
        automagic_module.PakunodaAutomagic._bind_symbol_tables(
            real_run.context, [(PARENT_PATH, real_run.requirement)], Path("/s.json")
        )

        real_run.requirement.construct.assert_not_called()

    def test_every_pending_requirement_is_bound(self, real_run: Any) -> None:
        """A plugin may hold more than one module, e.g. a kernel and a driver."""
        other_root = build_requirement_root()
        automagic_module.PakunodaAutomagic._bind_symbol_tables(
            real_run.context,
            [
                (PARENT_PATH, real_run.requirement),
                ("plugins.X.X.other", symbol_requirement(other_root)),
            ],
            Path("/s.json"),
        )

        assert real_run.context.config[CLASS_KEY] == BOUND_CLASS
        assert (
            real_run.context.config["plugins.X.X.other.symbol_table_name.class"]
            == BOUND_CLASS
        )


class TestWhySymbolMaskIsNotGuessed:
    """The measurement behind `_bind_symbol_tables`'s omission of `symbol_mask`.

    Kept as executable arithmetic rather than as prose alone, because the value
    that used to be written here silently produced a table in which every
    kernel symbol aliased onto `_text`.
    """

    def test_the_text_address_collapses_distinct_symbols(self) -> None:
        text = 0xFFFFFFFF81000000
        init_task = 0xFFFFFFFF8341B940

        # `symbol_mask` is applied as `address & symbol_mask` to every symbol
        # the table returns (framework/symbols/intermed.py:407-408, 667-668,
        # 726-727), so with `_text` as the mask `init_task` *becomes* `_text`.
        assert init_task & text == text
        assert init_task & INTEL64_ADDRESS_MASK == 0x0000FFFF8341B940
        assert text & INTEL64_ADDRESS_MASK != init_task & INTEL64_ADDRESS_MASK

    def test_the_correct_value_belongs_to_a_layer_that_does_not_exist_yet(
        self, tmp_path: Path
    ) -> None:
        """It is `Intel32e.address_mask`, and there is no Intel32e at priority 5."""
        from volatility3.framework import contexts
        from volatility3.framework.layers import intel, lime, physical

        dump = write_lime_file(tmp_path / "d.lime")
        context = contexts.Context()
        context.config["base.location"] = dump.as_uri()
        context.layers.add_layer(physical.FileLayer(context, "base", "base"))
        context.config["lime.base_layer"] = "base"
        context.layers.add_layer(lime.LimeLayer(context, "lime", "lime"))
        context.config["intel.memory_layer"] = "lime"
        context.config["intel.page_map_offset"] = 0
        context.layers.add_layer(
            intel.Intel32e(context, "intel", "intel", metadata={"os": "Linux"})
        )

        assert context.layers["intel"].address_mask == INTEL64_ADDRESS_MASK


class TestFullCall:
    """`__call__` over the real requirement tree, gate by gate."""

    def test_a_full_run_seeds_indexes_and_binds(
        self, monkeypatch: pytest.MonkeyPatch, real_run: Any,
        identifier_cache: Any, seed_dir: Path,
    ) -> None:
        """End to end through everything R101 changed.

        Real root -> real unpatched `find_requirements` -> real
        `single_location` decode -> real `SqliteCache` -> binding at the path
        Volatility reads. Only `Pipeline.run` is replaced.
        """
        seen: dict[str, Path] = {}

        def fake_pipeline_run(self: Any, dump_path: Path, config: Any = None) -> Any:
            seen["dump_path"] = dump_path
            return _result(_loadable())

        monkeypatch.setattr("pakunoda.pipeline.Pipeline.run", fake_pipeline_run)

        assert real_run.invoke() == []

        # The dump the pipeline was pointed at is the real file, with the space
        # in its name decoded rather than left as `%20`.
        assert seen["dump_path"] == real_run.dump
        assert seen["dump_path"].is_file()

        seeded = seed_dir / _expected_seed_name()
        assert seeded.is_file()
        assert real_run.context.config[CLASS_KEY] == BOUND_CLASS
        assert real_run.context.config[ISF_URL_KEY] == seeded.as_uri()
        # The index stays empty here, and correctly so: `ISF_DOCUMENT` carries
        # no `linux_banner`, and `LinuxIdentifier` indexes on nothing else. The
        # next test supplies one and requires the row to appear -- the pair of
        # them together says the row comes from the document rather than from
        # the act of writing a file.
        assert automagic_module._cached_linux_banners() == {}

    def test_the_seeded_profile_is_indexed_for_the_stackers(
        self, monkeypatch: pytest.MonkeyPatch, real_run: Any,
        identifier_cache: Any, seed_dir: Path,
    ) -> None:
        """`LinuxIntelStacker` at priority 10 must be able to find it.

        Stated with a document that carries a `linux_banner`, because that is
        the only thing `LinuxIdentifier` indexes on -- the stub ISF used by the
        test above has none and therefore correctly produces no row.
        """
        result = _result(_loadable(), isf_json=json.loads(
            write_isf_with_banner(real_run.dump.with_suffix(".isf.json")).read_text()
        ))
        monkeypatch.setattr(
            "pakunoda.pipeline.Pipeline.run",
            lambda self, dump_path, config=None: result,
        )

        assert real_run.invoke() == []

        indexed = automagic_module._cached_linux_banners()
        assert indexed[BANNER_IN_ISF] == (seed_dir / _expected_seed_name()).as_uri()

    def test_a_satisfied_symbol_table_costs_nothing(
        self, monkeypatch: pytest.MonkeyPatch, real_run: Any
    ) -> None:
        """Gate 1: a priority-40 finder from an earlier run already filled it.

        Cheapest gate first -- a requirement-tree walk, no dump touched.
        """
        from volatility3.framework.symbols import native

        real_run.context.symbol_space.append(
            native.NativeTable("kernel_sym", native.std_ctypes)
        )
        real_run.context.config[SYMBOL_SUB_PATH] = "kernel_sym"
        extract = MagicMock()
        monkeypatch.setattr(real_run.magic, "_try_extract", extract)

        assert real_run.invoke() == []
        extract.assert_not_called()

    def test_a_tree_with_no_symbol_table_costs_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Gate 1: a plugin that asks for a layer but no symbols, e.g. `banners`.

        No amount of seeding would help it, so no scan is worth paying for.
        """
        from volatility3.framework import contexts
        from volatility3.framework.configuration import requirements

        root = requirements.MultiRequirement(name="Banners")
        root.add_requirement(
            requirements.TranslationLayerRequirement(name="primary")
        )
        context = contexts.Context()
        magic = automagic_module.PakunodaAutomagic(
            context, "automagic.PakunodaAutomagic"
        )
        extract = MagicMock()
        monkeypatch.setattr(magic, "_try_extract", extract)

        assert magic(context, "plugins.Banners", root) == []
        extract.assert_not_called()

    def test_no_single_location_means_no_extraction(
        self, monkeypatch: pytest.MonkeyPatch, real_run: Any
    ) -> None:
        """Gate 2: nothing names a dump, so there is nothing to identify."""
        del real_run.context.config[SINGLE_LOCATION_KEY]
        extract = MagicMock()
        monkeypatch.setattr(real_run.magic, "_try_extract", extract)

        assert real_run.invoke() == []
        extract.assert_not_called()

    def test_a_known_banner_means_no_extraction(
        self, monkeypatch: pytest.MonkeyPatch, real_run: Any
    ) -> None:
        """Gate 3: the whole reason this can afford to run at priority 5."""
        monkeypatch.setattr(
            automagic_module.PakunodaAutomagic,
            "_volatility_already_has_a_profile",
            staticmethod(lambda dump_path: True),
        )
        extract = MagicMock()
        monkeypatch.setattr(real_run.magic, "_try_extract", extract)

        assert real_run.invoke() == []
        extract.assert_not_called()

    def test_the_gates_are_ordered_cheapest_first(
        self, monkeypatch: pytest.MonkeyPatch, real_run: Any
    ) -> None:
        """Gate 1 must precede gate 3, or every `banners` run pays for a scan."""
        from volatility3.framework.symbols import native

        real_run.context.symbol_space.append(
            native.NativeTable("kernel_sym", native.std_ctypes)
        )
        real_run.context.config[SYMBOL_SUB_PATH] = "kernel_sym"

        def explode(dump_path: Path) -> bool:
            raise AssertionError("the cost gate must not be reached")

        monkeypatch.setattr(
            automagic_module.PakunodaAutomagic,
            "_volatility_already_has_a_profile",
            staticmethod(explode),
        )

        assert real_run.invoke() == []


class TestRealRequirementTree:
    """R100's regression pins, kept: the walk is still driven unpatched."""

    def test_the_root_volatility_passes_is_not_a_symbol_table_requirement(
        self,
    ) -> None:
        """R100 bug 1, stated as the fact that caused it.

        The old guard was
        `if not isinstance(requirement, SymbolTableRequirement): return []`,
        against an argument that is never one.
        """
        from volatility3.framework.configuration import requirements

        root = build_requirement_root()

        assert isinstance(root, requirements.MultiRequirement)
        assert not isinstance(root, requirements.SymbolTableRequirement)
        assert isinstance(
            root.requirements["kernel"], requirements.ModuleRequirement
        )

    def test_find_requirements_is_called_with_the_real_signature(
        self, real_run: Any
    ) -> None:
        """R100 bug 2: the call itself, unpatched, over the real tree.

        `find_requirements(context, config_path, requirement_root,
        requirement_type, shortcut)` -- the old call passed the type tuple in
        the `requirement_root` slot and raised `TypeError`. It also returns
        `(sub_config_path, requirement)` pairs, not names.
        """
        found = real_run.magic._unsatisfied_symbol_tables(
            real_run.context, PLUGIN_CONFIG_PATH, real_run.root
        )

        assert [path for path, _ in found] == [PARENT_PATH]
        assert [type(req).__name__ for _, req in found] == [
            "SymbolTableRequirement"
        ]

    def test_the_parent_path_is_where_the_settings_are_read(
        self, real_run: Any
    ) -> None:
        """R100 bug 3: the old injection wrote under the automagic's own path.

        `unsatisfied` and `construct` both join the requirement's own name onto
        the path they are given (framework/configuration/requirements.py:447,
        480), which is why the pair carries the PARENT.
        """
        from volatility3.framework import interfaces

        (parent_path, requirement), = real_run.magic._unsatisfied_symbol_tables(
            real_run.context, PLUGIN_CONFIG_PATH, real_run.root
        )

        assert interfaces.configuration.path_join(
            parent_path, requirement.name
        ) == SYMBOL_SUB_PATH


class TestBlanketExceptionHandler:
    """The `except Exception` in `__call__`, kept and justified.

    It contains a pakunoda failure so Volatility's runner cannot print it as a
    stack trace on a run the user never asked pakunoda to join
    (framework/automagic/__init__.py:132-140). At priority 5 that argument is
    stronger than it was at 41: this now runs ahead of every stacker, so an
    escaping exception would precede and visually blame the part of the run
    that was going to work.
    """

    def test_failure_is_logged_and_contributes_nothing(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
        real_run: Any, no_profile_known: None,
    ) -> None:
        def explode(*args: Any, **kwargs: Any) -> None:
            raise RuntimeError("extraction blew up")

        monkeypatch.setattr(real_run.magic, "_try_extract", explode)

        with caplog.at_level(logging.ERROR, logger=automagic_module.__name__):
            returned = real_run.invoke()

        assert returned == []
        assert "PakunodaAutomagic failed" in caplog.text
        assert "extraction blew up" in caplog.text

    def test_the_failure_log_names_the_config_path_and_keeps_the_traceback(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
        real_run: Any, no_profile_known: None,
    ) -> None:
        """Visibility is the whole justification for keeping the catch."""
        monkeypatch.setattr(
            real_run.magic, "_try_extract", MagicMock(side_effect=RuntimeError("boom"))
        )

        with caplog.at_level(logging.ERROR, logger=automagic_module.__name__):
            real_run.invoke()

        record = next(
            r for r in caplog.records if "PakunodaAutomagic failed" in r.getMessage()
        )
        assert PLUGIN_CONFIG_PATH in record.getMessage()
        assert record.exc_info is not None
