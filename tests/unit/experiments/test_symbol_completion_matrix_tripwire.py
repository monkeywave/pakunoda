"""Tests for the oracle-leak guards in experiments/symbol_completion_matrix.py.

The matrix scores data-symbol completion against kallsyms' own answers, so it
is only a measurement while the recoveries cannot read those answers. The
original static audit matched string-literal keys only and missed
`_published_derivation`'s ``symbols.get(symbol)``. These tests pin the three
guards added for that: the runtime recorder (records a read however the key is
spelled), the variable-key audit and its allowlist, and the handling of
records written before the blinding existed. No dump is needed.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import SimpleNamespace
from typing import Any

import pytest
import symbol_completion_matrix as matrix

from pakunoda.symbol_synthesis.symbol_sets import COMPLETION_TARGETS, SYNTHESIZABLE_SYMBOLS

TABLE = {"init_pid_ns": 0x1000, "iomem_resource": 0x2000, "_etext": 0x3000}
WATCHED = frozenset({"init_pid_ns", "iomem_resource"})


def _recorder(table: Mapping[str, int] = TABLE) -> Any:
    return matrix.OracleReadRecorder(table, WATCHED)


# --------------------------------------------------------------------------
# OracleReadRecorder
# --------------------------------------------------------------------------
class TestOracleReadRecorder:
    def test_records_subscript_read_of_target(self) -> None:
        rec = _recorder()
        assert rec["init_pid_ns"] == 0x1000
        assert rec.reads == {"init_pid_ns"}

    def test_records_get_with_variable_key(self) -> None:
        rec = _recorder()
        key = "iomem_resource"
        assert rec.get(key) == 0x2000
        assert rec.reads == {"iomem_resource"}

    def test_ignores_non_target_read(self) -> None:
        rec = _recorder()
        assert rec["_etext"] == 0x3000
        assert rec.get("_etext") == 0x3000
        assert rec.reads == set()

    def test_missing_key_is_not_recorded(self) -> None:
        rec = _recorder({"_etext": 1})
        assert rec.get("init_pid_ns") is None
        assert rec.get("init_pid_ns", 7) == 7
        with pytest.raises(KeyError):
            rec["init_pid_ns"]
        assert rec.reads == set()

    def test_membership_and_keys_are_not_reads(self) -> None:
        rec = _recorder()
        assert "init_pid_ns" in rec
        assert "nope" not in rec
        assert set(rec.keys()) == set(TABLE)
        assert rec.reads == set()

    def test_value_iteration_records_every_watched_name(self) -> None:
        for expose in (
            lambda r: list(r.items()),
            lambda r: list(r.values()),
            lambda r: dict(r),
            lambda r: {**r},
        ):
            rec = _recorder()
            expose(rec)
            assert rec.reads == WATCHED

    def test_behaves_as_read_only_mapping(self) -> None:
        rec = _recorder()
        assert isinstance(rec, Mapping)
        assert len(rec) == len(TABLE)
        assert sorted(rec) == sorted(TABLE)
        assert rec == TABLE
        assert not hasattr(rec, "__setitem__")

    def test_records_the_real_published_derivation(self) -> None:
        """The leak itself: `_published_derivation` reads the target by variable."""
        from pakunoda.symbol_synthesis.namespaces import _published_derivation

        rec = _recorder()
        source = _published_derivation("init_pid_ns", rec, lambda va: va)
        assert source.va == 0x1000
        assert rec.reads == {"init_pid_ns"}

    def test_blinded_table_leaves_published_derivation_nothing_to_read(self) -> None:
        from pakunoda.pipeline_stages.synthesis import _blind_to_completion_targets
        from pakunoda.symbol_synthesis.namespaces import _published_derivation

        blinded, _ = _blind_to_completion_targets(TABLE, None)
        rec = matrix.OracleReadRecorder(blinded, matrix.tripwire_watched_names(None))
        source = _published_derivation("init_pid_ns", rec, lambda va: va)
        assert source.va is None
        assert rec.reads == set()


# --------------------------------------------------------------------------
# tripwire installation
# --------------------------------------------------------------------------
def _pipeline_synthesis() -> Any:
    """The name the synthesis stage calls, as currently bound (untyped: tests pass stubs)."""
    from pakunoda.pipeline_stages import synthesis_stage

    return vars(synthesis_stage)["synthesize_data_symbols"]


class TestTripwire:
    def test_watched_names_include_targets_and_alias_sources(self) -> None:
        arch = SimpleNamespace(
            required_symbol_aliases={
                "swapper_pg_dir": ("init_top_pgt", "init_level4_pgt"),
                "not_a_target": ("ignored_source",),
            }
        )
        watched = matrix.tripwire_watched_names(arch)
        assert watched >= SYNTHESIZABLE_SYMBOLS
        assert {"init_top_pgt", "init_level4_pgt"} <= watched
        assert "ignored_source" not in watched

    def test_watched_names_without_arch(self) -> None:
        assert matrix.tripwire_watched_names(None) == frozenset(COMPLETION_TARGETS)

    def test_wrapper_records_reads_through_the_pipeline_name(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from pakunoda.pipeline_stages import synthesis_stage

        seen: dict[str, Any] = {}

        def fake_synthesis(
            dump: Any,
            arch: Any,
            *rest: Any,
            symbols: Any = None,
            **kwargs: Any,
        ) -> dict[str, int]:
            seen["symbols"] = symbols
            name = "init_user_ns"
            symbols.get(name)
            symbols.get("_etext")
            return {}

        monkeypatch.setattr(synthesis_stage, "synthesize_data_symbols", fake_synthesis)
        reads = matrix.install_oracle_read_tripwire()
        _pipeline_synthesis()(None, None, None, 0, None, symbols={"init_user_ns": 5, "_etext": 6})
        assert isinstance(seen["symbols"], matrix.OracleReadRecorder)
        assert reads == {"init_user_ns"}

    def test_wrapper_binds_a_positional_arch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The arch is found by binding, so its alias sources are watched."""
        from pakunoda.arch.x86_64 import X86_64Arch
        from pakunoda.pipeline_stages import synthesis_stage

        def fake_synthesis(
            dump: Any,
            arch: Any,
            *rest: Any,
            symbols: Any = None,
            **kwargs: Any,
        ) -> dict[str, int]:
            symbols.get("init_top_pgt")
            return {}

        monkeypatch.setattr(synthesis_stage, "synthesize_data_symbols", fake_synthesis)
        reads = matrix.install_oracle_read_tripwire()
        _pipeline_synthesis()(None, X86_64Arch(), symbols={"init_top_pgt": 5})
        assert reads == {"init_top_pgt"}

    def test_wrapper_passes_none_through(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from pakunoda.pipeline_stages import synthesis_stage

        seen: dict[str, Any] = {}

        def fake_synthesis(*args: Any, symbols: Any = None, **kwargs: Any) -> dict[str, int]:
            seen["symbols"] = symbols
            return {}

        monkeypatch.setattr(synthesis_stage, "synthesize_data_symbols", fake_synthesis)
        reads = matrix.install_oracle_read_tripwire()
        _pipeline_synthesis()(None, None, symbols=None)
        assert seen["symbols"] is None
        assert reads == set()

    def test_wrapper_keeps_reads_when_synthesis_raises(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from pakunoda.pipeline_stages import synthesis_stage

        def failing(*args: Any, symbols: Any = None, **kwargs: Any) -> dict[str, int]:
            symbols["init_mm"]
            raise RuntimeError("boom")

        monkeypatch.setattr(synthesis_stage, "synthesize_data_symbols", failing)
        reads = matrix.install_oracle_read_tripwire()
        with pytest.raises(RuntimeError):
            _pipeline_synthesis()(None, None, symbols={"init_mm": 1})
        assert reads == {"init_mm"}


# --------------------------------------------------------------------------
# variable-key audit
# --------------------------------------------------------------------------
SOURCE = """
def outer(symbols, name):
    # symbols.get(commented) must not count
    a = symbols.get(name)
    b = symbols["init_mm"]
    symbols[name] = 1
    def inner():
        return symbols[name]
    return a, b
"""


@pytest.fixture(scope="class")
def live_reads() -> list[Any]:
    """`audit_variable_key_reads` over the real source, parsed once per class."""
    return matrix.audit_variable_key_reads()


class TestVariableKeyAudit:
    def test_finds_variable_key_reads_only(self) -> None:
        reads = matrix.variable_key_reads_in_source(SOURCE, "m.py")
        assert [(r.function, r.key) for r in reads] == [("outer", "name"), ("inner", "name")]
        assert reads[0].lineno == 4

    def test_allowlist_by_function_and_by_module(self) -> None:
        reads = matrix.variable_key_reads_in_source(SOURCE, "m.py")
        assert matrix.unreviewed_reads(reads, {("m.py", "outer"): "ok"}) == [reads[1]]
        assert matrix.unreviewed_reads(reads, {("m.py", matrix.ANY_FUNCTION): "ok"}) == []
        assert matrix.unreviewed_reads(reads, {}) == reads

    def test_stale_reviews_are_reported(self) -> None:
        reads = matrix.variable_key_reads_in_source(SOURCE, "m.py")
        reviewed = {("m.py", "outer"): "ok", ("gone.py", "f"): "old"}
        assert matrix.stale_reviews(reads, reviewed) == [("gone.py", "f")]

    def test_live_source_has_no_unreviewed_read(self, live_reads: list[Any]) -> None:
        reads = live_reads
        assert matrix.unreviewed_reads(reads, matrix.REVIEWED_VARIABLE_KEY_READS) == []

    def test_live_audit_sees_the_published_derivation_leak(
        self,
        live_reads: list[Any],
    ) -> None:
        """The read the literal-keyed audit missed must be visible to this one."""
        reads = live_reads
        assert any(
            r.module == "src/pakunoda/symbol_synthesis/namespaces.py"
            and r.function == "_published_derivation"
            for r in reads
        )

    def test_attribute_receiver_subscript_and_get_are_reads(self) -> None:
        source = (
            "def f(self, ctx, k):\n"
            "    a = self.symbols[k]\n"
            "    b = ctx.symbols.get(k)\n"
            "    return a, b\n"
        )
        reads = matrix.variable_key_reads_in_source(source, "m.py")
        assert [(r.lineno, r.function, r.key) for r in reads] == [(2, "f", "k"), (3, "f", "k")]

    def test_attribute_receiver_write_is_not_a_read(self) -> None:
        source = "def f(self, k, v):\n    self.symbols[k] = v\n    del self.symbols[k]\n"
        assert matrix.variable_key_reads_in_source(source, "m.py") == []

    def test_attribute_receiver_literal_key_is_not_reported(self) -> None:
        source = (
            "def f(self, store):\n"
            "    return self.symbols['init_mm'], store.symbols.get('init_mm')\n"
        )
        assert matrix.variable_key_reads_in_source(source, "m.py") == []

    def test_underscore_and_suffix_receivers_are_reads(self) -> None:
        source = (
            "def f(self, note_symbols, kallsyms_symbols, k):\n"
            "    a = self._symbols.get(k)\n"
            "    b = note_symbols[k]\n"
            "    c = kallsyms_symbols.get(k)\n"
            "    d = self.__symbols[k]\n"
            "    return a, b, c, d\n"
        )
        reads = matrix.variable_key_reads_in_source(source, "m.py")
        assert [r.lineno for r in reads] == [2, 3, 4, 5]

    def test_names_not_ending_in_symbols_are_not_receivers(self) -> None:
        source = (
            "def f(self, kallsyms, symbols_seen, k):\n"
            "    return kallsyms[k], symbols_seen.get(k), self.symbolsx[k]\n"
        )
        assert matrix.variable_key_reads_in_source(source, "m.py") == []

    def test_alias_of_a_receiver_is_a_receiver(self) -> None:
        source = (
            "def f(symbols, self, k):\n"
            "    table = symbols\n"
            "    other = self._symbols\n"
            "    again = table\n"
            "    return table[k], other.get(k), again[k]\n"
        )
        reads = matrix.variable_key_reads_in_source(source, "m.py")
        assert [(r.lineno, r.function, r.key) for r in reads] == [(5, "f", "k")] * 3

    def test_alias_reaches_a_nested_function(self) -> None:
        source = (
            "def f(symbols, k):\n"
            "    table = symbols\n"
            "    def g():\n"
            "        return table[k]\n"
            "    return g\n"
        )
        reads = matrix.variable_key_reads_in_source(source, "m.py")
        assert [(r.lineno, r.function) for r in reads] == [(4, "g")]

    def test_alias_does_not_leak_into_a_sibling_function(self) -> None:
        source = (
            "def f(symbols):\n"
            "    table = symbols\n"
            "    return table\n"
            "def g(table, k):\n"
            "    return table[k]\n"
        )
        assert matrix.variable_key_reads_in_source(source, "m.py") == []

    def test_alias_read_before_its_assignment_is_not_a_read(self) -> None:
        source = "def f(symbols, table, k):\n    a = table[k]\n    table = symbols\n    return a\n"
        assert matrix.variable_key_reads_in_source(source, "m.py") == []

    def test_alias_from_a_non_receiver_is_not_a_receiver(self) -> None:
        source = (
            "def f(symbols, other, k):\n"
            "    table = other\n"
            "    names = dict(symbols)\n"
            "    return table[k], names.get(k)\n"
        )
        assert matrix.variable_key_reads_in_source(source, "m.py") == []

    def test_rebinding_an_alias_to_a_non_receiver_ends_it(self) -> None:
        source = (
            "def f(symbols, other, k):\n"
            "    table = symbols\n"
            "    table = other\n"
            "    return table[k]\n"
        )
        assert matrix.variable_key_reads_in_source(source, "m.py") == []

    def test_writes_through_any_receiver_are_not_reads(self) -> None:
        source = (
            "def f(self, note_symbols, symbols, k, v):\n"
            "    table = symbols\n"
            "    self._symbols[k] = v\n"
            "    note_symbols[k] = v\n"
            "    table[k] = v\n"
            "    del table[k]\n"
        )
        assert matrix.variable_key_reads_in_source(source, "m.py") == []

    def test_fingerprint_handlers_are_not_targets(self) -> None:
        """Backs the allowlist reason for `recovery/fingerprints._expected_value`."""
        from pakunoda.recovery.fingerprints import ARRAY_SIGNATURES, TABLE_SIGNATURES

        names = {n for sig in TABLE_SIGNATURES for m in sig.members for n in m.symbols}
        names |= {n for sig in ARRAY_SIGNATURES for e in sig.entries for n in e.symbols}
        assert names
        assert not names & SYNTHESIZABLE_SYMBOLS


# --------------------------------------------------------------------------
# soundness of records, resume
# --------------------------------------------------------------------------
def _record(**overrides: Any) -> Any:
    fields: dict[str, Any] = {
        "dump_id": "d",
        "path": "/d.lime",
        "recovery_ran": True,
        "symbols": {"init_pid_ns": {"verdict": "true_positive", "kallsyms": 1, "recovered": 1}},
        "oracle_reads": [],
        "blinded": True,
        "blinded_names": ["init_pid_ns"],
    }
    fields.update(overrides)
    return matrix.DumpRecord(**fields)


class TestSoundness:
    def test_clean_record_is_sound(self) -> None:
        assert matrix.soundness_problems(_record()) == []

    def test_oracle_read_is_unsound(self) -> None:
        problems = matrix.soundness_problems(_record(oracle_reads=["init_pid_ns"]))
        assert any("oracle read" in p for p in problems)

    def test_unblinded_record_with_oracle_is_unsound(self) -> None:
        problems = matrix.soundness_problems(_record(blinded=False, blinded_names=[]))
        assert any("unblinded" in p for p in problems)

    def test_unknown_blinding_is_unsound(self) -> None:
        problems = matrix.soundness_problems(_record(blinded=None, oracle_reads=None))
        assert any("unblinded" in p for p in problems)
        assert any("tripwire" in p for p in problems)

    def test_oracle_name_missing_from_blinded_names_is_unsound(self) -> None:
        problems = matrix.soundness_problems(_record(blinded_names=[]))
        assert any("not withheld" in p for p in problems)

    def test_no_oracle_means_nothing_to_leak(self) -> None:
        record = _record(
            blinded=False, symbols={"init_pid_ns": {"verdict": "missed", "kallsyms": None}}
        )
        assert matrix.soundness_problems(record) == []

    def test_recovery_not_run_is_sound(self) -> None:
        record = _record(recovery_ran=False, blinded=None, oracle_reads=None)
        assert matrix.soundness_problems(record) == []

    def test_summarise_excludes_unsound_from_rates(self) -> None:
        sound = _record(dump_id="a")
        leaky = _record(
            dump_id="b",
            oracle_reads=["init_pid_ns"],
            symbols={"init_pid_ns": {"verdict": "false_positive", "kallsyms": 1}},
        )
        summary = matrix.summarise([sound, leaky])
        assert summary["dumps_unsound"] == 1
        assert "b" in summary["unsound"]
        assert summary["per_symbol"]["init_pid_ns"]["counts"] == {"true_positive": 1}


class TestResume:
    def test_pre_blinding_record_with_recovery_is_stale(self) -> None:
        assert matrix.is_stale_resume_record({"dump_id": "x", "recovery_ran": True})

    def test_record_without_recovery_is_not_stale(self) -> None:
        assert not matrix.is_stale_resume_record({"dump_id": "x", "recovery_ran": False})

    def test_record_with_one_field_only_is_stale(self) -> None:
        assert matrix.is_stale_resume_record(
            {"dump_id": "x", "recovery_ran": True, "blinded": True}
        )

    def test_current_record_is_reusable(self) -> None:
        assert not matrix.is_stale_resume_record(
            {"dump_id": "x", "recovery_ran": True, "blinded": True, "oracle_reads": []}
        )

    def test_partition_drops_stale_records(self) -> None:
        stored: list[Mapping[str, Any]] = [
            {"dump_id": "old", "recovery_ran": True},
            {"dump_id": "new", "recovery_ran": True, "blinded": True, "oracle_reads": []},
            {"dump_id": "absent", "recovery_ran": False},
        ]
        reusable, stale = matrix.partition_resume_records(stored)
        assert set(reusable) == {"new", "absent"}
        assert stale == ["old"]


class TestReadRecord:
    def test_records_the_line_function_and_key(self) -> None:
        import ast

        source = "def f(symbols, name):\n    return symbols.get(name)\n"
        call = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call))
        record = matrix._read_record(source.splitlines(), "m.py", call, "f", call.args[0])
        assert (record.module, record.lineno, record.function, record.key) == (
            "m.py",
            2,
            "f",
            "name",
        )
        assert record.text == "return symbols.get(name)"

    def test_a_node_without_a_line_gets_empty_text(self) -> None:
        import ast

        record = matrix._read_record([], "m.py", ast.Name(id="k"), "f", ast.Name(id="k"))
        assert (record.lineno, record.text) == (0, "")
