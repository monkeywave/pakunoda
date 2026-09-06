"""Tests for PakunodaConfig."""

from __future__ import annotations

import pytest

from pakunoda.config import PakunodaConfig


class TestPakunodaConfig:
    def test_defaults(self) -> None:
        config = PakunodaConfig()
        assert config.arch == "auto"
        # None, not a number: the timeout is off unless --timeout asks for one.
        # The field carried 300.0 while nothing read it, which is below two
        # known-good runtimes (centos-7 400.5 s, ubuntu-18.04 212.7 s), so the
        # first run to honour it would have failed the corpus.
        assert config.scan_timeout_seconds is None
        assert config.max_btf_size_bytes == 33_554_432
        assert config.kallsyms_num_syms_min == 1_000
        assert config.kallsyms_num_syms_max == 1_000_000
        assert config.token_max_length == 12
        assert config.output_compress is False

    def test_frozen(self) -> None:
        config = PakunodaConfig()
        with pytest.raises(AttributeError):
            config.arch = "x86_64"  # type: ignore[misc]

    def test_custom_values(self) -> None:
        config = PakunodaConfig(
            arch="x86_64",
            scan_timeout_seconds=60.0,
            max_btf_size_bytes=16_777_216,
        )
        assert config.arch == "x86_64"
        assert config.scan_timeout_seconds == 60.0
        assert config.max_btf_size_bytes == 16_777_216
