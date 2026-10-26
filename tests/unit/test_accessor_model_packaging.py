"""Packaging guards for the bundled accessor model.

`recovery/accessor_model.load_accessor_model` degrades quietly: a missing or
damaged ``src/pakunoda/vendor/accessor_model.json.gz`` costs a run its code
leg and logs one warning. That is right at run time and wrong in a test, so
this module opens the shipped bytes and checks them the way
`test_donor_index_packaging.py` checks the donor index.

Hatchling omits VCS-ignored files from the wheel, so the file must not be
matched by ``.gitignore``. Whether it is *tracked* is the owner's commit to
make and is deliberately not asserted here.
"""

from __future__ import annotations

import gzip
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from pakunoda.recovery.accessor_model import (
    BUNDLED_MODEL_PATH,
    MODEL_SCHEMA_VERSION,
    model_from_document,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MODEL_FILE = REPO_ROOT / "src" / "pakunoda" / "vendor" / "accessor_model.json.gz"
SIZE_LIMIT = 200 * 1024
LABEL_KINDS = {"load", "store", "address_of"}


@pytest.fixture(scope="module")
def document() -> dict[str, Any]:
    with gzip.open(MODEL_FILE, "rt", encoding="utf-8") as handle:
        loaded: dict[str, Any] = json.load(handle)
    return loaded


def test_bundled_model_exists_where_the_loader_looks() -> None:
    assert MODEL_FILE.is_file()
    assert MODEL_FILE.resolve() == BUNDLED_MODEL_PATH


def test_bundled_model_is_not_git_ignored() -> None:
    result = subprocess.run(
        ["git", "check-ignore", "-q", str(MODEL_FILE)],
        cwd=REPO_ROOT,
        check=False,
    )
    assert result.returncode == 1, "accessor_model.json.gz is ignored and would leave the wheel"


def test_bundled_model_is_small() -> None:
    assert MODEL_FILE.stat().st_size < SIZE_LIMIT


def test_bundled_model_has_the_current_schema(document: dict[str, Any]) -> None:
    assert document["schema_version"] == MODEL_SCHEMA_VERSION == 1


def test_bundled_model_covers_both_arches(document: dict[str, Any]) -> None:
    model = model_from_document(document)
    assert model.has_arch("x86_64")
    assert model.has_arch("aarch64")


def test_every_label_kind_is_in_the_model_vocabulary(document: dict[str, Any]) -> None:
    kinds = {
        label["kind"]
        for functions in document["functions"].values()
        for function in functions.values()
        for variant in function["variants"]
        for label in variant["labels"]
    }
    assert kinds
    assert kinds <= LABEL_KINDS
