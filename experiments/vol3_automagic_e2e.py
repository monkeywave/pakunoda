#!/usr/bin/env python3
"""End-to-end acceptance harness for ``PakunodaAutomagic``.

Drives a *real* Volatility 3 run over a *real* memory dump with pakunoda's
automagic registered, and reports -- unambiguously -- whether the automagic
fired, whether it reached extraction, whether the profile it produced was
injected, and whether a plugin then listed processes.

The point of the harness is that "it printed no processes" has at least four
distinct causes, and the existing tooling cannot tell them apart::

    automagic_never_invoked     Volatility never called __call__ at all
    invoked_but_declined        __call__ ran and contributed nothing
    injected_but_plugin_failed  a profile was injected, the plugin still failed
    worked                      rows came out

Every run also emits a ``decline_stage`` naming *where* a decline happened, so
"declined at the requirement-type guard" is never confused with "declined
because the profile was unloadable".

Isolation
---------
Volatility keys its symbol cache off ``constants.CACHE_PATH``, which is
computed **at import time** from ``$XDG_CACHE_HOME`` or ``$HOME``, and the
module body calls ``os.makedirs`` on it. So the environment is rewritten before
volatility3 is imported at all -- every volatility3 and
``pakunoda.volatility3`` import in this file is deferred into a function for
that reason, and ``_isolate_environment`` asserts the module is not already
loaded. Pointing the cache at a scratch directory is what makes the test mean
anything: the stock ``LinuxSymbolFinder`` runs at priority 40, ahead of
pakunoda's 41, and with the user's populated cache visible it would satisfy the
symbol requirement itself and pakunoda would correctly decline. The real cache
is manifest-hashed before and after and the comparison is reported.

Usage::

    ./env/bin/python experiments/vol3_automagic_e2e.py
    ./env/bin/python experiments/vol3_automagic_e2e.py --dump path/to/x.lime
    ./env/bin/python experiments/vol3_automagic_e2e.py --json-out /tmp/r.json
    ./env/bin/python experiments/vol3_automagic_e2e.py --control

``--control`` stages a known-good pre-built ISF into the isolated symbol
directory. Pakunoda is still registered and still invoked, but the stock finder
satisfies the requirement ahead of it, so it declines -- correctly. The point of
the arm is the row count: it proves the harness can get rows out of this dump,
so ``0 rows`` from the pakunoda arm is attributable to pakunoda rather than to
the harness. The two arms differ in exactly one thing, the presence of that ISF,
which makes them a usable A/B on anything upstream of pakunoda as well.

Note that a successful extraction takes roughly a minute on a 4 GB dump.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any

# Allow running as a standalone script from anywhere in the tree.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _shared import REPO_ROOT, utc_timestamp  # noqa: E402

#: Default dump. 4 GB, BTF present, and pakunoda is measured to produce a fully
#: loadable profile from it -- so if the automagic works at all, ``pslist``
#: should genuinely list processes here.
DEFAULT_DUMP = (
    REPO_ROOT / "experiments" / "dumps" / "acquired"
    / "fedora-41_6.11.4-301.fc41.x86_64.lime"
)

#: Pre-built ISF for ``DEFAULT_DUMP``, staged by ``--control``.
DEFAULT_CONTROL_ISF = DEFAULT_DUMP.with_suffix(".isf.json")

#: The module under test. Hashed at start and at end, because a concurrent
#: editor rewriting it mid-run would silently change what was measured.
AUTOMAGIC_SOURCE = REPO_ROOT / "src" / "pakunoda" / "volatility3" / "automagic.py"

DEFAULT_PLUGIN = "linux.pslist.PsList"

#: Rows kept verbatim in the report. The count is always exact; this only caps
#: the sample carried in the JSON.
MAX_SAMPLE_ROWS = 12

#: Cap on captured log records, so a verbose pipeline run cannot produce a
#: report nobody can read. WARNING and above are never dropped.
MAX_LOG_RECORDS = 4000


# ---------------------------------------------------------------------------
# Outcomes
# ---------------------------------------------------------------------------

#: The four outcomes the harness exists to separate, plus two that mean the
#: measurement itself did not happen and must never be read as a verdict on the
#: automagic.
OUTCOME_NEVER_INVOKED = "automagic_never_invoked"
OUTCOME_DECLINED = "invoked_but_declined"
OUTCOME_PLUGIN_FAILED = "injected_but_plugin_failed"
OUTCOME_WORKED = "worked"
OUTCOME_NOT_REGISTERED = "automagic_not_registered"
OUTCOME_HARNESS_ERROR = "harness_error"


class RegistrationError(RuntimeError):
    """Importing the adapter did not put the class where Volatility looks."""


#: What each decline stage means for whoever reads the report. Only stages
#: whose meaning is non-obvious from the name are listed.
DECLINE_NOTES = {
    "requirement_already_satisfied": (
        "Correct behaviour: something ahead of pakunoda (LinuxSymbolFinder at "
        "priority 40) supplied a profile, so there was nothing to contribute."
    ),
    "no_constructed_layer_for_symbol_requirement": (
        "The symbol table requirement is unsatisfied but its sibling "
        "TranslationLayerRequirement has no constructed layer, so no automagic "
        "at this position can pair a dump with the gap. LayerStacker runs at "
        "priority 10 and LinuxIntelStacker needs an ISF to build the Intel "
        "layer, so on an unknown kernel the layer never exists by the time "
        "pakunoda (41) is asked. This is a precondition failure ahead of "
        "pakunoda, not a decision inside it."
    ),
    "declined_despite_actionable_gap": (
        "A dump-backed, unsatisfied symbol requirement was available and the "
        "automagic still returned without extracting -- a defect in __call__."
    ),
    "unloadable_profile_refused": (
        "Deliberate: the adapter refuses to write a profile Volatility cannot "
        "load into Volatility's own symbol store."
    ),
}


# ---------------------------------------------------------------------------
# Isolation
# ---------------------------------------------------------------------------

def _real_cache_path() -> Path:
    """Volatility's cache directory for the *real* user, before isolation.

    Duplicates ``constants.CACHE_PATH``'s formula rather than reading it,
    because reading it would require importing volatility3, and importing
    volatility3 is precisely what must not happen until after the environment
    has been rewritten.
    """
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else Path(os.path.expanduser("~")) / ".cache"
    return base / "volatility3"


def _isolate_environment(scratch: Path) -> dict[str, str]:
    """Point every cache-bearing variable at *scratch*, before volatility3 loads."""
    if "volatility3" in sys.modules:
        raise RuntimeError(
            "volatility3 was imported before isolation; constants.CACHE_PATH is "
            "computed at import time and would still name the real cache"
        )
    home = scratch / "home"
    (home / ".cache").mkdir(parents=True, exist_ok=True)
    overrides = {
        "HOME": str(home),
        "XDG_CACHE_HOME": str(home / ".cache"),
        # Read by APPDATA-based CACHE_PATH on win32; harmless elsewhere and
        # keeps the harness honest if it is ever run there.
        "APPDATA": str(home / "AppData"),
    }
    os.environ.update(overrides)
    return overrides


def _dir_manifest(root: Path) -> dict[str, Any]:
    """Size and mtime of every entry under *root*, for before/after comparison."""
    if not root.exists():
        return {"exists": False, "entries": {}}
    entries: dict[str, Any] = {}
    for path in sorted(root.rglob("*")):
        stat = path.lstat()
        entries[str(path.relative_to(root))] = {
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
        }
    return {"exists": True, "entries": entries}


def _manifest_diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """What changed between two manifests, as added/removed/modified names."""
    old, new = before["entries"], after["entries"]
    return {
        "existence_changed": before["exists"] != after["exists"],
        "added": sorted(set(new) - set(old)),
        "removed": sorted(set(old) - set(new)),
        "modified": sorted(k for k in set(old) & set(new) if old[k] != new[k]),
    }


# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------

def _sha256(path: Path) -> str | None:
    if not path.exists():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git(*args: str) -> str:
    """Read-only git, or an explanatory string. Never mutates repository state."""
    try:
        return subprocess.run(
            ["git", *args], cwd=REPO_ROOT, capture_output=True, text=True,
            timeout=30, check=False,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover
        return f"<git unavailable: {exc}>"


def _code_state() -> dict[str, Any]:
    """Exactly which state of the code this run measured."""
    return {
        "head": _git("rev-parse", "HEAD"),
        "automagic_sha256": _sha256(AUTOMAGIC_SOURCE),
        "automagic_diff_stat": _git("diff", "--stat", "--", str(AUTOMAGIC_SOURCE)),
        "worktree_dirty": bool(_git("status", "--porcelain")),
    }


# ---------------------------------------------------------------------------
# Log capture
# ---------------------------------------------------------------------------

class LogCollector(logging.Handler):
    """Collects records so the automagic's *swallowed* exceptions are visible.

    ``PakunodaAutomagic.__call__`` wraps its whole body in a bare ``except``
    that reports through ``logger.exception``. Those failures therefore never
    reach Volatility's own exception list, and the only place they exist is
    here.
    """

    def __init__(self) -> None:
        super().__init__(level=logging.NOTSET)
        self.records: list[dict[str, Any]] = []
        self.dropped = 0

    def emit(self, record: logging.LogRecord) -> None:
        if len(self.records) >= MAX_LOG_RECORDS and record.levelno < logging.WARNING:
            self.dropped += 1
            return
        entry: dict[str, Any] = {
            "logger": record.name,
            "level": record.levelname,
            "message": record.getMessage(),
        }
        if record.exc_info:
            entry["traceback"] = "".join(traceback.format_exception(*record.exc_info))
        self.records.append(entry)

    def matching(self, *, logger_prefix: str = "", min_level: str = "") -> list[dict[str, Any]]:
        threshold = logging.getLevelName(min_level) if min_level else 0
        threshold = threshold if isinstance(threshold, int) else 0
        return [
            r for r in self.records
            if r["logger"].startswith(logger_prefix)
            and logging.getLevelName(r["level"]) >= threshold
        ]


# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------

class AutomagicProbe:
    """Records what the automagic did, without editing it.

    Wrappers are installed on the live classes for the duration of this
    process only. They are deliberately signature-agnostic (``*args``) so that
    a concurrent rewrite of ``automagic.py`` cannot break the harness, and
    every wrap is conditional on the attribute existing, so a renamed helper
    degrades to "not observed" rather than to a crash.

    The authoritative evidence for *injection* is not these probes but the
    state of ``context.config`` and ``context.symbol_space`` afterwards; the
    probes are corroborating detail.
    """

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.try_extract_calls = 0
        self.cache_isf_calls: list[str] = []
        self.inject_calls = 0
        self.pipeline_runs: list[dict[str, Any]] = []
        self._undo: list[tuple[Any, str, Any]] = []

    # -- installation ------------------------------------------------------

    def install(self, automagic_cls: Any, requirements_mod: Any, pipeline_cls: Any) -> None:
        self._wrap_call(automagic_cls, requirements_mod)
        self._wrap_counter(automagic_cls, "_try_extract", "try_extract_calls")
        self._wrap_cache_isf(automagic_cls)
        self._wrap_counter(automagic_cls, "_inject_symbol_table", "inject_calls")
        self._wrap_pipeline_run(pipeline_cls)

    def uninstall(self) -> None:
        for owner, name, original in reversed(self._undo):
            setattr(owner, name, original)
        self._undo.clear()

    def _replace(self, owner: Any, name: str, new: Any) -> bool:
        original = owner.__dict__.get(name)
        if original is None:
            return False
        self._undo.append((owner, name, original))
        setattr(owner, name, new)
        return True

    # -- individual wrappers ----------------------------------------------

    def _wrap_call(self, cls: Any, requirements_mod: Any) -> None:
        original = cls.__call__

        def traced(inner_self: Any, context: Any, config_path: str,
                   requirement: Any, progress_callback: Any = None) -> Any:
            record = self._describe_invocation(
                inner_self, context, config_path, requirement, requirements_mod,
            )
            self.calls.append(record)
            # An automagic contributes solely by side effect on
            # context.config, and the stock LinuxSymbolFinder at priority 40
            # writes the same keys. Only the delta across *this* call
            # attributes a contribution to pakunoda -- without it the control
            # arm, where the stock finder does all the work, would read as a
            # pakunoda success.
            before = _config_snapshot(context)
            started = time.perf_counter()
            try:
                returned = original(
                    inner_self, context, config_path, requirement, progress_callback,
                )
                record["returned"] = repr(returned)
                return returned
            except BaseException as exc:  # noqa: BLE001 -- recorded, then re-raised
                record["raised"] = traceback.format_exc()
                record["raised_type"] = type(exc).__name__
                raise
            finally:
                record["seconds"] = round(time.perf_counter() - started, 3)
                after = _config_snapshot(context)
                record["config_delta"] = {
                    key: value for key, value in after.items()
                    if before.get(key) != value
                }

        self._replace(cls, "__call__", traced)

    def _describe_invocation(self, inner_self: Any, context: Any, config_path: str,
                             requirement: Any, requirements_mod: Any) -> dict[str, Any]:
        """What the automagic was handed, and what a correct reading of it finds.

        ``unsatisfied_symbol_requirements`` is computed here by the harness,
        with the argument order the framework actually declares. It is the
        control for the guard under test: a non-empty list proves the stock
        ``LinuxSymbolFinder`` (priority 40) already ran and found nothing, so
        the requirement pakunoda is supposed to satisfy is genuinely open at
        the moment pakunoda is asked.
        """
        record: dict[str, Any] = {
            "config_path": config_path,
            "requirement_type": type(requirement).__name__,
            "requirement_name": getattr(requirement, "name", None),
            # False for every real Volatility run -- the root is a
            # MultiRequirement. Recorded because an implementation that guards
            # on it can never proceed, and that is worth seeing in the report
            # rather than deducing.
            "requirement_is_symbol_table": isinstance(
                requirement, requirements_mod.SymbolTableRequirement,
            ),
        }
        try:
            found = inner_self.find_requirements(
                context, config_path, requirement,
                (requirements_mod.SymbolTableRequirement,),
            )
            record["unsatisfied_symbol_requirements"] = [path for path, _ in found]
        except Exception as exc:  # noqa: BLE001 -- diagnostic only
            record["unsatisfied_symbol_requirements_error"] = repr(exc)
        try:
            record["available_work"] = _probe_symbol_gaps(
                inner_self, context, config_path, requirement, requirements_mod,
            )
        except Exception:  # noqa: BLE001 -- diagnostic only
            record["available_work_error"] = traceback.format_exc()
        return record

    def _wrap_counter(self, cls: Any, name: str, counter: str) -> None:
        original = cls.__dict__.get(name)
        if original is None:
            return
        raw = original.__func__ if isinstance(original, staticmethod) else original

        def traced(*args: Any, **kwargs: Any) -> Any:
            setattr(self, counter, getattr(self, counter) + 1)
            return raw(*args, **kwargs)

        self._replace(cls, name, staticmethod(traced)
                      if isinstance(original, staticmethod) else traced)

    def _wrap_cache_isf(self, cls: Any) -> None:
        original = cls.__dict__.get("_cache_isf")
        if original is None:
            return
        raw = original.__func__ if isinstance(original, staticmethod) else original

        def traced(*args: Any, **kwargs: Any) -> Any:
            path = raw(*args, **kwargs)
            self.cache_isf_calls.append(str(path))
            return path

        self._replace(cls, "_cache_isf", staticmethod(traced)
                      if isinstance(original, staticmethod) else traced)

    def _wrap_pipeline_run(self, pipeline_cls: Any) -> None:
        """Observe extraction at the pipeline, not at the automagic's helper.

        ``_try_extract`` imports ``Pipeline`` at call time, so patching the
        class here is seen by it. Watching the pipeline directly answers "did
        it reach extraction / was a profile produced / was it loadable"
        independently of what the adapter's private helpers are called.
        """
        original = pipeline_cls.__dict__.get("run")
        if original is None:
            return

        def traced(inner_self: Any, dump_path: Any, *args: Any, **kwargs: Any) -> Any:
            entry: dict[str, Any] = {"dump_path": str(dump_path)}
            self.pipeline_runs.append(entry)
            started = time.perf_counter()
            try:
                result = original(inner_self, dump_path, *args, **kwargs)
            except BaseException as exc:  # noqa: BLE001 -- recorded, then re-raised
                entry["raised"] = traceback.format_exc()
                entry["raised_type"] = type(exc).__name__
                raise
            finally:
                entry["seconds"] = round(time.perf_counter() - started, 3)
            entry.update(_summarize_pipeline_result(result))
            return result

        self._replace(pipeline_cls, "run", traced)


def _config_snapshot(context: Any) -> dict[str, Any]:
    """Every key/value currently in ``context.config``, flattened."""
    return {key: context.config[key] for key in context.config}


def _is_symbol_table_key(key: str, value: Any) -> bool:
    """True for the two config keys that constitute contributing a profile."""
    return key.endswith(".isf_url") or (
        key.endswith(".class") and "IntermedSymbols" in str(value)
    )


def _backing_file(context: Any, layer_name: str, seen: set[str] | None = None) -> str | None:
    """Depth-first search of a layer stack for the file behind it.

    ``location`` lives only on ``physical.FileLayer``, and a LiME dump stacks
    as Intel -> LimeLayer -> FileLayer, so a single hop finds nothing. This is
    the harness's own reading of what file is reachable from a layer, kept
    independent of the adapter's implementation so the two can disagree.
    """
    seen = set() if seen is None else seen
    if layer_name in seen:
        return None
    seen.add(layer_name)
    layer = context.layers.get(layer_name)
    if layer is None:
        return None
    location = getattr(layer, "location", None)
    if location is not None:
        return str(location)
    for dependency in getattr(layer, "dependencies", []):
        found = _backing_file(context, dependency, seen)
        if found is not None:
            return found
    return None


def _probe_symbol_gaps(inner_self: Any, context: Any, config_path: str,
                       requirement: Any, requirements_mod: Any) -> dict[str, Any]:
    """What a *correct* reading of the requirement tree has to work with.

    Independently reimplements the pairing rule Volatility's own
    ``SymbolFinder`` uses -- a ``ModuleRequirement`` hangs a
    ``TranslationLayerRequirement`` and a ``SymbolTableRequirement`` off the
    same parent -- so the report can say whether the automagic declined because
    there was nothing to do or in spite of there being something to do. Those
    are the same ``[]`` from the outside and must never be reported alike.
    """
    from volatility3.framework import interfaces

    found = inner_self.find_requirements(
        context, config_path, requirement,
        (requirements_mod.TranslationLayerRequirement,
         requirements_mod.SymbolTableRequirement),
        shortcut=False,
    )
    gaps = []
    for sub_path, sub_requirement in found:
        if not isinstance(sub_requirement, requirements_mod.SymbolTableRequirement):
            continue
        parent = interfaces.configuration.parent_path(sub_path)
        sibling = next(
            (
                path for path, req in found
                if isinstance(req, requirements_mod.TranslationLayerRequirement)
                and interfaces.configuration.parent_path(path) == parent
            ),
            None,
        )
        layer_name = context.config.get(sibling, None) if sibling else None
        constructed = isinstance(layer_name, str) and layer_name in context.layers
        gaps.append({
            "sub_path": sub_path,
            "parent_path": parent,
            "unsatisfied": bool(sub_requirement.unsatisfied(context, parent)),
            "sibling_layer_requirement": sibling,
            "layer_config_value": layer_name,
            "layer_constructed": constructed,
            "backing_file": _backing_file(context, layer_name) if constructed else None,
        })
    return {
        "requirements_found": [(path, type(req).__name__) for path, req in found],
        "symbol_gaps": gaps,
        "actionable_gaps": [
            g["parent_path"] for g in gaps
            if g["unsatisfied"] and g["backing_file"]
        ],
    }


def _summarize_pipeline_result(result: Any) -> dict[str, Any]:
    """The parts of a ``PipelineResult`` that decide whether it may be injected."""
    isf = getattr(result, "isf_json", None)
    loadability = getattr(result, "loadability", None)
    arch = getattr(result, "architecture", None)
    summary: dict[str, Any] = {
        "success": bool(getattr(result, "success", False)),
        "profile_produced": isf is not None,
        "kernel_version": getattr(result, "kernel_version", None),
        "architecture": getattr(arch, "name", None),
        "errors": [str(e) for e in getattr(result, "errors", []) or []][:20],
        "warnings": [str(w) for w in getattr(result, "warnings", []) or []][:20],
    }
    if isinstance(isf, dict):
        summary["isf_type_count"] = len(isf.get("user_types", {}))
        summary["isf_symbol_count"] = len(isf.get("symbols", {}))
    if loadability is None:
        summary["loadability"] = None
    else:
        summary["loadability"] = {
            "loadable": bool(getattr(loadability, "loadable", False)),
            "reason": getattr(loadability, "reason", None),
            "broken_gates": list(getattr(loadability, "broken_gates", []) or []),
        }
    return summary


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def verify_registration() -> dict[str, Any]:
    """Test, rather than assume, that importing the module registers the class.

    The claim is that Volatility discovers automagics purely through
    ``framework.class_subclasses(AutomagicInterface)``, so an import suffices.
    The check is a before/after around the import: the class must be absent
    from the subclass walk beforehand and present afterwards. That is stronger
    than checking presence alone, which any pre-import would also satisfy.
    """
    from volatility3 import framework
    from volatility3.framework import interfaces

    def registered() -> list[str]:
        return sorted(
            cls.__name__
            for cls in framework.class_subclasses(interfaces.automagic.AutomagicInterface)
        )

    before = registered()
    import pakunoda.volatility3.automagic as pak_automagic  # noqa: PLC0415
    after = registered()

    return {
        "module_has_volatility": getattr(pak_automagic, "HAS_VOLATILITY", None),
        "class_present_before_import": "PakunodaAutomagic" in before,
        "class_present_after_import": "PakunodaAutomagic" in after,
        "newly_registered": sorted(set(after) - set(before)),
        "priority": getattr(pak_automagic.PakunodaAutomagic, "priority", None),
        "exclusion_list": list(
            getattr(pak_automagic.PakunodaAutomagic, "exclusion_list", []),
        ),
    }


def describe_automagic_order(automagics: list[Any]) -> list[dict[str, Any]]:
    """The runnable automagics in the order Volatility will call them."""
    return [
        {"name": type(a).__name__, "priority": getattr(a, "priority", None)}
        for a in automagics
    ]


# ---------------------------------------------------------------------------
# Volatility run
# ---------------------------------------------------------------------------

def _build_context(dump_path: Path, plugin_name: str,
                   symbol_dirs: list[Path]) -> tuple[Any, Any, list[Any]]:
    """A context, plugin class and automagic list, as ``vol.py`` would build them."""
    import volatility3.plugins
    from volatility3 import framework
    from volatility3.framework import automagic, constants, contexts
    from volatility3.framework.configuration import requirements

    framework.require_interface_version(2, 0, 0)
    if symbol_dirs:
        constants.SYMBOL_BASEPATHS[:0] = [str(p) for p in symbol_dirs]

    failures = framework.import_files(volatility3.plugins, True)
    if failures:
        logging.getLogger(__name__).warning("plugin import failures: %s", failures)

    context = contexts.Context()
    plugin_cls = framework.list_plugins()[plugin_name]

    context.config["automagic.LayerStacker.single_location"] = (
        requirements.URIRequirement.location_from_file(str(dump_path))
    )
    automagics = automagic.choose_automagic(automagic.available(context), plugin_cls)
    from volatility3.framework.automagic import stacker

    if context.config.get("automagic.LayerStacker.stackers", None) is None:
        context.config["automagic.LayerStacker.stackers"] = stacker.choose_os_stackers(
            plugin_cls,
        )
    return context, plugin_cls, automagics


def _inspect_injection(context: Any, scratch: Path) -> dict[str, Any]:
    """Whether a symbol table was configured and built, read off the context.

    Independent of the automagic's internals: an automagic contributes solely
    by side effect on ``context.config``, so the side effect is what gets
    looked for.
    """
    config = _config_snapshot(context)
    isf_urls = {k: v for k, v in config.items() if k.endswith(".isf_url")}
    classes = {
        k: v for k, v in config.items()
        if k.endswith(".class") and "IntermedSymbols" in str(v)
    }
    return {
        "isf_url_keys": isf_urls,
        "symbol_class_keys": classes,
        "isf_url_inside_scratch": any(
            str(scratch) in str(v) for v in isf_urls.values()
        ),
        "symbol_tables_built": sorted(context.symbol_space),
    }


def _pakunoda_contributed(probe: AutomagicProbe) -> dict[str, Any]:
    """The symbol-table config keys written *during* a PakunodaAutomagic call."""
    written = {
        key: value
        for call in probe.calls
        for key, value in call.get("config_delta", {}).items()
        if _is_symbol_table_key(key, value)
    }
    return {"injected": bool(written), "keys": written}


def _run_plugin(context: Any, plugin_cls: Any, row_limit: int) -> dict[str, Any]:
    """Construct and run the plugin, counting rows. Never raises."""
    from volatility3.framework import exceptions
    from volatility3.framework import plugins as vol_plugins

    stage: dict[str, Any] = {"constructed": False, "ran": False, "row_count": 0,
                             "sample_rows": [], "columns": []}
    try:
        # Automagic has already been run (and observed) by the caller, so an
        # empty list here keeps ``construct_plugin`` from running it twice.
        constructed = vol_plugins.construct_plugin(
            context, [], plugin_cls, "plugins", None, None,
        )
        stage["constructed"] = True
    except exceptions.UnsatisfiedException as exc:
        stage["error_type"] = "UnsatisfiedException"
        stage["unsatisfied"] = sorted(exc.unsatisfied)
        return stage
    except BaseException as exc:  # noqa: BLE001 -- the harness must not die here
        stage["error_type"] = type(exc).__name__
        stage["traceback"] = traceback.format_exc()
        return stage

    try:
        grid = constructed.run()
        stage["columns"] = [c.name for c in grid.columns]
        counter = [0]

        def visit(node: Any, accumulator: list[int]) -> list[int]:
            accumulator[0] += 1
            if len(stage["sample_rows"]) < row_limit:
                stage["sample_rows"].append([str(v) for v in node.values])
            return accumulator

        populate_error = grid.populate(visit, counter, fail_on_errors=False)
        stage["ran"] = True
        stage["row_count"] = counter[0]
        if populate_error is not None:
            stage["populate_error"] = repr(populate_error)
    except BaseException as exc:  # noqa: BLE001 -- the harness must not die here
        stage["error_type"] = type(exc).__name__
        stage["traceback"] = traceback.format_exc()
    return stage


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

def classify(probe: AutomagicProbe, contribution: dict[str, Any],
             plugin_stage: dict[str, Any], collector: LogCollector) -> dict[str, Any]:
    """Reduce the observations to one of the four outcomes, plus a reason.

    The verdict is always about *pakunoda*, never about the run. A control run
    where the stock finder supplies the profile and the plugin lists 137
    processes is still ``invoked_but_declined`` here, because pakunoda declined
    -- correctly. ``plugin_stage.row_count`` reports the run.
    """
    if not probe.calls:
        return {
            "outcome": OUTCOME_NEVER_INVOKED,
            "decline_stage": None,
            "detail": "Volatility never called PakunodaAutomagic.__call__",
        }

    if not contribution["injected"]:
        stage = _decline_stage(probe, collector)
        return {
            "outcome": OUTCOME_DECLINED,
            "decline_stage": stage,
            "detail": "__call__ ran but wrote no symbol-table config key",
            "note": DECLINE_NOTES.get(stage),
        }
    if plugin_stage.get("ran") and plugin_stage.get("row_count", 0) > 0:
        return {
            "outcome": OUTCOME_WORKED,
            "decline_stage": None,
            "detail": f"{plugin_stage['row_count']} rows",
        }
    return {
        "outcome": OUTCOME_PLUGIN_FAILED,
        "decline_stage": None,
        "detail": plugin_stage.get("error_type")
        or plugin_stage.get("populate_error")
        or "plugin produced zero rows",
    }


def _decline_stage(probe: AutomagicProbe, collector: LogCollector) -> str:
    """Where the contribution was withheld, from evidence rather than guesswork.

    The pre-extraction half is decided by the harness's own reading of the
    requirement tree (``available_work``), never by inspecting the adapter's
    source. That matters because "declined because there was nothing to do"
    and "declined although a dump-backed, unsatisfied symbol requirement was
    sitting right there" are the same empty return from the outside, and only
    the second is a defect.
    """
    first = probe.calls[0]
    work = first.get("available_work", {})
    if not first.get("unsatisfied_symbol_requirements"):
        return "requirement_already_satisfied"
    if not probe.pipeline_runs:
        if collector.matching(logger_prefix="pakunoda.volatility3", min_level="ERROR"):
            return "exception_before_extraction"
        gaps = work.get("symbol_gaps", [])
        if not gaps:
            return "no_symbol_requirement_found"
        if not any(g["layer_constructed"] for g in gaps):
            return "no_constructed_layer_for_symbol_requirement"
        if not work.get("actionable_gaps"):
            return "no_scannable_dump_path"
        return "declined_despite_actionable_gap"

    run = probe.pipeline_runs[-1]
    if "raised" in run:
        return "extraction_raised"
    if not run.get("success") or not run.get("profile_produced"):
        return "extraction_failed"
    loadability = run.get("loadability")
    if loadability is not None and not loadability["loadable"]:
        return "unloadable_profile_refused"
    return "injection_did_not_take_effect"


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def _stage_control_isf(control_isf: Path, symbols_dir: Path) -> dict[str, Any]:
    """Copy a known-good ISF where the stock finder will index it."""
    symbols_dir.mkdir(parents=True, exist_ok=True)
    destination = symbols_dir / control_isf.name
    shutil.copy2(control_isf, destination)
    return {"source": str(control_isf), "staged_at": str(destination)}


def run_experiment(args: argparse.Namespace, scratch: Path) -> dict[str, Any]:
    """One full Volatility run, fully observed."""
    report: dict[str, Any] = {
        "timestamp": utc_timestamp(),
        "dump": str(args.dump),
        "plugin": args.plugin,
        "scratch": str(scratch),
        "arm": "control" if args.control else "pakunoda",
        "code_state_before": _code_state(),
    }

    symbols_dir = scratch / "home" / ".cache" / "volatility3" / "symbols"
    symbols_dir.mkdir(parents=True, exist_ok=True)
    if args.control:
        report["control"] = _stage_control_isf(args.control_isf, symbols_dir)

    collector = LogCollector()
    root = logging.getLogger()
    root.addHandler(collector)
    previous_level = root.level
    root.setLevel(getattr(logging, args.log_level))

    probe = AutomagicProbe()
    try:
        report["registration"] = verify_registration()
        if not report["registration"]["class_present_after_import"]:
            raise RegistrationError(
                "PakunodaAutomagic is not in class_subclasses() after import",
            )

        from volatility3.framework import automagic as vol_automagic
        from volatility3.framework import constants
        from volatility3.framework.configuration import requirements

        from pakunoda.pipeline import Pipeline
        from pakunoda.volatility3.automagic import PakunodaAutomagic

        report["cache_path_in_use"] = constants.CACHE_PATH
        report["cache_path_isolated"] = str(scratch) in constants.CACHE_PATH

        context, plugin_cls, automagics = _build_context(
            args.dump, args.plugin, [symbols_dir],
        )
        report["automagic_order"] = describe_automagic_order(automagics)
        report["pakunoda_in_chosen_automagics"] = any(
            entry["name"] == "PakunodaAutomagic" for entry in report["automagic_order"]
        )

        probe.install(PakunodaAutomagic, requirements, Pipeline)
        started = time.perf_counter()
        exceptions_raised = vol_automagic.run(
            automagics, context, plugin_cls, "plugins", progress_callback=None,
        )
        report["automagic_seconds"] = round(time.perf_counter() - started, 2)

        # Volatility swallows every automagic exception into this list and
        # returns it; unrendered, it is where bugs live undetected.
        report["volatility_automagic_exceptions"] = [
            "".join(exc.format(chain=True)) for exc in exceptions_raised
        ]

        report["automagic_invocations"] = probe.calls
        report["extraction"] = {
            "try_extract_calls": probe.try_extract_calls,
            "pipeline_runs": probe.pipeline_runs,
            "cached_isf_paths": probe.cache_isf_calls,
            "inject_calls": probe.inject_calls,
        }
        report["injection"] = _inspect_injection(context, scratch)
        report["pakunoda_contribution"] = _pakunoda_contributed(probe)
        report["plugin_stage"] = _run_plugin(context, plugin_cls, MAX_SAMPLE_ROWS)
        report["classification"] = classify(
            probe, report["pakunoda_contribution"], report["plugin_stage"], collector,
        )
    except RegistrationError as exc:
        report["classification"] = {
            "outcome": OUTCOME_NOT_REGISTERED,
            "decline_stage": None,
            "detail": str(exc),
        }
    except BaseException as exc:  # noqa: BLE001 -- report, do not crash
        report["classification"] = {
            "outcome": OUTCOME_HARNESS_ERROR,
            "decline_stage": None,
            "detail": f"{type(exc).__name__}: {exc}",
        }
        report["harness_traceback"] = traceback.format_exc()
    finally:
        probe.uninstall()
        root.removeHandler(collector)
        root.setLevel(previous_level)

    report["logs"] = {
        "dropped_below_warning": collector.dropped,
        "pakunoda_records": collector.matching(logger_prefix="pakunoda"),
        # Everything the automagic subsystem said. This is where the reason a
        # requirement stayed unsatisfied is stated, and it is stated at INFO --
        # e.g. LinuxIntelStacker's "No Linux banners found", which is what a
        # decline at `no_constructed_layer_for_symbol_requirement` looks like
        # from Volatility's side. Filtering to WARNING would lose it.
        "volatility_automagic_records": collector.matching(
            logger_prefix="volatility3.framework.automagic", min_level="INFO",
        ),
        "warnings_and_errors": collector.matching(min_level="WARNING"),
    }
    report["code_state_after"] = _code_state()
    report["code_changed_during_run"] = (
        report["code_state_before"]["automagic_sha256"]
        != report["code_state_after"]["automagic_sha256"]
    )
    return report


def _print_summary(report: dict[str, Any]) -> None:
    """A human-readable verdict on stderr; stdout stays pure JSON."""
    classification = report.get("classification", {})
    cache = report.get("real_cache_untouched")
    lines = [
        "",
        "=" * 72,
        f"  OUTCOME:       {classification.get('outcome')}",
        f"  decline stage: {classification.get('decline_stage')}",
        f"  detail:        {classification.get('detail')}",
        "-" * 72,
        f"  arm:                  {report.get('arm')}",
        f"  __call__ invocations: {len(report.get('automagic_invocations', []))}",
        f"  pipeline runs:        {len(report.get('extraction', {}).get('pipeline_runs', []))}",
        f"  pakunoda injected:    {report.get('pakunoda_contribution', {}).get('injected')}",
        f"  plugin rows:          {report.get('plugin_stage', {}).get('row_count')}",
        f"  cache isolated:       {report.get('cache_path_isolated')}",
        f"  real cache untouched: {cache}",
        f"  code changed mid-run: {report.get('code_changed_during_run')}",
        "=" * 72,
    ]
    if classification.get("note"):
        lines.insert(-1, f"  note: {classification['note']}")
    print("\n".join(lines), file=sys.stderr)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--dump", type=Path, default=DEFAULT_DUMP,
                        help=f"memory dump to analyse (default: {DEFAULT_DUMP.name})")
    parser.add_argument("--plugin", default=DEFAULT_PLUGIN,
                        help=f"Volatility plugin to run (default: {DEFAULT_PLUGIN})")
    parser.add_argument("--json-out", type=Path, default=None,
                        help="also write the report to this path")
    parser.add_argument("--scratch", type=Path, default=None,
                        help="isolated HOME/cache directory (default: a fresh temp dir)")
    parser.add_argument("--log-level", default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                        help="minimum level captured into the report (default: INFO)")
    parser.add_argument("--vol3-path", type=Path, default=None,
                        help="prepend an alternative volatility3 checkout to sys.path")
    parser.add_argument("--control", action="store_true",
                        help="stage a known-good pre-built ISF instead of relying on "
                             "pakunoda; proves the harness can get rows from this dump")
    parser.add_argument("--control-isf", type=Path, default=DEFAULT_CONTROL_ISF,
                        help="ISF staged by --control")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.dump.exists():
        print(f"dump not found: {args.dump}", file=sys.stderr)
        return 2
    if args.control and not args.control_isf.exists():
        print(f"control ISF not found: {args.control_isf}", file=sys.stderr)
        return 2

    real_cache = _real_cache_path()
    before = _dir_manifest(real_cache)

    scratch = args.scratch or Path(tempfile.mkdtemp(prefix="pakunoda-vol3-e2e-"))
    scratch.mkdir(parents=True, exist_ok=True)
    overrides = _isolate_environment(scratch)
    if args.vol3_path:
        sys.path.insert(0, str(args.vol3_path))

    report = run_experiment(args, scratch)

    after = _dir_manifest(real_cache)
    diff = _manifest_diff(before, after)
    report["real_cache"] = {
        "path": str(real_cache),
        "environment_overrides": overrides,
        "diff": diff,
    }
    report["real_cache_untouched"] = not any(
        [diff["existence_changed"], diff["added"], diff["removed"], diff["modified"]],
    )

    print(json.dumps(report, indent=2, default=str))
    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2, default=str))
    _print_summary(report)

    if not report["real_cache_untouched"]:
        return 3
    if args.control:
        # The control arm asks a different question -- "can this harness get
        # rows out of this dump at all" -- so it is scored on rows, not on the
        # pakunoda verdict.
        return 0 if report.get("plugin_stage", {}).get("row_count", 0) > 0 else 1
    return 0 if report["classification"]["outcome"] == OUTCOME_WORKED else 1


if __name__ == "__main__":
    sys.exit(main())
