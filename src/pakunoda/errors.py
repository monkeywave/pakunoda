"""Pakunoda error hierarchy.

Three-tier classification:
- Fatal (MemoryAccessError): abort the pipeline
- Data-quality (ParseError, ScanError): skip/degrade gracefully
- Validation (ValidationError): warn but may still emit
"""


class PakunodaError(Exception):
    """Base exception for all pakunoda errors."""


# --- Scan errors (recoverable: skip candidate, try next) ---


class ScanError(PakunodaError):
    """Error during memory scanning."""


class ArchDetectionError(ScanError):
    """Could not determine the target architecture."""


class NoMatchFoundError(ScanError):
    """No matching artifact found by scanner."""


class ScanTimeoutError(ScanError):
    """The run reached a checkpoint after its deadline had passed.

    Raised only by `pipeline._RunClock`, from either of its two entry points:
    ``begin``, before a stage starts, and ``check``, from inside the BTF and
    kallsyms scan loops. The second is what stops a single long scan from
    overrunning the limit by its own full length; see `pipeline._RunClock` for
    the one sweep that still cannot be interrupted, what it costs, and which
    leg it does not reach.

    Never raised after `PipelineResult.isf_json` has been assigned, and never
    once the clock has been sealed. It is the guarantee that an abandoned run
    leaves no half-built profile behind: the CLI writes a file only for a run
    that finished generating one.

    **A `ScanError` by hierarchy, but not a scan failure by disposition**, and
    that gap is a trap. Every ``except PakunodaError`` that wraps a scan can
    catch this and downgrade a deadline into a warning; `Pipeline._execute`'s
    kallsyms handler did exactly that until it was given a re-raising arm of
    its own. Any new broad handler placed around a scan the clock is passed to
    needs the same arm.

    A `ScanError` rather than a `MemoryAccessError` because the disposition is
    the recoverable one. `Pipeline.run` degrades it into `result.errors`, still
    records ``timings["total"]``, and returns the partial result, so a library
    caller can read which stages completed before the deadline.

    The CLI does not print that timing block on this path -- its ``--json``
    payload for a run that produced nothing is ``{success, errors, warnings}``,
    and adding a key there would change a machine contract the ground-truth
    artifact compares. What the operator gets instead is the message below,
    which names the stage or the in-scan activity that was refused, and the
    per-stage heartbeat on stderr that ran up to it. The heartbeat stays
    per-stage: an in-scan checkpoint fires per 4 MB, and reporting those would
    bury the boundaries a watcher is actually tracking.
    """


class ScanCancelledError(ScanTimeoutError):
    """The run's caller asked it to stop, and a checkpoint noticed.

    Raised only by `pipeline._RunClock`, at exactly the checkpoints that
    observe the deadline -- every stage boundary and the in-scan checkpoints
    of the BTF and kallsyms sweeps -- when the ``cancel`` predicate handed to
    `Pipeline.run` / `pakunoda.extract_isf` returns true. So the stop latency
    is the deadline's: whatever ran since the last checkpoint, at worst one
    uninterruptible `MemoryDump.scan_pattern` sweep.

    **A subclass of `ScanTimeoutError` on purpose.** Every broad handler
    around a scan carries an ``except ScanTimeoutError: raise`` arm so a
    deadline is never downgraded into a warning (see that class). A sibling
    class would be caught by those broad arms and the scan would carry on;
    inheriting makes cancellation stop the run along the same proven path.
    It is still distinguishable: `_record_run_failure` tests for it first,
    records the message in ``result.errors`` and leaves ``timed_out`` False.

    Like a timeout, never raised once the clock is sealed: a cancel arriving
    after a profile exists is ignored, and the run returns that profile.
    """


# --- Parse errors (recoverable: skip corrupted data, degrade) ---


class ParseError(PakunodaError):
    """Error during data parsing."""


class CorruptedDataError(ParseError):
    """Detected structural corruption in parsed data."""


class TruncatedDataError(ParseError):
    """Data ends before expected (file truncated or partial capture)."""


class UnsupportedFormatError(ParseError):
    """Data format is recognized but not supported (e.g., BTF version != 1)."""


class NotAnISFError(ParseError):
    """The file is readable but is not a Volatility 3 ISF profile.

    Raised by `core.isf_io.read_isf` for everything an ISF consumer can be
    handed by mistake: a memory dump, a truncated or malformed JSON file, a
    JSON array, or a JSON object with none of an ISF's top-level sections.

    A `ParseError` because the disposition is the recoverable one. The CLI
    turns it into an operator-facing message and a distinct exit code, and
    `profile_selector.load_profile_isf` turns it into a warning and a ``None``,
    which is what a manifest entry pointing at a bad file has always done.

    The message is written to be printed verbatim to an operator -- it names
    what the file appears to be and which command takes that kind of file --
    so callers should not wrap or reword it.
    """


# --- Memory access errors (fatal: abort pipeline) ---
# Grouped by disposition, not by cause: every member aborts the run. That
# includes a dump every read of which succeeded and none of which held
# anything, which is unusable for a different reason than it is unreadable.


class MemoryAccessError(PakunodaError):
    """Fatal error accessing the memory dump."""


class MemoryMapError(MemoryAccessError):
    """Failed to mmap the dump file."""


class OutOfBoundsError(MemoryAccessError):
    """Read attempt outside dump boundaries."""


class UnusableDumpError(MemoryAccessError):
    """The dump holds no memory content, so no extraction can succeed.

    Raised by the viability pre-flight when every one of the dump's pages is
    byte-identical -- an all-zero file, or a capture whose tool wrote the same
    placeholder for every frame. Fatal by design: continuing produces a
    scan-found-nothing message that blames the kernel for a broken acquisition.
    """


# --- Generation errors ---


class GenerationError(PakunodaError):
    """Error during ISF JSON generation."""


# --- Validation errors ---


class ValidationError(PakunodaError):
    """ISF validation failed."""


class InsufficientDataError(ValidationError):
    """ISF lacks minimum required types or symbols for Volatility 3."""


# --- Research errors (always recoverable: degrade gracefully) ---


class ResearchError(PakunodaError):
    """Error in a research algorithm.

    Always recoverable — research failures degrade gracefully
    and never abort the main extraction pipeline.
    """
