"""Pakunoda error hierarchy.

Three-tier classification:
- Fatal (MemoryAccessError): abort the pipeline
- Data-quality (ParseError, ScanError): skip/degrade gracefully
- Validation (ValidationError): warn but may still emit
"""

__all__ = [
    "ArchDetectionError",
    "CorruptedDataError",
    "GenerationError",
    "InsufficientDataError",
    "MemoryAccessError",
    "MemoryMapError",
    "NoMatchFoundError",
    "NotAnISFError",
    "OutOfBoundsError",
    "PakunodaError",
    "ParseError",
    "ResearchError",
    "ScanCancelledError",
    "ScanError",
    "ScanTimeoutError",
    "TruncatedDataError",
    "UnsupportedFormatError",
    "UnusableDumpError",
    "ValidationError",
]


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

    Raised only by `_RunClock`: by ``begin`` before a stage starts, and by
    ``check`` from inside the BTF and kallsyms scan loops, so one long scan
    cannot overrun the limit by its own full length. Never raised once the
    clock is sealed (a profile exists), so an abandoned run leaves no
    half-built profile behind.

    A `ScanError` because the disposition is recoverable: `Pipeline.run`
    records it in ``result.errors``, sets ``result.timed_out`` and returns the
    partial result, so a library caller can see which stages completed.

    It is not a scan failure, though. Any broad ``except PakunodaError``
    around a scan the clock reaches must re-raise it first
    (``except ScanTimeoutError: raise``), or the deadline is downgraded into a
    warning and the run carries on.
    """


class ScanCancelledError(ScanTimeoutError):
    """The run's caller asked it to stop, and a checkpoint noticed.

    Raised by `_RunClock` at the same checkpoints that observe the deadline,
    when the ``cancel`` predicate passed to `Pipeline.run` or
    `pakunoda.extract_isf` returns true. The stop latency is therefore the
    deadline's: at worst one uninterruptible `MemoryDump.scan_pattern` sweep.

    A subclass of `ScanTimeoutError` so that every ``except ScanTimeoutError:
    raise`` arm around a scan also stops on a cancel. `_record_run_failure`
    tests for it first, sets ``result.cancelled`` and leaves ``timed_out``
    False. Like a timeout, it is never raised once the clock is sealed: a
    cancel arriving after a profile exists is ignored.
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

    A `ParseError` because the disposition is recoverable: the CLI turns it
    into an operator-facing message and a distinct exit code, and
    `profile_selector.load_profile_isf` turns it into a warning and ``None``.

    The message names what the file appears to be and which command takes
    that kind of file; print it verbatim rather than rewording it.
    """


# --- Memory access errors (fatal: abort pipeline) ---
# Grouped by disposition, not by cause: every member aborts the run, including
# a dump that reads fine but holds no memory content.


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
    placeholder for every frame. Fatal, so the error names the broken
    acquisition rather than a scan that found nothing.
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
