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


# --- Parse errors (recoverable: skip corrupted data, degrade) ---

class ParseError(PakunodaError):
    """Error during data parsing."""


class CorruptedDataError(ParseError):
    """Detected structural corruption in parsed data."""


class TruncatedDataError(ParseError):
    """Data ends before expected (file truncated or partial capture)."""


class UnsupportedFormatError(ParseError):
    """Data format is recognized but not supported (e.g., BTF version != 1)."""


# --- Memory access errors (fatal: abort pipeline) ---

class MemoryAccessError(PakunodaError):
    """Fatal error accessing the memory dump."""


class MemoryMapError(MemoryAccessError):
    """Failed to mmap the dump file."""


class OutOfBoundsError(MemoryAccessError):
    """Read attempt outside dump boundaries."""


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
