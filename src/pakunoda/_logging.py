"""The two package loggers, named explicitly (never ``__name__``).

The CLI prints ``%(name)s`` and tests capture records by name.
"""

from __future__ import annotations

import logging

synthesis_logger = logging.getLogger("pakunoda.data_symbols")
pipeline_logger = logging.getLogger("pakunoda.pipeline")
