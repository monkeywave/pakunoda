"""The one logger every pipeline stage module writes through.

Named ``"pakunoda.pipeline"`` explicitly, never ``__name__``: the logger name
reaches output (the CLI's ``%(name)s`` format) and tests capture it by name, so
splitting the pipeline into modules must not change where its records appear.
"""

from __future__ import annotations

import logging

LOGGER = logging.getLogger("pakunoda.pipeline")
