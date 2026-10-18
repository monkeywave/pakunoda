"""The logger every synthesis module shares.

The name is fixed to ``pakunoda.data_symbols`` because the CLI prints
``%(name)s``: moving code into this package must not change a log line.
"""

import logging

logger = logging.getLogger("pakunoda.data_symbols")
