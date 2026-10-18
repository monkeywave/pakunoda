"""Stage modules `pakunoda.pipeline` delegates to.

`pakunoda.pipeline` remains the public surface: every name moved here out of it
is re-exported from it, and every runtime use of a name the tests patch on
``pakunoda.pipeline`` stays textually in that module. A stage module never
imports `pakunoda.pipeline`, and logs through `pipeline_stages._log.LOGGER` so
log records keep the ``pakunoda.pipeline`` logger name.
"""
