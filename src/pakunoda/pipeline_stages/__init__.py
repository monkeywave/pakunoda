"""Stage modules `pakunoda.pipeline` delegates to.

`Pipeline` keeps the run order; each stage's work lives here. A stage module never
imports `pakunoda.pipeline` (that would be a cycle), and logs through
`pakunoda._logging.pipeline_logger` so log records keep the ``pakunoda.pipeline``
logger name.
"""
