"""Family modules split out of ``pakunoda.data_symbols`` (R251).

``pakunoda.data_symbols`` stays the public facade. It re-exports the names
that callers, tests and experiments import through it, plus every public name
it defined before the split; everything else is imported from its family
module here. Modules in this package never import that facade.
"""
