"""Recovery of symbols that neither kallsyms nor BTF can supply.

A `CONFIG_KALLSYMS_ALL=n` kernel publishes its text symbols and strips its
data symbols, and BTF describes types without ever naming an address.  What
is left is the memory itself, so each module here recovers one class of
symbol from what the kernel's own bytes say about it.

Every recovery in this package abstains rather than guesses: a wrong address
published under a well-known symbol's name is worse than an absent one,
because Volatility will follow it and print confident nonsense.

A module belongs here when it identifies a symbol from memory content by a
rule worth stating on its own terms; a step in the pointer chain out of
``init_task`` belongs in `symbol_synthesis`. Some older scans there
(``init_mm``, ``modules``, the page-table walk) predate this rule.
"""

from __future__ import annotations
