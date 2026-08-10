"""Recovery of symbols that neither kallsyms nor BTF can supply.

A `CONFIG_KALLSYMS_ALL=n` kernel publishes its text symbols and strips its
data symbols, and BTF describes types without ever naming an address.  What
is left is the memory itself, so each module here recovers one class of
symbol from what the kernel's own bytes say about it.

Every recovery in this package abstains rather than guesses: a wrong address
published under a well-known symbol's name is worse than an absent one,
because Volatility will follow it and print confident nonsense.

Where the boundary runs, since `data_symbols` still holds several recoveries of
its own: a module belongs here when it identifies a symbol from memory content
by a rule that is worth stating on its own terms, and it stays in
`data_symbols` when it is a step in the pointer chain out of ``init_task``.
The older scans -- ``init_mm``, ``modules``, the page-table walk -- predate this
package and have not been moved; moving them is a refactor with real blast
radius and no functional gain, so the rule above is what decides where the
*next* one goes rather than a claim about where the last ones are.
"""

from __future__ import annotations
