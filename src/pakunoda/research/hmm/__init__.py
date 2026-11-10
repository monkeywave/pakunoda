"""Phase R4: field-type alphabet and offline training pipeline.

This package holds the measurement half of the profile-HMM work: the discrete
field-type alphabet and the machinery that turns ISF profiles into Multiple
Struct Alignments and per-field conservation scores. ``field_mapper`` reads the
conservation documents; ``experiments/profile_selection.py`` uses the alphabet
and the extractor.

The search half (``model``, ``viterbi``, ``ssv_filter``, ``calibration`` and
``profile_hmm``) lives in ``attic/`` and is not shipped, so ``--research r4``
registers no implementation and the runner skips it with a warning.
``attic/README.md`` records what must be fixed before it is restored.

Modules
-------
alphabet
    Discrete field-type symbol alphabet and classifiers.
training/
    Offline training pipeline (harvester, extractor, alignment, conservation).
"""
