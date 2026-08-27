"""Phase R4: field-type alphabet and offline training pipeline.

What remains here is the *measurement* half of the profile-HMM work: the
discrete field-type alphabet and the corpus machinery that turns thousands of
ISF profiles into Multiple Struct Alignments and per-field conservation
scores.  It has consumers outside this package --
``research/structural/field_mapper.py`` reads the conservation documents, and
``experiments/profile_selection.py`` uses the alphabet and the extractor.

The *search* half -- ``model``, ``viterbi``, ``ssv_filter``, ``calibration``
and ``profile_hmm`` -- was quarantined to ``attic/`` on 2026-08-27.  It never
contributed a type name to an emitted ISF, and its trained models proved
degenerate (``task_struct`` is PADDING at 495 of 496 positions; 12 of
``cred``'s 18 symbols share one log-odds value).  ``research/runner.py`` still
tries to import it and degrades silently when it is absent, so ``--research
r4`` simply registers nothing.  ``attic/README.md`` records the two defects
that must be fixed before it is restored.

Modules
-------
alphabet
    Discrete field-type symbol alphabet and classifiers.
training/
    Offline training pipeline (harvester, extractor, alignment, conservation).
"""
