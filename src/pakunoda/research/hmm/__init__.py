"""Phase R4: Profile HMM algorithms.

Provides HMMER-inspired Profile HMMs for version-tolerant kernel struct
detection in raw memory dumps.  Trained on Multiple Struct Alignments
from thousands of ISF profiles across kernel versions.

Modules
-------
alphabet
    Discrete field-type symbol alphabet and classifiers.
model
    ProfileHMMModel dataclass and HMMTrainer.
viterbi
    Viterbi decoding, scoring, and E-value computation.
ssv_filter
    SSV (Single Segment Viterbi) pre-filter for fast candidate rejection.
calibration
    Gumbel distribution fitting for E-value parameters.
profile_hmm
    ResearchAlgorithmBase integration for the pakunoda pipeline.
training/
    Offline training pipeline (harvester, extractor, alignment, conservation).
"""
