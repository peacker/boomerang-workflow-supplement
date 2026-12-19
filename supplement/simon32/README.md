# SIMON32/64 matched 256-key comparison

This is the exhaustive paired-key comparison behind the 3.71× mean full-event gain in the paper. `plan.json` freezes the two endpoint pairs and the shared panel of 256 keys. `sweeps.jsonl` has one exact 2^31 unordered-pair sweep per endpoint and key. `sweeps.keys.json` records that panel. `summary.json` reports 5,336 and 1,438 total successes and the nominal 97.5% paired bootstrap interval. `original_64_keys.json` lets the analysis check that this panel is disjoint from the earlier pilot panel.

To regenerate the analysis from the saved sweeps, install NumPy and run from this directory:

```sh
python3 analyse_holdout.py --directory . --output /tmp/simon32-analysis.json
```

To repeat the full enumeration, compile the independent C evaluator and run the registered 512 sweeps:

```sh
cc -O3 -march=native -pthread quartet_sweep.c -o /tmp/quartet_sweep
python3 compare_candidates.py /tmp/quartet_sweep /tmp/sweeps.jsonl \
  --cases simon_candidate simon_reference --keys 256 --seed 20261130 \
  --threads 2 --workers 32
```

The complete enumeration is expensive. `input_record.json` preserves the execution settings, and `summary.json` is the reported result. The interval describes variation over sampled keys; input counts are exact for those keys.
