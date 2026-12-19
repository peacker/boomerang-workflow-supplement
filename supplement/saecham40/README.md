# SAECHAM64/128 fixed-key detector

The selected-case table at the repository root gives the 40-round fresh-key endpoint measurement. This folder adds the separate fixed-key detector described in the paper. Its registered plan lists 64 keys, 2^34 trials per key, and acceptance after one nondegenerate success. The saved output records 14 accepted keys; each trial uses two encryptions and two decryptions, so the per-key budget is 2^36 block calls.

The `measurement/inputs/` and `measurement/outputs/` files are the plan and saved aggregate result. `search/references/` is the frozen endpoint record, and `scripts/` holds the runner and its local helpers. To reproduce on a Linux SageMath host with the pinned public CLAASP revision:

```sh
export PYTHONPATH=/path/to/claasp
sage -python scripts/native_measure.py \
  -i measurement/inputs/saecham64-128-40r-20-1-19-detector.json \
  -o /tmp/saecham40-detector.json
```

This full detector run has a large computational cost. The runner checks the hash of the frozen endpoint record and verifies each recorded positive witness.
