# Five-round ChaCha permutation experiment

This experiment uses the invertible ChaCha permutation core on unrestricted 512-bit states, before feed-forward. It is the complete-event check described in the paper. The saved run found 34 nondegenerate successes in 2^36 trials. `full-count-summary.json` gives the rate and exact binomial interval; `counts/uniform/` contains all 64 registered shards. The paper's separate window-product estimate is 2^-31.81. Its original window hit counts were unavailable, so that estimate cannot be reconstructed from this folder. `window-check.json` records an independent check of the three windows.

`seed5_search.log` is the archived solver output for the fixed endpoint differences. `chacha4_verify.py` is an independent NumPy implementation used by `check.py`. The copied scripts use local paths only.

To regenerate the full count on a 64-way machine, compile and run from this directory:

```sh
bash run_shards.sh uniform 20261130100 64
python3 summarize.py counts/uniform /tmp/chacha-full-count-summary.json
```

The full run requires 64 shards of 2^30 trials. A smaller control and window check requires NumPy and a C compiler:

```sh
cc -O3 -std=c11 -Wall -Wextra -Werror count.c -o /tmp/chacha-count
python3 check.py --binary /tmp/chacha-count --samples 4194304 --output /tmp/chacha-window-check.json
```

The summary script requires SciPy. These measurements do not model the standard ChaCha block function with fixed constants, a key, nonce, and feed-forward.
