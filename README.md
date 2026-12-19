# Automated boomerang search and validation: supplementary material

This repository contains the code and saved evidence for the selected experiments in *An Automated Workflow for Boomerang Search, Exact Compatibility Checks, and Probability Measurement*. It is a curated public copy with a fresh Git history; working notes and unfinished experiments remain in a separate private repository.

The [results summary](results_summary.html) is the entry point for eight selected cipher cases. Each row links to its search, counting, and measurement inputs, scripts, and outputs. The paper also uses the additional checks below:

- [Five-round ChaCha permutation experiment](supplement/chacha_seed5/README.md): 64 registered shards, their summary, and the independent window check.
- [SIMON32/64 matched comparison](supplement/simon32/README.md): exact sweeps on 256 shared keys and the paired analysis.
- [SAECHAM64/128 fixed-key detector](supplement/saecham40/README.md): the separate 64-key detector plan and output.
- [Quadratic Feistel window checks](supplement/feistel/README.md): rank and fixed-key code with saved controls.
- [Toy Chaskey compatibility certificate](supplement/chaskey/README.md): the executable Z3 check printed in the paper.

The original CLAASP implementation is maintained upstream at [Crypto-TII/claasp](https://github.com/Crypto-TII/claasp). The JSON plans pin the CLAASP revision used for each saved run. One revision is available only through the small [Git bundle](dependencies/claasp-native-speed.bundle); see the dependency note below.

## Selected workflow results

[Open the results summary](results_summary.html). It has eight selected rows. Each row has one search, one SAT-counting, and one primary measurement input and output. A published endpoint replay, when present, has its own configuration and output under `evidence/input_configurations/replay/` and `evidence/output/replay/`. Each stage exposes only **input, script, output** links. The script folder contains `search.py`, `count.py`, and `measure.py`.

## Requirements and commands

Use Python from a Linux SageMath environment with CLAASP on `PYTHONPATH`. Select the exact CLAASP commit recorded in each input JSON before running that stage. Search requires MiniZinc and the solver named in its input (`gecode` or `cp-sat`). Counting requires CryptoMiniSat and ApproxMC (`pyapproxmc`). New measurements set `"evaluator": "numpy"` (the CLAASP default) or `"evaluator": "cuda"`; the latter requires an NVIDIA GPU and `nvcc` and calls CLAASP's model measurement method from [PR #752](https://github.com/Crypto-TII/claasp/pull/752). Older inputs retain their recorded `backend` and CLAASP revision. `measure.py` selects the evaluator from the input; no separate GPU script is called.

Run from this directory. Replace the uppercase stem with a value from the table below:

```sh
python evidence/script/search.py -i evidence/input_configurations/search/SEARCH.json -o evidence/output/search/SEARCH.json
python evidence/script/count.py -i evidence/input_configurations/counting/COUNT.json -o evidence/output/counting/COUNT.json
python evidence/script/measure.py -i evidence/input_configurations/measurement/MEASURE.json -o evidence/output/measurement/MEASURE.json
python evidence/script/measure.py -i evidence/input_configurations/replay/REPLAY.json -o evidence/output/replay/REPLAY.json
```

| Instance and rounds | SEARCH | COUNT | MEASURE | REPLAY |
| --- | --- | --- | --- | --- |
| SIMON32/64 13 | `simon32-64-13r-6-1-6-replay-candidate` | `simon32-64-13r-matched-exhaustive-trail` | `simon32-64-13r-cuda-mk256-32` | `simon32-64-13r-published-replay-matched-cuda-mk256-32` |
| SIMON48/72 15 | `simon48-72-15r-7-1-7-replay-candidate` | `simon48-72-15r-7-1-7-replay-candidate-trail-mk32` | `simon48-72-15r-7-1-7-replay-candidate-cuda-uk-40` | `simon48-72-15r-published-replay-matched-cuda-uk-40` |
| SIMON48/96 15 | `simon48-96-15r-7-1-7-replay-candidate` | `simon48-96-15r-7-1-7-replay-candidate-trail-mk32` | `simon48-96-15r-7-1-7-replay-candidate-cuda-uk-40` | `simon48-96-15r-published-replay-matched-cuda-uk-40` |
| SAECHAM64/128 40 | `saecham64-128-40r-20-1-19` | `saecham64-128-40r-20-1-19-retainedmask-k0` | `saecham64-128-40r-20-1-19-holdout` | — |
| SPECK32/64 4 | `speck32-64-4r-auto` | `speck32-64-4r-auto` | `speck32-64-4r-auto` | — |
| SPECK32/64 10 | `speck32-64-10r-4-2-4-literature-replay-3` | `speck32-64-10r-4-2-4-literature-replay-3` | `speck32-64-10r-4-2-4-literature-replay-3-cuda-uk-32` | primary measurement replays the published endpoints |
| SPECK48/72 12 | `speck48-72-12r-5-2-5-literature-replay-6` | `speck48-72-12r-5-2-5-literature-replay-6` | `speck48-72-12r-5-2-5-literature-replay-6-cuda-uk-44` | primary measurement replays the published endpoints |
| CHAM64/128 18 | `cham64-128-18r-8-2-8-gecode` | `cham64-128-18r-8-2-8-gecode-count900` | `cham64-128-18r-8-2-8-gecode-count900` | — |

The SIMON published-endpoint replays call the same `measure.py` with separate input configurations. Each replay input names and hashes its paired candidate input. The runner checks that the key mode, listed keys when present, number of trials, and seed schedule match. CUDA's SplitMix64 sampler derives each input and key from its seed and trial index; the two arms therefore use the same key stream. The SIMON32 comparison uses the same listed 256 keys. The published SIMON probability is a rectangle estimate; the replay column measures the full boomerang return event at its published endpoints.

The SAT and measurement key scopes differ in some rows and are stated in Notes. For SAECHAM40, the prior zero count was invalid: it constrained unretained bits at the middle boundary. The corrected CLAASP model in [PR #751](https://github.com/Crypto-TII/claasp/pull/751) timed out after 600 seconds at the all-zero key, so its SAT trail probability is unresolved. The search quartet proves existence for its recorded witness key, which is a different key from the count. The earlier invalid count is omitted from this public release. A zero SAT count is the result for its stated scope, not a proof of zero probability for every key. An endpoint-only CUDA measurement leaves the observed trail column empty. Each aggregate measurement JSON embeds its per-worker counts, seeds, and timing, including CUDA compilation separately from sampling. The runner removes its temporary shard checkpoints after writing the aggregate.

## Pinned CLAASP revision not on the upstream branch

Some saved plans pin `50b28fd5bfc807b8c7a56c7fcd1e20b8fe538da7`. To obtain that exact revision, start with a CLAASP checkout containing public commit `bed4e1ffe21908f539456a528da04b792aa9ccc2` and run from this repository root:

```sh
CLAASP=/path/to/claasp
git -C "$CLAASP" fetch "$PWD/dependencies/claasp-native-speed.bundle" \
  refs/heads/codex/boomerang-native-speed
git -C "$CLAASP" switch --detach 50b28fd5bfc807b8c7a56c7fcd1e20b8fe538da7
```

The `source` fields in a few provenance JSON files record paths in the original research workspace. They are historical labels, not paths used by the reproduction scripts. We preserve these records as generated, including their hashes.
