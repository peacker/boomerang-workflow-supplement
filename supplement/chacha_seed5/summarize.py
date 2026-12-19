"""Combine the registered ChaCha seed-5 shards and report a binomial interval."""

import argparse
import json
import math
from pathlib import Path

from scipy.stats import beta, binom


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    shards = sorted(args.directory.glob("[0-9][0-9][0-9].json"))
    if len(shards) != 64 or [p.stem for p in shards] != [f"{i:03}" for i in range(64)]:
        parser.error("Expected exactly the registered 64 shards, numbered 000–063")
    samples = [json.loads(path.read_text()) for path in shards]
    for index, sample in enumerate(samples):
        if sample["scope"] != "uniform" or sample["seed"] != 20261130100 + index:
            parser.error(f"Unexpected scope or seed in {shards[index]}")
        if sample["trials"] != 1 << 30:
            parser.error(f"Unexpected trial count in {shards[index]}")
        if not (0 <= sample["distinct_same_prefix_hits"] <= sample["distinct_hits"]
                <= sample["full_hits"] <= sample["trials"]):
            parser.error(f"Inconsistent counts in {shards[index]}")
    trials = sum(sample["trials"] for sample in samples)
    hits = sum(sample["full_hits"] for sample in samples)
    lower = beta.ppf(0.025, hits, trials - hits + 1) if hits else 0.0
    upper = beta.ppf(0.975, hits + 1, trials - hits) if hits < trials else 1.0
    reported_estimate = 2 ** -31.8118
    result = {
        "scope": "uniform 512-bit inputs, five-round invertible ChaCha permutation core",
        "endpoint_source": "main.tex at 8c210b2, seed 5 re-decomposition",
        "shards": len(shards), "trials": trials, "full_hits": hits,
        "distinct_hits": sum(sample["distinct_hits"] for sample in samples),
        "distinct_same_prefix_hits": sum(sample["distinct_same_prefix_hits"] for sample in samples),
        "probability": hits / trials, "weight": -math.log2(hits / trials) if hits else None,
        "confidence_level": 0.95,
        "clopper_pearson_probability_interval": [lower, upper],
        "clopper_pearson_weight_interval": [-math.log2(upper), -math.log2(lower)]
        if lower else None,
        "paper_window_product_weight": 31.8118,
        "paper_window_product_expected_hits": trials * reported_estimate,
        "binomial_one_sided_upper_tail_at_paper_estimate":
            float(binom.sf(hits - 1, trials, reported_estimate)),
    }
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(f"{hits}/{trials} = 2^{math.log2(hits / trials):.4f}")


if __name__ == "__main__":
    main()
