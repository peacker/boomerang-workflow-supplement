"""Analyze the prespecified 256-key holdout after verifying complete coverage."""

import argparse
import json
from pathlib import Path
import sys
import numpy as np

from analyse_comparisons import analyse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(__file__).parent)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    plan = json.loads((args.directory / "plan.json").read_text())
    keys = json.loads((args.directory / "sweeps.keys.json").read_text())
    original = json.loads(
        (
            Path(__file__).parent / "original_64_keys.json"
        ).read_text()
    )
    assert keys["seed"] == plan["key_seed"]
    expected_keys = [
        hex(int(x))
        for x in np.random.Generator(
            np.random.PCG64(plan["key_seed"])
        ).bit_generator.random_raw(plan["keys"])
    ]
    assert keys["keys"] == expected_keys
    assert len(set(keys["keys"])) == plan["keys"]
    assert not set(keys["keys"]) & set(original["keys"])
    rows = [
        json.loads(line)
        for line in (args.directory / "sweeps.jsonl").read_text().splitlines()
    ]
    assert len(rows) == 2 * plan["keys"]
    assert len({(r["case"], r["key_index"]) for r in rows}) == len(rows)
    for row in rows:
        assert int(row["key"], 16) == int(keys["keys"][row["key_index"]], 16)
        assert row["trials"] == plan["per_key_unordered_input_pairs"]
        assert row["known_answer_passed"]
        assert row["mode"] == "exhaustive"
        choice = plan["candidate" if row["case"] == "simon_candidate" else "reference"]
        assert row["delta"] == choice["delta"] and row["nabla"] == choice["nabla"]
    result = analyse(
        args.directory / "sweeps.jsonl",
        [("simon_candidate", "simon_reference")],
        plan["keys"],
        seed=20261201,
        confidence=0.975,
    )
    a = np.array(result["cases"]["simon_candidate"]["key_counts"], dtype=float)
    b = np.array(result["cases"]["simon_reference"]["key_counts"], dtype=float)
    result.update(
        date="2026-11-21",
        experiment="Independent prespecified holdout",
        key_seed=plan["key_seed"],
        complete_prespecified_sweeps=True,
        disjoint_from_original_64_keys=True,
        leave_one_key_out_ratio_range=[
            float(np.min((a.sum() - a) / (b.sum() - b))),
            float(np.max((a.sum() - a) / (b.sum() - b))),
        ],
        scope="Matched sampled-key comparison with Yu-Teh single-key XOR reference. No all-key or global best-known claim.",
    )
    args.output.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    print(json.dumps(result["comparisons"], indent=2))
    print(
        json.dumps(
            {
                name: {
                    key: row[key]
                    for key in [
                        "total_successes",
                        "mean_probability",
                        "mean_weight",
                        "zero_success_keys",
                    ]
                }
                for name, row in result["cases"].items()
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
