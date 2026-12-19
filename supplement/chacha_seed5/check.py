"""Independently measure the three ChaCha windows and cross-check the C sampler."""

import argparse
import json
import math
from pathlib import Path
import re
import subprocess
import sys

import numpy as np

HERE = Path(__file__).resolve().parent
from chacha4_verify import COLUMNS, DIAGONALS, MASK, apply, rol, ror, words

BOUNDARIES = {
    0: {12: 0x8008},
    2: {4: 0x80000800, 8: 0x80080000, 12: 0x80080000},
    16: {7: 0x40, 8: 0x80000000},
    20: {0: 0x800, 3: 0x40044, 4: 0x4040040, 7: 0x22220262,
         8: 0x80080000, 11: 0xc4404400, 12: 0x80000, 15: 0x44004400},
}


def difference(index):
    return np.array([BOUNDARIES[index].get(i, 0) for i in range(16)], dtype=np.int64)[:, None]


def window(state, start, end, inverse=False):
    result = state.copy()
    rotations = (16, 12, 8, 7)
    stages = reversed(range(start, end)) if inverse else range(start, end)
    for stage in stages:
        groups = DIAGONALS if stage // 4 % 2 else COLUMNS
        for a, b, c, d in groups:
            left, other, rotated = (c, d, b) if stage % 2 else (a, b, d)
            shift = rotations[stage % 4]
            if inverse:
                result[rotated] = ror(result[rotated], shift) ^ result[left]
                result[left] = (result[left] - result[other]) & MASK
            else:
                result[left] = (result[left] + result[other]) & MASK
                result[rotated] = rol(result[rotated] ^ result[left], shift)
    return result


def verify_endpoints():
    log = (HERE / "seed5_search.log")
    text = log.read_text()
    for name, index in (("upper_plaintext", 0), ("lower_cipher_output_19_12", 20)):
        bits = re.findall(rf"^{name} = \[([^]]+)\]", text, re.MULTILINE)[-1]
        value = int("".join(bits.split(", ")), 2)
        assert np.array_equal(words(value), difference(index)[:, 0]), name


def sample(start, end, middle, trials, seed):
    rng = np.random.default_rng(seed)
    delta, nabla = difference(start), difference(end)
    hits = 0
    for offset in range(0, trials, 1 << 14):
        inputs = rng.integers(0, 1 << 32, size=(16, min(1 << 14, trials - offset)), dtype=np.int64)
        first = window(inputs, start, end)
        second = window(inputs ^ delta, start, end)
        if middle:
            first = window(first ^ nabla, start, end, inverse=True)
            second = window(second ^ nabla, start, end, inverse=True)
        hits += int(np.count_nonzero(np.all((first ^ second) == (delta if middle else nabla), axis=0)))
    return {"quarter_stages": [start, end], "hits": hits, "trials": trials,
            "seed": seed, "weight": -math.log2(hits / trials) if hits else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--samples", type=int, default=1 << 22)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    verify_endpoints()
    sample_c = json.loads(subprocess.check_output(
        [str(args.binary.resolve()), "1048576", "20261130000", "uniform"], text=True))
    control = words(int(sample_c["first_input"], 16))[:, None]
    assert np.array_equal(apply(control, 5), words(int(sample_c["first_encrypted"], 16))[:, None])
    assert np.array_equal(apply(control, 5), window(control, 0, 20))
    assert np.array_equal(window(window(control, 2, 16), 2, 16, inverse=True), control)
    results = {name: sample(start, end, name == "middle", args.samples, 20261130300 + i)
               for i, (name, start, end) in enumerate((("top", 0, 2), ("middle", 2, 16), ("bottom", 16, 20)))}
    measured = [results[name]["weight"] for name in ("top", "middle", "bottom")]
    result = {"manuscript_commit": "8c210b2", "archived_seed5_endpoints_match": True,
              "scope": "Independent uniform window inputs, ChaCha permutation core",
              "published_window_counts_available": False, "windows": results, "control": sample_c,
              "combined_weight": sum(a*b for a,b in zip((2, 1, 2), measured))
              if all(weight is not None for weight in measured) else None}
    args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
