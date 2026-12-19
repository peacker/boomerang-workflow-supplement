"""Check selected wider rank windows against every input and round-key triple.

The boundary tuples and quadratic functions are seeded; the actual count for
EACH selected tuple is exhaustive. This is not exhaustive boundary coverage.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import random
import time
import numpy as np
from rank_window import QuadraticFeistel
from verify_rank_window import paths, invert


def audit(width, count, seed):
    rng = random.Random(seed + width)
    coefficients = [
        dict(
            constant=rng.randrange(2),
            linear=rng.randrange(1 << width),
            quadratic=[
                (i, j)
                for i in range(width)
                for j in range(i + 1, width)
                if rng.randrange(2)
            ],
        )
        for _ in range(width)
    ]

    def f(x):
        out = 0
        for bit, c in enumerate(coefficients):
            value = c["constant"] ^ ((c["linear"] & x).bit_count() & 1)
            for i, j in c["quadratic"]:
                value ^= (x >> i & 1) & (x >> j & 1)
            out |= value << bit
        return out

    lut = np.array([f(x) for x in range(1 << width)], dtype=np.uint32)
    mask = (1 << width) - 1
    indices = np.arange(1 << (5 * width), dtype=np.uint32)
    keys = [(indices >> (width * i)) & mask for i in range(2, 5)]
    primary = ((indices & mask) << width) | ((indices >> width) & mask)

    def forward(point):
        states = [point]
        l, r = point >> width, point & mask
        for k in keys:
            l, r = r ^ lut[l] ^ k, l
            states.append((l << width) | r)
        return states

    def backward(point):
        states = [point]
        l, r = point >> width, point & mask
        for k in reversed(keys):
            l, r = r, l ^ lut[r] ^ k
            states.append((l << width) | r)
        return states[::-1]

    oracle = QuadraticFeistel(width, f)
    rows = []
    p = forward(primary)
    for case in range(count):
        a, b, g, c, d, e = [rng.randrange(1 << width) for _ in range(6)]
        if case % 2 == 0:
            d = g
        if case % 4 == 0:
            # Construct nontrivial compatible windows from actual central values.
            l, r, y = [rng.randrange(1 << width) for _ in range(3)]
            g = d = rng.randrange(1, 1 << width)
            a = c = f(l ^ g) ^ f(l)
            b = f(r ^ a) ^ f(r) ^ g
            e = f(y ^ c) ^ f(y) ^ d
        differences = (a, b, g, c, d, e)
        prediction = oracle.analyze(*differences)
        q = forward(primary ^ ((a << width) | b))
        u, v = [backward(s[3] ^ ((e << width) | c)) for s in (p, q)]
        event = (u[0] ^ v[0]) == ((a << width) | b)
        event &= (p[1] ^ q[1]) == ((g << width) | a)
        event &= (u[1] ^ v[1]) == ((g << width) | a)
        event &= (p[2] ^ u[2]) == ((c << width) | d)
        event &= (q[2] ^ v[2]) == ((c << width) | d)
        actual = int(np.count_nonzero(event))
        expected = round(prediction["probability"] * len(primary))
        assert actual == expected, (width, differences, actual, prediction)
        if prediction["compatible"]:
            witness = prediction["witness"]
            sp = paths(witness["input"], witness["keys"], f, width)
            sq = paths(witness["input"] ^ ((a << width) | b), witness["keys"], f, width)
            su = invert(sp[3] ^ ((e << width) | c), witness["keys"], f, width)
            sv = invert(sq[3] ^ ((e << width) | c), witness["keys"], f, width)
            assert su[0] ^ sv[0] == (a << width) | b
            assert sp[1] ^ sq[1] == su[1] ^ sv[1] == (g << width) | a
            assert sp[2] ^ su[2] == sq[2] ^ sv[2] == (c << width) | d
        rows.append(
            dict(
                differences=list(differences),
                actual_count=actual,
                predicted_count=expected,
                rank=prediction.get("rank"),
                compatible=prediction["compatible"],
            )
        )
    return dict(
        word_bits=width,
        seed=seed + width,
        coefficients=coefficients,
        truth_table=lut.tolist(),
        selected_boundary_tuples=count,
        exhaustive_key_input_trials_per_tuple=len(primary),
        compatible_rank_histogram=dict(
            Counter(str(r["rank"]) for r in rows if r["compatible"])
        ),
        cases=rows,
        all_counts_match=True,
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    start = time.perf_counter()
    rows = [audit(3, 128, 20261214), audit(4, 128, 20261214)]
    result = dict(
        date="2026-11-21",
        scope=__doc__,
        seconds=time.perf_counter() - start,
        results=rows,
    )
    a.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "results"}))
    print(
        [
            (
                r["word_bits"],
                r["selected_boundary_tuples"],
                r["compatible_rank_histogram"],
            )
            for r in rows
        ]
    )


if __name__ == "__main__":
    main()
