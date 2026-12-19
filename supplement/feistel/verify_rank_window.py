"""Compare the rank oracle with exhaustive actual-cipher quartet experiments."""

import argparse
from collections import Counter
import itertools
import json
from pathlib import Path
import time
from rank_window import QuadraticFeistel


def paths(point, keys, f, w):
    mask = (1 << w) - 1
    state = [point]
    l, r = point >> w, point & mask
    for key in keys:
        l, r = r ^ f(l) ^ key, l
        state.append((l << w) | r)
    return state


def invert(point, keys, f, w):
    mask = (1 << w) - 1
    state = [point]
    l, r = point >> w, point & mask
    for key in reversed(keys):
        l, r = r, l ^ f(r) ^ key
        state.append((l << w) | r)
    return list(reversed(state))


def exhaustive(f):
    w = 2
    oracle = QuadraticFeistel(w, f)
    counts = Counter()
    for keys in itertools.product(range(4), repeat=3):
        forward = [paths(x, keys, f, w) for x in range(16)]
        backward = [invert(x, keys, f, w) for x in range(16)]
        for x in range(16):
            p = forward[x]
            for delta in range(16):
                q = forward[x ^ delta]
                gamma = (p[1] ^ q[1]) >> w
                for nabla in range(16):
                    u, v = backward[p[3] ^ nabla], backward[q[3] ^ nabla]
                    if u[0] ^ v[0] != delta or u[1] ^ v[1] != p[1] ^ q[1]:
                        continue
                    low = p[2] ^ u[2]
                    if q[2] ^ v[2] != low:
                        continue
                    assert low >> w == nabla & 3
                    counts[
                        (delta >> w, delta & 3, gamma, low >> w, low & 3, nabla >> w)
                    ] += 1
    ranks = Counter()
    impossible = 0
    for differences in itertools.product(range(4), repeat=6):
        result = oracle.analyze(*differences)
        actual = counts[differences]
        predicted = round(result["probability"] * 1024)
        assert predicted == actual, (differences, result, actual)
        if result["compatible"]:
            ranks[result["rank"]] += 1
            witness = result["witness"]
            a, b, g, c, d, e = differences
            p = paths(witness["input"], witness["keys"], f, w)
            q = paths(witness["input"] ^ (a << w | b), witness["keys"], f, w)
            u = invert(p[3] ^ (e << w | c), witness["keys"], f, w)
            v = invert(q[3] ^ (e << w | c), witness["keys"], f, w)
            assert p[1] ^ q[1] == u[1] ^ v[1] == g << w | a
            assert p[2] ^ u[2] == q[2] ^ v[2] == c << w | d
            assert u[0] ^ v[0] == a << w | b
        else:
            impossible += 1
            for system in result.get("systems", {}).values():
                if system["consistent"]:
                    continue
                mask = rhs = 0
                for i, row in enumerate(system["rows"]):
                    if system["contradiction"] >> i & 1:
                        mask ^= row[0]
                        rhs ^= row[1]
                assert (mask, rhs) == (0, 1)
    return dict(
        word_bits=w,
        all_boundary_tuples=4096,
        key_input_trials_per_tuple=1024,
        exact_counts_all_match=True,
        impossible=impossible,
        compatible_rank_histogram=dict(ranks),
    )


def simon_cases():
    w = 24
    mask = (1 << w) - 1

    def rol(x, r):
        return ((x << r) | (x >> (w - r))) & mask

    f = lambda x: (rol(x, 1) & rol(x, 8)) ^ rol(x, 2)
    results = {}
    for rounds in (15, 16):
        data = json.loads(
            (
                Path(__file__).parent
                / f"inputs/candidate_{rounds}r.json"
            ).read_text()
        )

        def boundary(side, index):
            matches = [
                int(item["value"], 16)
                for name, item in data["components_values"].items()
                if name.startswith(f"{side}_intermediate_output_{index}_")
            ]
            assert len(matches) == 1
            return matches[0]

        before, after = boundary("upper", 5), boundary("upper", 6)
        low_middle, low_bottom = boundary("lower", 7), boundary("lower", 8)
        assert after & mask == before >> w
        assert low_bottom & mask == low_middle >> w
        differences = (
            before >> w,
            before & mask,
            after >> w,
            low_middle >> w,
            low_middle & mask,
            low_bottom >> w,
        )
        result = QuadraticFeistel(w, f).analyze(*differences)
        assert result["compatible"] == (rounds == 15)
        result["boundary_differences"] = [hex(value) for value in differences]
        results[str(rounds)] = result
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    start = time.perf_counter()
    f1 = lambda x: (x & 1) & ((x >> 1) & 1)
    f2 = lambda x: (f1(x) ^ (x & 1) ^ 1) | ((f1(x) ^ (x >> 1)) << 1)
    report = dict(
        date="2026-11-21",
        exhaustive_checks=[exhaustive(f1), exhaustive(f2)],
        simon48_windows=simon_cases(),
        seconds=time.perf_counter() - start,
        novelty_status="Under literature audit; no novelty claim yet",
    )
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
