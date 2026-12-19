"""Exhaustively check fixed-key projection and quadratic character sums."""
from fractions import Fraction
import itertools
import json
from pathlib import Path
import random
from collections import Counter
from fixed_key_window import analyze_fixed_middle, quadratic_character_sum
from rank_window import QuadraticFeistel
from verify_rank_window import paths, invert


def verify_character_sums():
    total = 0
    generator = random.Random(20261231)
    for width in range(7):
        pairs = list(itertools.combinations(range(width), 2))
        coefficients = 1 + width + len(pairs)
        selections = range(1 << coefficients) if width <= 4 else [generator.getrandbits(coefficients) for _ in range(512)]
        for code in selections:
            constant = code & 1
            linear = code >> 1 & ((1 << width) - 1)
            edges = code >> (width + 1)
            adjacency = [0] * width
            active = []
            for bit, (i, j) in enumerate(pairs):
                if edges >> bit & 1:
                    adjacency[i] |= 1 << j
                    adjacency[j] |= 1 << i
                    active.append((i, j))
            exact = sum((-1) ** (constant ^ ((linear & x).bit_count() & 1) ^
                          (sum((x >> i & 1) & (x >> j & 1) for i, j in active) & 1))
                        for x in range(1 << width))
            assert quadratic_character_sum(constant, linear, adjacency) == exact
            total += 1
    return total


def all_boundaries(f):
    width = 2
    counts = Counter()
    for middle in range(4):
        keys = [middle ^ 1, middle, middle ^ 2]
        forward = [paths(x, keys, f, width) for x in range(16)]
        backward = [invert(x, keys, f, width) for x in range(16)]
        for x in range(16):
            p = forward[x]
            for delta in range(16):
                q = forward[x ^ delta]
                gamma = (p[1] ^ q[1]) >> width
                for nabla in range(16):
                    u, v = backward[p[3] ^ nabla], backward[q[3] ^ nabla]
                    if u[0] ^ v[0] != delta or u[1] ^ v[1] != p[1] ^ q[1]:
                        continue
                    low = p[2] ^ u[2]
                    if q[2] ^ v[2] != low:
                        continue
                    assert low >> width == nabla & 3
                    boundary = (delta >> width, delta & 3, gamma, low >> width,
                                low & 3, nabla >> width)
                    counts[middle, boundary] += 1
    oracle = QuadraticFeistel(width, f)
    changed = 0
    for boundary in itertools.product(range(4), repeat=6):
        values = []
        for middle in range(4):
            result = analyze_fixed_middle(oracle, boundary, middle)
            assert result['probability'] == Fraction(counts[middle, boundary], 16), (boundary, middle, result, counts[middle, boundary])
            assert result['compatible'] == bool(counts[middle, boundary])
            values.append(result['probability'])
        assert sum(values, Fraction(0)) / 4 == oracle.analyze(*boundary)['probability']
        changed += len(set(values)) > 1
    return dict(all_boundary_tuples=4096, fixed_middle_keys=4, exact_fixed_key_cases=16384,
                all_fixed_key_counts_match=True, key_dependent_boundaries=changed)



def nondegenerate_example():
    def f(x):
        a, b, c, d, e = [(x >> i) & 1 for i in range(5)]
        return (a*c) ^ ((b*c)<<1) ^ ((d*e)<<2)
    boundary=(1,0,0,2,0,0); oracle=QuadraticFeistel(5,f); results=[]
    for middle,expected in ((0,Fraction(3,8)),(4,Fraction(1,8))):
        actual=nondegenerate=0; keys=[3,middle,7]
        for x in range(1024):
            p,q=paths(x,keys,f,5),paths(x^32,keys,f,5)
            u,v=invert(p[3]^2,keys,f,5),invert(q[3]^2,keys,f,5)
            ok=(u[0]^v[0]==32 and p[1]^q[1]==u[1]^v[1]==1 and p[2]^u[2]==q[2]^v[2]==64)
            actual+=ok; nondegenerate+=ok and len({x,x^32,u[0],v[0]})==4
        result=analyze_fixed_middle(oracle,boundary,middle)
        assert actual==nondegenerate==1024*expected and result['probability']==expected
        results.append(dict(middle_key=middle,all_inputs=1024,successes=actual,
                            nondegenerate_successes=nondegenerate,probability=str(expected),
                            overlap_rank=result['overlap_rank'],fiber_counts=result['fiber_counts']))
    return results

def main():
    sums = verify_character_sums()
    checks = [all_boundaries(lambda x: (x & 1) * (x >> 1)),
              all_boundaries(lambda x: 3 * ((x & 1) * (x >> 1))),
              all_boundaries([3,2,1,3].__getitem__)]
    example = [analyze_fixed_middle(QuadraticFeistel(2, lambda x: 3 * ((x & 1) * (x >> 1))),
                                  (1, 0, 0, 1, 0, 0), middle)['probability'] for middle in range(4)]
    assert example == [Fraction(3, 8), Fraction(3, 8), Fraction(1, 8), Fraction(1, 8)]
    report = dict(date='2026-11-21', quadratic_character_sum_checks=sums,
                  fixed_key_exhaustive=checks, two_bit_example_probabilities=list(map(str, example)),
                  all_checks_pass=True, nondegenerate_five_bit_word_example=nondegenerate_example(),
                  scope='Exact isolated retained-event probabilities, fixed middle keyword, arbitrary outer keywords. Not a full-cipher probability estimator.')
    Path(__file__).with_name('fixed_key_validation.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
