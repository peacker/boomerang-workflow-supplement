"""Independent ChaCha permutation quartet check, without feed-forward or state restrictions."""

import json, math
from pathlib import Path
import numpy as np

MASK = (1 << 32) - 1
COLUMNS = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15))
DIAGONALS = ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))


def rol(x, r):
    return ((x << r) | (x >> (32 - r))) & MASK


def ror(x, r):
    return ((x >> r) | (x << (32 - r))) & MASK


def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK
    s[d] = rol(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = rol(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK
    s[d] = rol(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = rol(s[b] ^ s[c], 7)


def inverse_qr(s, a, b, c, d):
    s[b] = ror(s[b], 7) ^ s[c]
    s[c] = (s[c] - s[d]) & MASK
    s[d] = ror(s[d], 8) ^ s[a]
    s[a] = (s[a] - s[b]) & MASK
    s[b] = ror(s[b], 12) ^ s[c]
    s[c] = (s[c] - s[d]) & MASK
    s[d] = ror(s[d], 16) ^ s[a]
    s[a] = (s[a] - s[b]) & MASK


def apply(state, rounds=4, inverse=False):
    s = state.copy()
    for r in reversed(range(rounds)) if inverse else range(rounds):
        groups = DIAGONALS if r % 2 else COLUMNS
        for ids in groups:
            (inverse_qr if inverse else qr)(s, *ids)
    return s


def words(value):
    return np.array(
        [(value >> (32 * (15 - i))) & MASK for i in range(16)], dtype=np.int64
    )


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--samples", type=int, default=1 << 20)
    parser.add_argument("--seed", type=int, default=20261119)
    args = parser.parse_args()
    kat = np.array([0x11111111, 0x01020304, 0x9B8D6F43, 0x01234567], dtype=np.int64)
    qr(kat, 0, 1, 2, 3)
    assert list(kat) == [0xEA2A92F4, 0xCB1CF8CE, 0x4581472E, 0x5881C4BB]
    inverse_qr(kat, 0, 1, 2, 3)
    assert list(kat) == [0x11111111, 0x01020304, 0x9B8D6F43, 0x01234567]
    candidate = json.loads(args.candidate.read_text())
    delta = words(int(candidate["upper_plaintext"], 16))[:, None]
    nabla = words(int(candidate["lower_cipher_output_15_12"], 16))[:, None]
    rng = np.random.default_rng(args.seed)
    count = 0
    for start in range(0, args.samples, 1 << 15):
        n = min(1 << 15, args.samples - start)
        x = rng.integers(0, 1 << 32, size=(16, n), dtype=np.int64)
        assert np.array_equal(apply(apply(x), inverse=True), x)
        x3 = apply(apply(x) ^ nabla, inverse=True)
        x4 = apply(apply(x ^ delta) ^ nabla, inverse=True)
        count += int(np.count_nonzero(np.all((x3 ^ x4) == delta, axis=0)))
    p = count / args.samples
    z = 1.959963984540054
    centre = (p + z * z / (2 * args.samples)) / (1 + z * z / args.samples)
    radius = (
        z
        * math.sqrt(p * (1 - p) / args.samples + z * z / (4 * args.samples**2))
        / (1 + z * z / args.samples)
    )
    print(
        json.dumps(
            dict(
                samples=args.samples,
                seed=args.seed,
                rounds=4,
                setting="unrestricted512-bit permutation, no feed-forward",
                delta_words=[hex(int(x)) for x in delta[:, 0]],
                nabla_words=[hex(int(x)) for x in nabla[:, 0]],
                successes=count,
                probability=p,
                weight=-math.log2(p) if p else None,
                wilson95=[centre - radius, centre + radius],
                archived_weight=candidate["weight"],
                archived_log=candidate["path"],
            )
        )
    )


if __name__ == "__main__":
    main()
