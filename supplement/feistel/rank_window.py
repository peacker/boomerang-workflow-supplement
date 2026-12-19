"""Exact three-round retained-event oracle for quadratic XOR-Feistel functions.

This research prototype assumes f: GF(2)^w -> GF(2)^w has algebraic degree at
most two. It tests four boundary differences for three consecutive Feistel
rounds with independent shared round keys. UNSAT is key independent; SAT
constructs a free-round-key witness, not a master-key-schedule witness.
Novelty relative to existing FBCT and multi-round switch results is under audit.
"""

from dataclasses import dataclass
from typing import Callable


def affine_system(function, target, input_bits, output_bits):
    """Encode g(x)=target from zero and basis evaluations; g must be affine."""
    offset = function(0) ^ target
    columns = [function(1 << i) ^ function(0) for i in range(input_bits)]
    return [
        (
            sum(((column >> j) & 1) << i for i, column in enumerate(columns)),
            (offset >> j) & 1,
        )
        for j in range(output_bits)
    ]


def eliminate(rows):
    """Return rank, consistency, one solution, and an XOR contradiction mask."""
    basis = {}
    contradiction = None
    for index, (mask, rhs) in enumerate(rows):
        proof = 1 << index
        while mask:
            pivot = mask.bit_length() - 1
            if pivot not in basis:
                basis[pivot] = (mask, rhs, proof)
                break
            row, value, certificate = basis[pivot]
            mask ^= row
            rhs ^= value
            proof ^= certificate
        if mask == 0 and rhs:
            contradiction = proof
    solution = 0
    for pivot in sorted(basis):
        mask, rhs, _ = basis[pivot]
        solution |= (rhs ^ ((mask & solution).bit_count() & 1)) << pivot
    return dict(
        rank=len(basis),
        consistent=contradiction is None,
        solution=solution if contradiction is None else None,
        contradiction=contradiction,
    )


@dataclass(frozen=True)
class QuadraticFeistel:
    """Analyze H_k(L,R)=(R XOR f(L) XOR k,L) on two w-bit words.

    ``function`` must be quadratic (affine functions are allowed) and return a
    w-bit integer. The oracle neither assumes that f is invertible nor treats
    an arbitrary black-box function as proven quadratic.
    """

    word_bits: int
    function: Callable[[int], int]

    def derivative(self, a, x):
        return self.function(x ^ a) ^ self.function(x)

    def polar(self, a, b):
        return self.derivative(a, b) ^ self.derivative(a, 0)

    def analyze(self, alpha, beta, gamma, c, d, e):
        """Test the retained window (a,b)->(g,a), (c,d)->(e,c).

        Upper differences are fixed before/after round 0 on both upper pairs.
        Lower differences are fixed after rounds 1/2 on both lower pairs.
        The middle event is a full returning quartet. All three round keys
        are shared across paths but otherwise freely chosen.

        Returns a constant closure obstruction or three affine systems. If
        consistent, their total rank gives the exact event probability over
        uniform input and independent uniform round keys, and the selected
        base words reconstruct a genuine witness. This is not a probability
        for a surrounding characteristic or a fixed master key.
        """
        w = self.word_bits
        if any(
            not isinstance(v, int) or v < 0 or v >= 1 << w
            for v in (alpha, beta, gamma, c, d, e)
        ):
            raise ValueError("Differences must fit the word size")
        closure = self.polar(gamma, d)
        if closure:
            return dict(
                compatible=False,
                obstruction="middle_second_derivative",
                nonzero_word=closure,
                probability=0.0,
            )
        functions = [
            ("upper", lambda r: self.derivative(alpha, r), gamma ^ beta, w),
            ("lower", lambda y: self.derivative(c, y), e ^ d, w),
            (
                "joint",
                lambda l: self.polar(alpha, c ^ self.derivative(d, l))
                | (self.polar(c, alpha ^ self.derivative(gamma, l)) << w),
                0,
                2 * w,
            ),
        ]
        systems = {}
        for name, function, target, width in functions:
            rows = affine_system(function, target, w, width)
            systems[name] = dict(rows=rows, **eliminate(rows))
        compatible = all(s["consistent"] for s in systems.values())
        result = dict(
            compatible=compatible,
            systems=systems,
            probability=0.0,
            event="retained_three_round_window",
        )
        if compatible:
            rank = sum(s["rank"] for s in systems.values())
            l, r, y = [
                systems[name]["solution"] for name in ("joint", "upper", "lower")
            ]
            result.update(
                rank=rank,
                probability=2.0**-rank,
                witness=dict(
                    input=(r << w) | (l ^ self.function(r)),
                    keys=[0, y ^ r ^ self.function(l), 0],
                    middle_left=l,
                    middle_right=r,
                    next_left=y,
                ),
            )
        return result
