"""Exact isolated three-round counts for a fixed middle keyword.

This research extension eliminates the first middle right word, then counts
quadratic functions on the joint affine left-word space. The exponential
parameter is the intersection dimension of the upper/lower derivative row
spaces, not the word size. Quadratic Boolean character sums and Walsh inversion
are standard; see Carlet, Boolean Functions for Cryptography and Coding Theory,
Section5.2, https://www.math.univ-paris13.fr/~carlet/book-fcts-Bool-vect-crypt-codes.pdf.
No general fixed-key/full-cipher probability framework is claimed new.
"""
from fractions import Fraction


def affine_space(rows, width):
    """Return an RREF system, particular solution and kernel basis over GF(2)."""
    work = [mask | (rhs << width) for mask, rhs in rows]
    rank = 0
    pivots = []
    for column in range(width):
        selected = next((j for j in range(rank, len(work)) if work[j] >> column & 1), None)
        if selected is None:
            continue
        work[rank], work[selected] = work[selected], work[rank]
        for j in range(len(work)):
            if j != rank and work[j] >> column & 1:
                work[j] ^= work[rank]
        pivots.append(column)
        rank += 1
    mask = (1 << width) - 1
    if any(not row & mask and row >> width for row in work):
        return None
    basis_rows = [(row & mask, row >> width) for row in work[:rank]]
    particular = sum(rhs << column for (_, rhs), column in zip(basis_rows, pivots))
    kernel = []
    for column in range(width):
        if column in pivots:
            continue
        vector = 1 << column
        for (row, _), pivot in zip(basis_rows, pivots):
            vector |= ((row >> column) & 1) << pivot
        kernel.append(vector)
    return dict(rows=basis_rows, rank=rank, particular=particular, kernel=kernel)


def quadratic_character_sum(constant, linear, adjacency):
    """Return sum(-1)**q(x) exactly for a scalar quadratic ANF.

    ``adjacency`` is a symmetric zero-diagonal bit-mask matrix of quadratic
    coefficients. Eliminating a pair uses sum_{x,y}(-1)^(xy+xA+yB)=2(-1)^(AB).
    """
    rows = list(adjacency)
    active = (1 << len(rows)) - 1
    multiplier = 1
    while True:
        first = next((i for i in range(len(rows)) if active >> i & 1 and rows[i] & active), None)
        if first is None:
            if linear & active:
                return 0
            return (-1 if constant else 1) * multiplier * (1 << active.bit_count())
        second = (rows[first] & active & -(rows[first] & active)).bit_length() - 1
        remaining = active & ~(1 << first | 1 << second)
        a, b = rows[first] & remaining, rows[second] & remaining
        u, v = linear >> first & 1, linear >> second & 1
        constant ^= u & v
        linear ^= (b if u else 0) ^ (a if v else 0) ^ (a & b)
        linear &= remaining
        for i in range(len(rows)):
            if remaining >> i & 1:
                rows[i] ^= (b if a >> i & 1 else 0) ^ (a if b >> i & 1 else 0)
                rows[i] &= remaining
        active = remaining
        multiplier *= 2


def _histogram(function, particular, kernel, output_bits):
    def evaluate(value):
        return function(value)
    constant = evaluate(particular)
    singleton = [evaluate(particular ^ vector) for vector in kernel]
    linear = [value ^ constant for value in singleton]
    pairs = [(i, j, evaluate(particular ^ a ^ b) ^ singleton[i] ^ singleton[j] ^ constant)
             for i, a in enumerate(kernel) for j, b in enumerate(kernel) if i < j]
    spectrum = []
    for selector in range(1 << output_bits):
        c = (constant & selector).bit_count() & 1
        l = sum(((value & selector).bit_count() & 1) << i for i, value in enumerate(linear))
        adjacency = [0] * len(kernel)
        for i, j, value in pairs:
            if (value & selector).bit_count() & 1:
                adjacency[i] |= 1 << j
                adjacency[j] |= 1 << i
        spectrum.append(quadratic_character_sum(c, l, adjacency))
    stride = 1
    while stride < len(spectrum):
        for block in range(0, len(spectrum), 2 * stride):
            for j in range(block, block + stride):
                a, b = spectrum[j], spectrum[j + stride]
                spectrum[j], spectrum[j + stride] = a + b, a - b
        stride *= 2
    size = 1 << output_bits
    assert all(value >= 0 and value % size == 0 for value in spectrum)
    return [value // size for value in spectrum]


def analyze_fixed_middle(oracle, boundary, middle_key, max_overlap=12):
    """Return an exact fixed-key isolated-window probability and key-class counts.

    ``oracle`` is the quadratic Feistel rank analyzer; ``boundary`` gives its
    six words(alpha,beta,gamma,c,d,e). ``middle_key`` is the actual w-bit middle
    keyword; first/last keywords may be arbitrary fixed values. Data input is
    uniform, with no conditioning on outer paths. Returning quartets are included.
    ``max_overlap`` caps the exponential row-space intersection dimension.

    Return exact Fraction ``probability``, compatibility, derivative intersection
    masks and all quadratic-map fiber sizes on the joint affine L-space. Cost is
    O(w^2*T_f + 2^d*w^3 + d*2^d), d=r_upper+r_lower-r_stacked. This does not count
    a whole cipher, infer a function's degree or claim a literature record.
    """
    width = oracle.word_bits
    if not isinstance(middle_key, int) or not 0 <= middle_key < 1 << width:
        raise ValueError('middle_key must be a word-sized integer')
    result = oracle.analyze(*boundary)
    if not result['compatible']:
        return dict(compatible=False, probability=Fraction(0), obstruction='free_key_event_inconsistent')
    upper, lower, joint = [affine_space(result['systems'][name]['rows'], width)
                           for name in ('upper', 'lower', 'joint')]
    rows = upper['rows'] + lower['rows']
    relations = affine_space([(sum(((row >> bit) & 1) << j for j, (row, _) in enumerate(rows)), 0)
                              for bit in range(width)], len(rows))['kernel']
    overlap = len(relations)
    if overlap > max_overlap:
        raise ValueError(f'Row-space overlap {overlap} exceeds cap {max_overlap}')
    masks, constants = [], []
    for relation in relations:
        word = rhs = 0
        for j, (row, value) in enumerate(rows):
            if relation >> j & 1:
                rhs ^= value
                if j < len(upper['rows']):
                    word ^= row
        masks.append(word)
        constants.append(rhs)
    def projected(value):
        output = oracle.function(value)
        return sum(((row & output).bit_count() & 1) << j for j, row in enumerate(masks))
    counts = _histogram(projected, joint['particular'], joint['kernel'], overlap)
    target = sum((rhs ^ ((row & middle_key).bit_count() & 1)) << j
                 for j, (row, rhs) in enumerate(zip(masks, constants)))
    stacked_rank = len(rows) - overlap
    probability = Fraction(counts[target], 1 << (width + stacked_rank))
    assert sum(counts) == 1 << len(joint['kernel'])
    return dict(compatible=probability > 0, probability=probability,
                overlap_rank=overlap, stacked_rank=stacked_rank,
                joint_rank=joint['rank'], key_target=target,
                common_rows=masks, target_constants=constants, fiber_counts=counts,
                free_key_probability=Fraction(1, 1 << result['rank']))
