from z3 import BitVec, BitVecVal, Concat, Extract, Or, RotateLeft, Solver
from z3 import sat, unsat

def words(x):
    return [Extract(i + 15, i, x) for i in (48, 32, 16, 0)]

def top(x):
    a, b, c, d = words(x)
    return Concat(a+b, RotateLeft(b, 5) ^ (a+b), c+d,
                  RotateLeft(d, 8) ^ (c+d))

def bottom(x):
    a, b, c, d = words(x)
    return Concat(a+d, RotateLeft(b, 7) ^ (c+b), c+b,
                  RotateLeft(d, 13) ^ (a+d))

def inv_top(x):
    s, v, t, z = words(x)
    b, d = RotateLeft(v ^ s, 11), RotateLeft(z ^ t, 8)
    return Concat(s-b, b, t-d, d)

def inv_bottom(x):
    s, v, t, z = words(x)
    b, d = RotateLeft(v ^ t, 9), RotateLeft(z ^ s, 3)
    return Concat(s-d, b, t-b, d)

def carry12(x):
    a, b, _, _ = words(x)
    return Extract(12, 12, Extract(12, 0, a & 0x0fff)
                          + Extract(12, 0, b & 0x0fff))

def check(expected, *constraints):
    solver = Solver()
    solver.add(*constraints)
    assert solver.check() == expected

x = BitVec("x", 64)
check(unsat, Or(inv_top(top(x)) != x, inv_bottom(bottom(x)) != x))
alpha, beta, gamma = (BitVecVal(v, 64) for v in
                     (0x8080580010009080, 0x4880488b80800010,
                      0xa404240004000400))
p0, p1 = top(x), top(x ^ alpha)
p2, p3 = inv_bottom(bottom(p0) ^ gamma), inv_bottom(bottom(p1) ^ gamma)
x2, x3 = inv_top(p2), inv_top(p3)
u, v = (p0 ^ p1) == beta, (p2 ^ p3) == beta
low = ((x2 ^ x3 ^ alpha) & 0x0fff0fff00000000) == 0
carry = carry12(x2) != carry12(x3)
check(sat, u)
check(sat, u, v)
check(sat, u, v, carry)
check(sat, u, v, low)
check(unsat, u, v, low, carry)
check(unsat, u, v, (x2 ^ x3) == alpha)
