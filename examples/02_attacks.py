"""Recover k from P and Q = k*P, at sizes where the attacks can finish.

python examples/02_attacks.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ecdlp.attacks import bsgs, kangaroo, pohlig_hellman, pollard_rho, solve
from ecdlp.curves import SECP256K1, smooth_curve, toy_curve
from ecdlp.field import factorize, isqrt

k = 987654

for bits in (16, 20, 24):
    curve = toy_curve(bits, seed=1)
    target = curve.mul(k % curve.n, curve.g)
    print(f"order {curve.n.bit_length()} bits, sqrt(n) = {isqrt(curve.n):,}, k = {k % curve.n}")
    for name, function in (
        ("baby-step giant-step", lambda c, t: bsgs(c, c.g, t, c.n)),
        ("Pollard's rho", lambda c, t: pollard_rho(c, c.g, t, c.n, seed=1)),
        ("kangaroo", lambda c, t: kangaroo(c, c.g, t, c.n, seed=1)),
    ):
        result = function(curve, target)
        print(
            f"  {name:22s} {result.ops:6,} group ops  {result.seconds:.3f}s  "
            f"k = {result.k}  {'verified' if result.verified else 'NOT VERIFIED'}"
        )
    print()

print("A smooth order collapses however many bits it has:")
smooth = smooth_curve(96, seed=3)
factors = factorize(smooth.n)
result = pohlig_hellman(smooth, smooth.g, smooth.mul(k, smooth.g), smooth.n)
print(
    f"  {smooth.n.bit_length()}-bit order, largest prime factor {max(factors):,}: "
    f"{result.ops} group ops, {result.seconds:.3f}s, k = {result.k}"
)

print()
print("And a real curve:")
try:
    solve(SECP256K1, SECP256K1.g, SECP256K1.g)
except ValueError as error:
    print(f"  {error}")
