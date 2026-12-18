"""Named curves and generated toy curves.

Two standard 256-bit curves are here so the scalar multiplication numbers are
about something real: secp256k1 (Bitcoin, Ethereum) and P-256 (NIST, TLS).
Their parameters are checked in the test suite: the generator is on the curve,
n is prime, n * G is the identity, and the constants match an independent
implementation (see tests/test_named_curves.py).

The toy curves are for the attacks. No algorithm here comes close to attacking
a 256-bit curve, so measuring them needs curves small enough to finish:

* ``toy_curve``: y^2 = x^3 + b with p = 2q - 1, p = 2 (mod 3) and q prime.
  For such p the map x -> x^3 is a bijection, so the group has exactly
  p + 1 = 2q points, and any point doubled lands in the prime-order subgroup of
  order q. These curves are supersingular, which makes them additionally weak
  to the MOV/SSSA attacks; that does not help the generic algorithms measured
  here, but it is another reason a toy curve is not a security model.
* ``smooth_curve``: p + 1 is a product of small primes, so the group order is
  smooth and Pohlig-Hellman solves the discrete logarithm in time set by the
  largest prime factor rather than the square root of the group order. Real
  curves are chosen with prime order precisely to avoid this.
"""

from __future__ import annotations

import random

from .curve import Curve, Point
from .field import factorize, is_prime

# secp256k1: y^2 = x^3 + 7 over F_p, from SEC 2 v2.
SECP256K1 = Curve(
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    g=(
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
    h=1,
    name="secp256k1",
)

# P-256 / secp256r1: y^2 = x^3 - 3x + b over F_p, from SEC 2 v2.
P256 = Curve(
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    g=(
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    h=1,
    name="P-256",
)

NAMED = {"secp256k1": SECP256K1, "P-256": P256, "p256": P256, "secp256r1": P256}


def tiny_curve() -> Curve:
    """A tiny curve for hand checks and doctests: y^2 = x^3 + 2x + 3 over F_97."""
    return Curve(97, 2, 3, name="tiny (p=97)")


def toy_curve(bits: int = 24, seed: int = 0) -> Curve:
    """A curve with a prime-order subgroup of about `bits` bits.

    p = 6q - 1 with q prime: then p = 2 (mod 3), so the group has exactly p + 1
    = 6q points, and multiplying any point by the cofactor 6 lands it in the
    prime-order subgroup of order q. `bits` is the size of q, so the subgroup is
    the size that matters to the attacks.
    """
    if bits < 6:
        raise ValueError("bits must be at least 6")
    rng = random.Random(seed)
    while True:
        q = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if not is_prime(q):
            continue
        p = 6 * q - 1
        if is_prime(p):
            break
    b = 7 % p
    base_curve = Curve(p, 0, b, name=f"toy {bits}-bit")
    point: Point = None
    while point is None:
        point = base_curve.mul(6, base_curve.random_point(rng), method="double-and-add")
    if base_curve.mul(q, point, method="double-and-add") is not None:
        raise AssertionError("toy curve construction produced a point of the wrong order")
    return Curve(p, 0, b, n=q, g=point, h=6, name=f"toy {bits}-bit")


def smooth_curve(bits: int = 48, seed: int = 0) -> Curve:
    """A curve whose group order is a product of small primes.

    Built by choosing a smooth m and setting p = 2m - 1 with p = 2 (mod 3), so
    the group order is p + 1 = 2m. The generator is the point of largest order
    among a few random ones, so Pohlig-Hellman has a real subgroup to work in.
    """
    if bits < 12:
        raise ValueError("bits must be at least 12")
    rng = random.Random(seed)
    while True:
        m = 6
        while m.bit_length() < bits - 1:
            m *= rng.choice([3, 5, 7, 11, 13])
        p = 2 * m - 1
        if p % 3 == 2 and is_prime(p):
            break
    b = 5 % p
    base_curve = Curve(p, 0, b, name=f"smooth {bits}-bit")
    factors = factorize(2 * m)
    best: Point = None
    best_order = 1
    for _ in range(20):
        candidate = base_curve.mul(2, base_curve.random_point(rng), method="double-and-add")
        if candidate is None:
            continue
        order = 2 * m
        for prime in factors:
            while order % prime == 0 and base_curve.mul(order // prime, candidate) is None:
                order //= prime
        if order > best_order:
            best, best_order = candidate, order
    if best is None:
        raise AssertionError("smooth curve construction found no usable point")
    return Curve(p, 0, b, n=best_order, g=best, h=(2 * m) // best_order, name=f"smooth {bits}-bit")


def available() -> list[str]:
    """Names accepted by :func:`get`."""
    return sorted(NAMED)


def get(name: str) -> Curve:
    """Look up a named curve, or build one from a "toy-N" / "smooth-N" name."""
    if name in NAMED:
        return NAMED[name]
    if name.startswith("toy-"):
        return toy_curve(int(name[4:]))
    if name.startswith("smooth-"):
        return smooth_curve(int(name[7:]))
    raise KeyError(f"unknown curve {name!r}; known: {', '.join(available())}, toy-N, smooth-N")
