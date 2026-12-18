"""ecdlp-lab: a small, tested lab for elliptic curve scalar multiplication and ECDLP.

It computes k * P quickly, and it measures the attacks that recover k from P and
Q = k * P on curves small enough for the attack to finish. It does not break
real keys: no algorithm here gets near a 256-bit curve, and the README says so.
"""

from .attacks import (
    AttackResult,
    brute_force,
    bsgs,
    kangaroo,
    pohlig_hellman,
    pollard_rho,
    solve,
)
from .curve import Curve, Point
from .curves import NAMED, P256, SECP256K1, get, smooth_curve, tiny_curve, toy_curve
from .encoding import decode, encode_compressed, encode_uncompressed, format_point
from .field import inv_mod, is_prime, sqrt_mod
from .scalar_mul import (
    FixedBaseTable,
    OpCounter,
    double_and_add,
    montgomery_ladder,
    naive_mul,
    wnaf_mul,
)

__version__ = "0.1.0"

__all__ = [
    "NAMED",
    "P256",
    "SECP256K1",
    "AttackResult",
    "Curve",
    "FixedBaseTable",
    "OpCounter",
    "Point",
    "brute_force",
    "bsgs",
    "decode",
    "double_and_add",
    "encode_compressed",
    "encode_uncompressed",
    "format_point",
    "get",
    "inv_mod",
    "is_prime",
    "kangaroo",
    "montgomery_ladder",
    "naive_mul",
    "pohlig_hellman",
    "pollard_rho",
    "smooth_curve",
    "solve",
    "sqrt_mod",
    "tiny_curve",
    "toy_curve",
    "wnaf_mul",
]
