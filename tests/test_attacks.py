"""Tests for the discrete logarithm attacks.

Each attack must recover the key it was given, must report a failure rather than
a wrong key, and must cost what the theory says it costs, within a factor.
"""

import random

import pytest

from ecdlp.attacks import (
    brute_force,
    bsgs,
    kangaroo,
    pohlig_hellman,
    pollard_rho,
    solve,
)
from ecdlp.curves import SECP256K1, smooth_curve, toy_curve
from ecdlp.field import isqrt


@pytest.fixture(scope="module")
def small():
    curve = toy_curve(16, seed=1)
    k = 23117
    return curve, k, curve.mul(k, curve.g)


def test_brute_force_finds_the_key(small):
    curve, k, target = small
    result = brute_force(curve, curve.g, target, curve.n)
    assert result.k == k and result.verified
    assert result.ops == k


def test_brute_force_refuses_a_large_search():
    with pytest.raises(ValueError):
        brute_force(SECP256K1, SECP256K1.g, SECP256K1.g, SECP256K1.n)


def test_bsgs_finds_the_key(small):
    curve, k, target = small
    result = bsgs(curve, curve.g, target, curve.n)
    assert result.k == k and result.verified
    assert result.ops < 4 * isqrt(curve.n)


def test_pollard_rho_finds_the_key(small):
    curve, k, target = small
    result = pollard_rho(curve, curve.g, target, curve.n, seed=2)
    assert result.k == k and result.verified
    assert result.ops < 8 * isqrt(curve.n)


def test_kangaroo_finds_the_key(small):
    curve, k, target = small
    result = kangaroo(curve, curve.g, target, curve.n, seed=3)
    assert result.k == k and result.verified
    assert result.ops < 12 * isqrt(curve.n)


def test_attacks_agree_on_several_keys():
    curve = toy_curve(14, seed=5)
    rng = random.Random(9)
    for _ in range(4):
        k = rng.randrange(1, curve.n)
        target = curve.mul(k, curve.g)
        assert bsgs(curve, curve.g, target, curve.n).k == k
        assert pollard_rho(curve, curve.g, target, curve.n, seed=k).k == k
        assert kangaroo(curve, curve.g, target, curve.n, seed=k).k == k


def test_identity_target_is_solved_as_zero(small):
    curve, _, _ = small
    assert brute_force(curve, curve.g, None, curve.n).k == 0
    assert bsgs(curve, curve.g, None, curve.n).k == 0


def test_unreachable_target_is_not_reported_as_an_answer():
    # A point of order 6 in a subgroup of order q: no k exists, so no k may be returned.
    curve = toy_curve(12, seed=2)
    other = None
    while other is None:
        other = curve.mul(curve.n, curve.random_point())
    result = bsgs(curve, curve.g, other, curve.n)
    assert result.k is None
    assert not result.verified
    assert pollard_rho(curve, curve.g, other, curve.n, seed=1).k is None


def test_pohlig_hellman_on_a_smooth_order_curve():
    curve = smooth_curve(48, seed=4)
    k = 123456789 % curve.n
    result = pohlig_hellman(curve, curve.g, curve.mul(k, curve.g), curve.n)
    assert result.k == k and result.verified
    # Cost is set by the largest prime factor, not by sqrt(n).
    assert result.ops < 1000
    assert curve.n.bit_length() >= 40


def test_pohlig_hellman_on_a_prime_order_curve_still_works():
    curve = toy_curve(14, seed=6)
    k = 999
    result = pohlig_hellman(curve, curve.g, curve.mul(k, curve.g), curve.n)
    assert result.k == k


def test_solve_picks_pohlig_hellman_for_smooth_orders():
    curve = smooth_curve(40, seed=2)
    k = 4242
    assert solve(curve, curve.g, curve.mul(k, curve.g), curve.n).method == "pohlig-hellman"


def test_solve_refuses_a_256_bit_curve():
    with pytest.raises(ValueError, match="will not attempt"):
        solve(SECP256K1, SECP256K1.g, SECP256K1.g)


def test_solve_needs_an_order():
    from ecdlp.curves import tiny_curve

    with pytest.raises(ValueError):
        solve(tiny_curve(), (3, 6), (80, 10))


def test_attack_result_text(small):
    curve, k, target = small
    text = str(bsgs(curve, curve.g, target, curve.n))
    assert "verified" in text and str(k) in text
