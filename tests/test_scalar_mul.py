"""Tests for the four scalar multiplication algorithms and their cost model."""

import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ecdlp.curve import Curve
from ecdlp.curves import SECP256K1, tiny_curve, toy_curve
from ecdlp.scalar_mul import (
    FixedBaseTable,
    OpCounter,
    batch_to_affine,
    double_and_add,
    montgomery_ladder,
    naive_mul,
    to_affine,
    wnaf_digits,
    wnaf_mul,
)


@pytest.fixture(scope="module")
def curve():
    return toy_curve(18, seed=3)


def test_methods_agree_on_random_scalars(curve):
    rng = random.Random(7)
    table = FixedBaseTable(curve, curve.g, width=5)
    for _ in range(25):
        k = rng.randrange(1, curve.n)
        expected = double_and_add(curve, k, curve.g)
        assert montgomery_ladder(curve, k, curve.g) == expected
        assert wnaf_mul(curve, k, curve.g) == expected
        assert table.mul(k) == expected


def test_edge_scalars(curve):
    for k in (0, 1, 2, curve.n - 1, curve.n, curve.n + 1):
        results = {
            double_and_add(curve, k, curve.g),
            montgomery_ladder(curve, k, curve.g),
            wnaf_mul(curve, k, curve.g),
        }
        assert len(results) == 1
    assert double_and_add(curve, 0, curve.g) is None
    assert double_and_add(curve, curve.n, curve.g) is None


def test_negative_scalars(curve):
    k = 1234
    positive = double_and_add(curve, k, curve.g)
    assert double_and_add(curve, -k, curve.g) == curve.neg(positive)
    assert montgomery_ladder(curve, -k, curve.g) == curve.neg(positive)
    assert wnaf_mul(curve, -k, curve.g) == curve.neg(positive)
    assert FixedBaseTable(curve, curve.g, width=4).mul(-k) == curve.neg(positive)


def test_naive_matches_binary_method(curve):
    for k in range(20):
        assert naive_mul(curve, k, curve.g) == double_and_add(curve, k, curve.g)


def test_infinity_and_zero_are_handled():
    curve = tiny_curve()
    for method in ("double-and-add", "ladder", "wnaf"):
        assert curve.mul(5, None, method=method) is None
        assert curve.mul(0, (3, 6), method=method) is None


def test_wnaf_digits_properties():
    for k in range(1, 200):
        digits = wnaf_digits(k, 5)
        assert all(d == 0 or (d % 2 and abs(d) < 16) for d in digits)
        total = sum(d * (1 << i) for i, d in enumerate(digits))
        assert total == k


def test_wnaf_digits_rejects_negative():
    with pytest.raises(ValueError):
        wnaf_digits(-1, 5)


def test_ladder_cost_is_one_double_and_one_add_per_bit(curve):
    counter = OpCounter()
    k = 0b1011011101
    montgomery_ladder(curve, k, curve.g, counter)
    assert counter.doubles == k.bit_length()
    assert counter.adds == k.bit_length()


def test_fixed_base_needs_no_doublings(curve):
    table = FixedBaseTable(curve, curve.g, width=6)
    counter = OpCounter()
    table.mul(curve.n - 2, counter)
    assert counter.doubles == 0
    assert counter.adds > 0
    assert counter.adds <= len(table)


def test_fixed_base_is_cheaper_than_the_ladder(curve):
    table = FixedBaseTable(curve, curve.g, width=8)
    ladder_counter = OpCounter()
    montgomery_ladder(curve, curve.n - 3, curve.g, ladder_counter)
    fixed_counter = OpCounter()
    table.mul(curve.n - 3, fixed_counter)
    assert fixed_counter.total < ladder_counter.total


def test_wnaf_saves_additions_over_double_and_add(curve):
    rng = random.Random(11)
    binary = OpCounter()
    windowed = OpCounter()
    for _ in range(5):
        k = rng.randrange(1, curve.n)
        double_and_add(curve, k, curve.g, binary)
        wnaf_mul(curve, k, curve.g, counter=windowed)
    assert windowed.adds < binary.adds


def test_unknown_method_is_rejected(curve):
    with pytest.raises(ValueError):
        curve.mul(3, curve.g, method="quantum")


def test_fixed_base_requires_a_table(curve):
    with pytest.raises(ValueError):
        curve.mul(3, curve.g, method="fixed-base")


def test_batch_normalisation_matches_single(curve):
    from ecdlp.scalar_mul import INFINITY, jac_add_affine

    point = (curve.g[0], curve.g[1], 1)
    jacobian = [point]
    for _ in range(4):
        jacobian.append(jac_add_affine(curve, jacobian[-1], curve.g))
    jacobian.append(INFINITY)
    batched = batch_to_affine(curve, jacobian)
    single = [to_affine(curve, item) for item in jacobian]
    assert batched == single


@settings(max_examples=20, deadline=None)
@given(st.integers(min_value=0, max_value=2**20))
def test_secp256k1_methods_agree(k):
    point = double_and_add(SECP256K1, k, SECP256K1.g)
    assert wnaf_mul(SECP256K1, k, SECP256K1.g) == point
    assert montgomery_ladder(SECP256K1, k, SECP256K1.g) == point


def test_a_curve_without_a_known_order_still_multiplies():
    curve = Curve(101, 0, 7)
    point = curve.random_point()
    assert curve.mul(3, point, method="double-and-add") == curve.add(curve.add(point, point), point)
