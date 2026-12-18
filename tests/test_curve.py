"""Tests for the group law on short Weierstrass curves."""

import pytest

from ecdlp.curve import Curve
from ecdlp.curves import tiny_curve, toy_curve


def test_identity_and_inverse():
    curve = tiny_curve()
    for point in curve.points():
        assert curve.add(point, None) == point
        assert curve.add(None, point) == point
        assert curve.add(point, curve.neg(point)) is None


def test_group_is_abelian_and_associative():
    curve = tiny_curve()
    points = list(curve.points())
    for a in points[:14]:
        for b in points[:14]:
            assert curve.add(a, b) == curve.add(b, a)
            for c in points[:4]:
                assert curve.add(curve.add(a, b), c) == curve.add(a, curve.add(b, c))


def test_doubling_and_negation():
    curve = tiny_curve()
    point = (3, 6)
    assert curve.add(point, point) == curve.double(point)
    assert curve.neg(curve.neg(point)) == point


def test_point_count_of_a_j0_curve():
    # For p = 2 (mod 3), y^2 = x^3 + b has exactly p + 1 points.
    p = 101
    assert p % 3 == 2
    curve = Curve(p, 0, 7)
    assert len(list(curve.points())) == p + 1


def test_is_on_curve_rejects_bad_points():
    curve = tiny_curve()
    assert curve.is_on_curve(None)
    assert curve.is_on_curve((3, 6))
    assert not curve.is_on_curve((3, 7))
    assert not curve.is_on_curve((curve.p, 0))
    assert not curve.is_on_curve((-1, 0))


def test_singular_curve_is_rejected():
    # y^2 = x^3 + 1 over F_7 has 4a^3 + 27b^2 = 27 = 6 != 0; y^2 = x^3 is singular.
    with pytest.raises(ValueError):
        Curve(7, 0, 0)


def test_non_prime_modulus_is_rejected():
    with pytest.raises(ValueError):
        Curve(15, 1, 1)


def test_generator_must_be_on_curve():
    with pytest.raises(ValueError):
        Curve(97, 2, 3, n=5, g=(3, 7))


def test_order_of_point():
    curve = toy_curve(14)
    assert curve.order_of(None) == 1
    assert curve.order_of(curve.g) == curve.n


def test_order_of_needs_a_known_order():
    with pytest.raises(ValueError):
        tiny_curve().order_of((3, 6))


def test_random_point_is_on_curve():
    curve = toy_curve(12)
    for _ in range(20):
        assert curve.is_on_curve(curve.random_point())


def test_points_guard_for_large_curves():
    with pytest.raises(ValueError):
        list(toy_curve(14).points())


def test_curve_equality_and_hash():
    assert tiny_curve() == tiny_curve()
    assert tiny_curve() != toy_curve(10)
    assert len({tiny_curve(), tiny_curve()}) == 1
