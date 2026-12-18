"""Tests for the prime field helpers."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ecdlp.field import factorize, inv_mod, is_prime, isqrt, legendre, next_prime, sqrt_mod


def test_inv_mod_round_trip():
    for p in (7, 97, 2**61 - 1):
        for a in range(1, min(p, 50)):
            assert a * inv_mod(a, p) % p == 1


def test_inv_mod_rejects_zero():
    with pytest.raises(ValueError):
        inv_mod(0, 97)


@settings(max_examples=50, deadline=None)
@given(st.integers(min_value=0, max_value=96), st.integers(min_value=0, max_value=96))
def test_sqrt_mod_squares_round_trip(a, b):
    p = 97
    square = a * a % p
    root = sqrt_mod(square, p)
    assert root is not None
    assert root * root % p == square


def test_sqrt_mod_non_residue():
    assert sqrt_mod(3, 7) is None
    assert legendre(3, 7) == -1


def test_sqrt_mod_blum_integer_and_tonelli_shanks():
    for p in (11, 13, 17, 29, 97):
        for a in range(1, p):
            if legendre(a, p) == 1:
                root = sqrt_mod(a, p)
                assert root is not None and root * root % p == a


def test_is_prime_known_values():
    assert is_prime(2) and is_prime(3) and is_prime(2**61 - 1)
    assert not is_prime(1) and not is_prime(0) and not is_prime(-7)
    assert not is_prime(561)
    assert not is_prime(2**61 + 1)
    assert is_prime(2**127 - 1)


def test_next_prime():
    assert next_prime(0) == 2
    assert next_prime(2) == 2
    assert next_prime(3) == 3
    assert next_prime(4) == 5
    assert next_prime(97) == 97


def test_factorize():
    assert factorize(2**10 * 3**2 * 7) == {2: 10, 3: 2, 7: 1}
    assert factorize(97) == {97: 1}
    assert factorize(1) == {}
    with pytest.raises(ValueError):
        factorize(0)


def test_factorize_refuses_incomplete():
    big = (2**61 - 1) * (2**89 - 1)
    with pytest.raises(ValueError):
        factorize(big)


def test_isqrt():
    for n in (0, 1, 2, 3, 4, 15, 16, 17, 10**20, 10**20 + 1):
        root = isqrt(n)
        assert root * root <= n < (root + 1) * (root + 1)
    with pytest.raises(ValueError):
        isqrt(-1)
