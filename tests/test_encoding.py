"""Tests for the SEC 1 point encoding."""

import pytest

from ecdlp.curves import P256, SECP256K1, toy_curve
from ecdlp.encoding import (
    decode,
    encode_compressed,
    encode_uncompressed,
    format_point,
    point_to_hex,
)


@pytest.mark.parametrize("curve", [SECP256K1, P256])
def test_round_trip(curve):
    point = curve.mul(0xDEADBEEF, curve.g)
    assert decode(curve, encode_uncompressed(curve, point)) == point
    assert decode(curve, encode_compressed(curve, point)) == point


def test_compressed_prefix_follows_the_parity_of_y():
    point = SECP256K1.mul(3, SECP256K1.g)
    encoded = encode_compressed(SECP256K1, point)
    assert encoded[0] == (0x03 if point[1] & 1 else 0x02)


def test_infinity_is_rejected():
    with pytest.raises(ValueError):
        encode_uncompressed(SECP256K1, None)
    with pytest.raises(ValueError):
        encode_compressed(SECP256K1, None)


def test_bad_inputs_are_rejected():
    with pytest.raises(ValueError):
        decode(SECP256K1, b"")
    with pytest.raises(ValueError):
        decode(SECP256K1, b"\x05" + b"\x00" * 32)
    with pytest.raises(ValueError):
        decode(SECP256K1, b"\x02" + b"\x00" * 10)
    bad_x = b"\x02" + (5).to_bytes(32, "big")
    with pytest.raises(ValueError):
        decode(SECP256K1, bad_x)


def test_uncompressed_point_off_the_curve_is_rejected():
    point = SECP256K1.mul(5, SECP256K1.g)
    broken = encode_uncompressed(SECP256K1, (point[0], (point[1] + 1) % SECP256K1.p))
    with pytest.raises(ValueError):
        decode(SECP256K1, broken)


def test_small_curve_encoding_length():
    curve = toy_curve(16, seed=1)
    point = curve.mul(7, curve.g)
    assert len(encode_compressed(curve, point)) == 1 + (curve.p.bit_length() + 7) // 8


def test_formatting_helpers():
    assert format_point(None) == "O"
    assert point_to_hex(None) == "O"
    assert point_to_hex((1, 2)) == "(1, 2)"
    assert "..." in format_point(SECP256K1.g)
