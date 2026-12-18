"""SEC 1 point encoding: compressed and uncompressed forms.

This is how public keys travel: 0x04 || x || y for an uncompressed point, and
0x02 or 0x03 (the parity of y) || x for a compressed one, which halves the size
and costs one square root to decompress.
"""

from __future__ import annotations

from .curve import Curve, Point
from .field import sqrt_mod


def _length(curve: Curve) -> int:
    return (curve.p.bit_length() + 7) // 8


def encode_uncompressed(curve: Curve, point: Point) -> bytes:
    """Return 0x04 || x || y, or raise for the point at infinity."""
    if point is None:
        raise ValueError("the point at infinity has no SEC 1 encoding here")
    length = _length(curve)
    return b"\x04" + point[0].to_bytes(length, "big") + point[1].to_bytes(length, "big")


def encode_compressed(curve: Curve, point: Point) -> bytes:
    """Return 0x02 (even y) or 0x03 (odd y) followed by x."""
    if point is None:
        raise ValueError("the point at infinity has no SEC 1 encoding here")
    length = _length(curve)
    prefix = b"\x03" if point[1] & 1 else b"\x02"
    return prefix + point[0].to_bytes(length, "big")


def decode(curve: Curve, data: bytes) -> Point:
    """Parse a SEC 1 point, compressed or uncompressed, and check it is on the curve."""
    length = _length(curve)
    if not data:
        raise ValueError("empty point encoding")
    prefix = data[0]
    if prefix == 0x04:
        if len(data) != 1 + 2 * length:
            raise ValueError(f"uncompressed point must be {1 + 2 * length} bytes")
        x = int.from_bytes(data[1 : 1 + length], "big")
        y = int.from_bytes(data[1 + length :], "big")
        point: Point = (x, y)
        if not curve.is_on_curve(point):
            raise ValueError("decoded point is not on the curve")
        return point
    if prefix in (0x02, 0x03):
        if len(data) != 1 + length:
            raise ValueError(f"compressed point must be {1 + length} bytes")
        x = int.from_bytes(data[1:], "big")
        if x >= curve.p:
            raise ValueError("x is not a field element")
        rhs = (x * x * x + curve.a * x + curve.b) % curve.p
        root = sqrt_mod(rhs, curve.p)
        if root is None:
            raise ValueError("x is not on the curve")
        if (root & 1) != (prefix & 1):
            root = curve.p - root
        return (x, root)
    raise ValueError(f"unknown point prefix 0x{prefix:02x}")


def format_point(point: Point) -> str:
    """A short hex form for printing."""
    if point is None:
        return "O"
    text = f"{point[0]:x},{point[1]:x}"
    return text if len(text) <= 34 else text[:17] + "..." + text[-16:]


def point_to_hex(point: Point | None) -> str:
    """Full hex form, for copying into a test vector."""
    if point is None:
        return "O"
    return f"({point[0]:x}, {point[1]:x})"
