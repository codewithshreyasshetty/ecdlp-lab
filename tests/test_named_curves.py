"""Structural checks and golden vectors for the standard curves.

The vectors below were produced by OpenSSL through the `cryptography` package
(ec.derive_private_key(k, ec.SECP256K1()).public_key().public_numbers()), an
implementation that shares no code with this one. They are the check that the
curve parameters and the scalar multiplication are both right, not just
self-consistent.
"""

import pytest

from ecdlp.curves import P256, SECP256K1, available, get
from ecdlp.encoding import decode, encode_compressed, encode_uncompressed
from ecdlp.field import is_prime

SECP256K1_VECTORS = [
    (
        1,
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
    (
        2,
        0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
        0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A,
    ),
    (
        3,
        0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9,
        0x388F7B0F632DE8140FE337E62A37F3566500A99934C2231B6CB9FD7584B8E672,
    ),
    (
        4,
        0xE493DBF1C10D80F3581E4904930B1404CC6C13900EE0758474FA94ABE8C4CD13,
        0x51ED993EA0D455B75642E2098EA51448D967AE33BFBDFE40CFE97BDC47739922,
    ),
    (
        5,
        0x2F8BDE4D1A07209355B4A7250A5C5128E88B84BDDC619AB7CBA8D569B240EFE4,
        0xD8AC222636E5E3D6D4DBA9DDA6C9C426F788271BAB0D6840DCA87D3AA6AC62D6,
    ),
]

P256_VECTORS = [
    (
        1,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    (
        2,
        0x7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978,
        0x07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1,
    ),
    (
        3,
        0x5ECBE4D1A6330A44C8F7EF951D4BF165E6C6B721EFADA985FB41661BC6E7FD6C,
        0x8734640C4998FF7E374B06CE1A64A2ECD82AB036384FB83D9A79B127A27D5032,
    ),
    (
        7,
        0x8E533B6FA0BF7B4625BB30667C01FB607EF9F8B8A80FEF5B300628703187B2A3,
        0x73EB1DBDE03318366D069F83A6F5900053C73633CB041B21C55E1A86C1F400B4,
    ),
]


@pytest.mark.parametrize("curve,vectors", [(SECP256K1, SECP256K1_VECTORS), (P256, P256_VECTORS)])
def test_golden_vectors(curve, vectors):
    for k, x, y in vectors:
        assert curve.mul(k, curve.g) == (x, y)


@pytest.mark.parametrize("curve", [SECP256K1, P256])
def test_structure(curve):
    assert curve.is_on_curve(curve.g)
    assert is_prime(curve.p)
    assert is_prime(curve.n)
    assert curve.n.bit_length() == 256
    assert curve.h == 1
    assert curve.mul(curve.n, curve.g) is None


def test_p256_a_is_minus_three():
    assert P256.a == P256.p - 3


@pytest.mark.parametrize("curve", [SECP256K1, P256])
def test_encoding_round_trip(curve):
    point = curve.mul(0x1234ABCD, curve.g)
    assert decode(curve, encode_uncompressed(curve, point)) == point
    assert decode(curve, encode_compressed(curve, point)) == point
    assert len(encode_compressed(curve, point)) == 33
    assert len(encode_uncompressed(curve, point)) == 65


def test_lookup_by_name():
    assert get("secp256k1") is SECP256K1
    assert get("P-256") is P256
    assert "secp256k1" in available()
    with pytest.raises(KeyError):
        get("curve25519")
    assert get("toy-12").n.bit_length() == 12
