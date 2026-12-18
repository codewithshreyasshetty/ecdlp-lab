"""Modular arithmetic for prime fields.

Everything here works on plain Python ints, which are arbitrary precision, so
the code is correct for any prime that fits in memory. It is not constant time:
see docs/security.md.
"""

from __future__ import annotations


def inv_mod(a: int, p: int) -> int:
    """Return a^-1 mod p by the extended Euclidean algorithm.

    Raises ValueError when a is 0 modulo p, so a caller cannot silently get a
    wrong point out of a degenerate addition.
    """
    a %= p
    if a == 0:
        raise ValueError("0 has no inverse modulo p")
    old_r, r = a, p
    old_s, s = 1, 0
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ValueError(f"{a} is not invertible modulo {p}")
    return old_s % p


def legendre(a: int, p: int) -> int:
    """Return 1 if a is a non-zero quadratic residue, -1 if not, 0 if a = 0."""
    a %= p
    if a == 0:
        return 0
    r = pow(a, (p - 1) // 2, p)
    return 1 if r == 1 else -1


def sqrt_mod(a: int, p: int) -> int | None:
    """Return one square root of a modulo an odd prime p, or None if none exists.

    Tonelli-Shanks, with the p = 3 (mod 4) shortcut first.
    """
    a %= p
    if a == 0:
        return 0
    if legendre(a, p) != 1:
        return None
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)
    # Write p - 1 = q * 2^s with q odd.
    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1
    # Find a quadratic non-residue to build the 2^s-th root of unity.
    z = 2
    while legendre(z, p) != -1:
        z += 1
    m = s
    c = pow(z, q, p)
    t = pow(a, q, p)
    r = pow(a, (q + 1) // 2, p)
    while t != 1:
        # Find the smallest i with t^(2^i) = 1.
        i = 0
        t2 = t
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
            if i == m:
                return None
        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = b * b % p
        t = t * c % p
        r = r * b % p
    return r


def is_prime(n: int) -> bool:
    """Deterministic Miller-Rabin for n < 3.3e24, and a strong test above that.

    The bases below are the standard deterministic set for 64-bit inputs; for
    larger n this is a probable-prime test, which is enough for the toy curve
    generator and is documented as such.
    """
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in small:
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def next_prime(n: int) -> int:
    """Return the smallest prime greater than or equal to n."""
    if n <= 2:
        return 2
    n |= 1
    while not is_prime(n):
        n += 2
    return n


def factorize(n: int, limit: int = 1_000_000) -> dict[int, int]:
    """Trial-division factorisation, for the small and smooth numbers here.

    Returns {prime: exponent}. Raises ValueError when a factor above `limit`
    is left over, rather than returning a half-finished factorisation that a
    caller might mistake for complete.
    """
    if n < 1:
        raise ValueError("factorize needs a positive integer")
    factors: dict[int, int] = {}
    for p in (2, 3):
        while n % p == 0:
            factors[p] = factors.get(p, 0) + 1
            n //= p
    d = 5
    step = 2
    while d * d <= n and d <= limit:
        while n % d == 0:
            factors[d] = factors.get(d, 0) + 1
            n //= d
        d += step
        step = 6 - step
    if n > 1:
        if n <= limit * limit or is_prime(n):
            factors[n] = factors.get(n, 0) + 1
        else:
            raise ValueError(f"factorization incomplete: {n} is composite above the limit")
    return factors


def isqrt(n: int) -> int:
    """Integer square root, without importing math for a one-liner."""
    if n < 0:
        raise ValueError("isqrt of a negative number")
    if n == 0:
        return 0
    x = 1 << ((n.bit_length() + 1) // 2)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            return x
        x = y
