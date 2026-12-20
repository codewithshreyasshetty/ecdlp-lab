"""What the best known attack on a curve costs, and what that answer is worth.

``estimate`` answers one question about a curve: given its parameters, what does
the cheapest published attack on its discrete logarithm cost? It shows the
arithmetic instead of printing a bare number, and it prints beside the number
the sentence that makes the number usable: this is the best known attack, not
the best possible attack.

The order ``n`` is the input everything rests on. Pohlig-Hellman reduces the
discrete log to the largest prime factor of ``n``, so that factor, not ``n``,
sets the cost. When the order is missing, or cannot be factored, or the
parameters fail Hasse's bound, the honest answer is "unknown", and that is what
this module returns: it never substitutes a guess for a computation.

The spec is in docs/estimate.md.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from .curve import Curve, Point
from .field import is_prime, isqrt, legendre

CAVEAT = (
    "This is the best known attack, not the best possible attack. A curve that comes "
    "out fine here is not proven safe: it means no published attack in this lab's model "
    "beats the generic bound, and nothing here rules out a better one. Nothing in this "
    "lab recovers a real key."
)

# How far the search for the embedding degree goes before it reports "more than
# this". Past a few hundred the MOV transfer is irrelevant in practice, so the
# exact value stops being worth the arithmetic.
MOV_LIMIT = 1000
# Embedding degrees at or below this are treated as a break. Supersingular
# curves land at k <= 6; the ordinary curves used in practice land far above.
MOV_BREAK_DEGREE = 20
# Largest field this module counts points in by hand. Counting every
# x-coordinate is exact, and it takes about a second at this size.
COUNT_LIMIT = 20_000
# Trial-division limit when factoring the order.
FACTOR_LIMIT = 1_000_000

FINE_MIN_BITS = 100.0
WEAK_MIN_BITS = 80.0

FINE = "fine"
WEAK = "weak"
BROKEN = "broken"
UNKNOWN = "unknown"

VERDICTS = (FINE, WEAK, BROKEN, UNKNOWN)

OK = "ok"
WARNS = "warns"
FAILS = "fails"
NOT_CHECKED = "not checked"


@dataclass
class Check:
    """One special-case check: what was looked for, and what came back.

    ``status`` is "ok" when the weakness was ruled out, "fails" when it is
    present, "warns" when it is present but not on its own a break, and "not
    checked" when the inputs did not allow the check to run.
    """

    name: str
    status: str
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


@dataclass
class Estimate:
    """The cost of the best known attack on one curve, with its reasoning."""

    curve: str
    p: int
    p_bits: int
    order: int | None
    order_bits: int | None
    cofactor: int | None
    order_source: str
    order_prime: bool | None
    order_verified: bool | None
    largest_prime_factor: int | None
    subgroup_bits: int | None
    security_bits: float | None
    pollard_rho_ops: int | None
    pollard_rho_bits: float | None
    embedding_degree: int | None
    embedding_degree_capped: bool
    checks: list[Check] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    verdict: str = UNKNOWN
    caveat: str = CAVEAT

    # -- machine-readable -------------------------------------------------

    def to_dict(self) -> dict[str, object]:
        return {
            "curve": self.curve,
            "p_bits": self.p_bits,
            "order": self.order,
            "order_bits": self.order_bits,
            "cofactor": self.cofactor,
            "order_source": self.order_source,
            "order_prime": self.order_prime,
            "order_verified": self.order_verified,
            "largest_prime_factor": self.largest_prime_factor,
            "subgroup_bits": self.subgroup_bits,
            "security_bits": self.security_bits,
            "pollard_rho_ops": self.pollard_rho_ops,
            "pollard_rho_bits": self.pollard_rho_bits,
            "embedding_degree": self.embedding_degree,
            "embedding_degree_capped": self.embedding_degree_capped,
            "checks": [check.to_dict() for check in self.checks],
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "caveat": self.caveat,
        }

    # -- for people -------------------------------------------------------

    def format(self) -> str:
        lines = [f"{self.curve}, p has {self.p_bits} bits", ""]

        lines.append("order")
        if self.order is None:
            lines.append(f"  n = unknown ({self.order_source})")
        else:
            lines.append(f"  n = {_show(self.order)} ({self.order_bits} bits), {self.order_source}")
            if self.order_prime is True:
                lines.append("  n is prime (probable prime test above 3.3e24, see ecdlp.field)")
            elif self.order_prime is False:
                lines.append("  n is composite, so Pohlig-Hellman has a smaller group to work in")
            if self.cofactor is not None:
                lines.append(f"  cofactor h = {self.cofactor}")
            if self.order_verified is not None:
                mark = "yes" if self.order_verified else "no"
                lines.append(
                    f"  n*G = O: {mark} (this shows the order of G divides n; "
                    "it does not prove equality)"
                )
        lines.append("")

        lines.append("best known attack")
        if self.largest_prime_factor is not None and self.subgroup_bits is not None:
            if self.order is not None and self.largest_prime_factor != self.order:
                lines.append(
                    f"  Pohlig-Hellman works in the largest prime subgroup: q has "
                    f"{self.subgroup_bits} bits of the {self.order_bits} in n"
                )
            else:
                lines.append("  n is prime, so Pohlig-Hellman has nothing smaller to work in")
            if self.pollard_rho_bits is not None:
                lines.append(
                    f"  generic attack on a {self.subgroup_bits}-bit subgroup: "
                    f"Pollard's rho needs about 2^{self.pollard_rho_bits:g} group operations"
                )
                half = self.subgroup_bits / 2
                lines.append(
                    f"  baby-step giant-step: about 2^{half:g} operations and 2^{half:g} "
                    "stored points"
                )
            if self.security_bits is not None:
                lines.append(f"  security level: {self.security_bits:g} bits")
        else:
            lines.append("  no cost can be given without the order and its factorization")
        lines.append("")

        lines.append("special cases")
        for check in self.checks:
            lines.append(f"  {check.name}: {check.status} -- {check.detail}")
        lines.append("")

        lines.append(f"verdict: {self.verdict}")
        for reason in self.reasons:
            lines.append(f"  {reason}")
        lines.append("")
        lines.append(f"caveat: {self.caveat}")
        return "\n".join(lines)

    def __str__(self) -> str:
        return self.format()


def _show(n: int) -> str:
    """A number a person can read: decimal when small, elided hex when not."""
    if n.bit_length() <= 64:
        return str(n)
    text = f"{n:x}"
    return f"0x{text[:12]}...{text[-8:]}"


def count_points(curve: Curve) -> int:
    """#E(F_p) by counting every x-coordinate. Exact, and only for small p."""
    p = curve.p
    total = 1  # the point at infinity
    for x in range(p):
        rhs = (x * x * x + curve.a * x + curve.b) % p
        symbol = legendre(rhs, p)
        if symbol == 1:
            total += 2
        elif symbol == 0:
            total += 1
    return total


def factor_partial(n: int, limit: int = FACTOR_LIMIT) -> tuple[dict[int, int], int]:
    """Trial division to `limit`, returning the factors found and the remainder.

    The remainder is 1 when the factorization is complete. A remainder above 1
    that is prime is folded into the factors; a composite remainder is handed
    back untouched, because calling it a factor would overstate what is known.
    """
    if n < 1:
        raise ValueError("factor_partial needs a positive integer")
    factors: dict[int, int] = {}
    for prime in (2, 3):
        while n % prime == 0:
            factors[prime] = factors.get(prime, 0) + 1
            n //= prime
    divisor, step = 5, 2
    while divisor * divisor <= n and divisor <= limit:
        while n % divisor == 0:
            factors[divisor] = factors.get(divisor, 0) + 1
            n //= divisor
        divisor += step
        step = 6 - step
    if n > 1 and is_prime(n):
        factors[n] = factors.get(n, 0) + 1
        n = 1
    return factors, n


def embedding_degree(p: int, q: int, limit: int = MOV_LIMIT) -> tuple[int | None, bool]:
    """Smallest k with q | p^k - 1, searched up to `limit`.

    Returns (k, capped). ``capped`` is True when the search reached the limit
    without finding k, which is reported as "more than limit" rather than as a
    value. q = p is the anomalous case, where no such k exists; the caller has
    already handled it.
    """
    if q <= 1 or p % q == 0:
        return None, False
    value = p % q
    for k in range(1, limit + 1):
        if value == 1:
            return k, False
        value = value * p % q
    return None, True


def pollard_rho_ops(q: int) -> int:
    """Expected group operations for Pollard's rho on a subgroup of prime order q.

    The expected number of steps is about sqrt(pi*q/2). Integer arithmetic keeps
    it exact at any size of q, which a float would not.
    """
    return isqrt(q * 1570796 // 1000000) + 1


def _label(curve: Curve) -> str:
    if curve.name:
        return curve.name
    return f"y^2 = x^3 + {curve.a}x + {curve.b} over F_{curve.p}"


def estimate(
    curve: Curve,
    *,
    factor_limit: int = FACTOR_LIMIT,
    mov_limit: int = MOV_LIMIT,
    count_limit: int = COUNT_LIMIT,
) -> Estimate:
    """Estimate the cost of the best known attack on `curve`."""
    order = curve.n
    order_source = "from the curve definition"
    cofactor = curve.h
    if order is None and curve.p <= count_limit:
        order = count_points(curve)
        cofactor = 1
        order_source = f"counted over F_{curve.p} (p <= {count_limit})"
    elif order is None:
        order_source = (
            f"not recorded, and p has {curve.p.bit_length()} bits, too large to count here"
        )

    order_bits = None if order is None else order.bit_length()
    order_prime = None if order is None else is_prime(order)
    order_verified: bool | None = None
    if order is not None and curve.g is not None:
        order_verified = curve.mul(order, curve.g, method="double-and-add") is None

    q: int | None = None
    if order is not None:
        factors, remainder = factor_partial(order, factor_limit)
        if remainder == 1 and factors:
            q = max(factors)

    subgroup_bits = None if q is None else q.bit_length()
    security_bits = None if q is None else round(math.log2(q) / 2, 1)
    rho_ops = None if q is None else pollard_rho_ops(q)
    rho_bits = None if rho_ops is None else round(math.log2(rho_ops), 1)

    checks: list[Check] = []
    reasons: list[str] = []

    # Hasse: |#E - (p + 1)| <= 2*sqrt(p). With a cofactor recorded the whole
    # group order is h*n; without one, n itself has to fit.
    full_order = None if order is None else order * (cofactor if cofactor is not None else 1)
    hasse_ok: bool | None = None
    if full_order is None:
        checks.append(
            Check("order consistent with Hasse", NOT_CHECKED, "no order to compare with p + 1")
        )
    else:
        bound = 2 * isqrt(curve.p)
        gap = abs(full_order - (curve.p + 1))
        what = "h*n" if cofactor is not None else "n"
        hasse_ok = gap <= bound
        if hasse_ok:
            checks.append(
                Check(
                    "order consistent with Hasse",
                    OK,
                    f"{what} = {_show(full_order)} is {gap} away from p + 1, "
                    f"inside 2*sqrt(p) = {_show(bound)}",
                )
            )
        else:
            checks.append(
                Check(
                    "order consistent with Hasse",
                    FAILS,
                    f"{what} = {_show(full_order)} is {gap} away from p + 1, outside "
                    f"2*sqrt(p) = {_show(bound)}: these parameters cannot be right",
                )
            )

    if cofactor is None:
        checks.append(
            Check(
                "cofactor above 1",
                NOT_CHECKED,
                "no cofactor given, so the size of the whole group and the small-subgroup "
                "risk are unknown; the cost below is for the subgroup of order n",
            )
        )
    elif cofactor > 1:
        checks.append(
            Check(
                "cofactor above 1",
                WARNS,
                f"h = {cofactor}: points outside the subgroup are a small-subgroup risk in "
                "any protocol that does not clear the cofactor",
            )
        )
    else:
        checks.append(Check("cofactor above 1", OK, "h = 1: the group is the subgroup"))

    # Anomalous: #E(F_p) = p, where Smart-Satoh-Araki and Semaev transfer the
    # discrete log to the additive group of F_p, which is linear time.
    if full_order is None:
        checks.append(Check("anomalous (#E = p)", NOT_CHECKED, "no order to compare with p"))
    elif full_order == curve.p:
        checks.append(
            Check(
                "anomalous (#E = p)",
                FAILS,
                "#E equals p, so the discrete log transfers to addition in F_p and is "
                "linear time whatever the size of n",
            )
        )
    else:
        checks.append(Check("anomalous (#E = p)", OK, "#E is not p"))

    degree: int | None = None
    capped = False
    mov_fails = False
    if q is None:
        checks.append(
            Check("embedding degree (MOV)", NOT_CHECKED, "no prime subgroup order to check")
        )
    elif q == curve.p:
        checks.append(
            Check(
                "embedding degree (MOV)",
                NOT_CHECKED,
                "q = p is the anomalous case, handled above",
            )
        )
    else:
        degree, capped = embedding_degree(curve.p, q, mov_limit)
        if capped:
            checks.append(
                Check(
                    "embedding degree (MOV)",
                    OK,
                    f"more than {mov_limit}: no MOV/SSSA transfer to a small field",
                )
            )
        elif degree is not None:
            mov_fails = degree <= MOV_BREAK_DEGREE
            if mov_fails:
                checks.append(
                    Check(
                        "embedding degree (MOV)",
                        FAILS,
                        f"k = {degree}: q divides p^k - 1 for a small k, so MOV/SSSA moves "
                        f"the discrete log to F_(p^{degree}), where index calculus is far "
                        "cheaper than the generic attack",
                    )
                )
            else:
                checks.append(
                    Check(
                        "embedding degree (MOV)",
                        OK,
                        f"k = {degree}: above {MOV_BREAK_DEGREE}, so the transfer is not a "
                        "shortcut",
                    )
                )

    # -- verdict ----------------------------------------------------------

    anomalous = full_order is not None and full_order == curve.p
    if order is None:
        verdict = UNKNOWN
        reasons.append(
            "no group order: point counting is out of scope here, and every number would "
            "rest on a guess, so there is no number"
        )
    elif hasse_ok is False:
        verdict = UNKNOWN
        reasons.append(
            "the parameters fail Hasse's bound, so any cost computed from them would be wrong"
        )
    elif q is None:
        verdict = UNKNOWN
        reasons.append(
            "the order could not be factored past the trial-division limit, so the largest "
            "prime factor, and with it the cost of Pohlig-Hellman, is unknown"
        )
    else:
        if order_prime is True:
            reasons.append("n is prime, so Pohlig-Hellman gains nothing over the generic attack")
        else:
            reasons.append(
                f"Pohlig-Hellman reduces the problem to a {subgroup_bits}-bit prime subgroup, "
                f"not to the {order_bits}-bit group"
            )
        reasons.append(
            f"the best known generic attack on that subgroup needs about 2^{rho_bits:g} group "
            f"operations, which is {security_bits:g} bits of security"
        )
        if anomalous:
            reasons.append(
                "the curve is anomalous, so the discrete log is linear time: no size of n helps"
            )
        if mov_fails:
            reasons.append(
                f"the embedding degree is {degree}, so the discrete log moves to a small "
                "extension field, which is cheaper than the generic attack"
            )
        if anomalous or mov_fails:
            verdict = BROKEN
        elif security_bits is not None and security_bits < WEAK_MIN_BITS:
            verdict = BROKEN
            reasons.append(
                f"{security_bits:g} bits is small enough to reach: this curve cannot protect "
                "anything that has to resist an attacker"
            )
        elif security_bits is not None and security_bits < FINE_MIN_BITS:
            verdict = WEAK
            reasons.append(
                f"{security_bits:g} bits is below the {FINE_MIN_BITS:g} bits new systems are "
                "expected to meet, even with no shortcut found"
            )
        else:
            verdict = FINE
            reasons.append(
                "no known attack in this model beats the generic bound; that is not a proof "
                "of safety, and it says nothing about how the curve is implemented"
            )

    return Estimate(
        curve=_label(curve),
        p=curve.p,
        p_bits=curve.p.bit_length(),
        order=order,
        order_bits=order_bits,
        cofactor=cofactor,
        order_source=order_source,
        order_prime=order_prime,
        order_verified=order_verified,
        largest_prime_factor=q,
        subgroup_bits=subgroup_bits,
        security_bits=security_bits,
        pollard_rho_ops=rho_ops,
        pollard_rho_bits=rho_bits,
        embedding_degree=degree,
        embedding_degree_capped=capped,
        checks=checks,
        reasons=reasons,
        verdict=verdict,
    )


def estimate_params(
    p: int,
    a: int,
    b: int,
    n: int | None = None,
    g: Point = None,
    h: int | None = None,
    name: str | None = None,
    **kwargs: int,
) -> Estimate:
    """Estimate a curve given as parameters, the way ``ecdlp estimate --p`` does."""
    return estimate(Curve(p, a, b, n=n, g=g, h=h, name=name), **kwargs)
