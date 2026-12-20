"""Tests for the security estimate.

Two kinds of test live here. The first checks the arithmetic: the numbers the
estimate prints for curves whose answer is known independently. The second
checks the honesty rules: every report carries the caveat, a missing or
unfactorable order comes back as "unknown" instead of a guess, and nothing in
the output claims a real key can be recovered.
"""

import json
import random

import pytest

from ecdlp.cli import main
from ecdlp.curve import Curve
from ecdlp.curves import P256, SECP256K1, smooth_curve, toy_curve
from ecdlp.estimate import (
    BROKEN,
    CAVEAT,
    FINE,
    UNKNOWN,
    WEAK,
    count_points,
    embedding_degree,
    estimate,
    estimate_params,
    factor_partial,
    pollard_rho_ops,
)


def _check(result, name):
    """The named special-case check from a report."""
    matches = [check for check in result.checks if check.name == name]
    assert len(matches) == 1, f"expected one {name!r} check, found {len(matches)}"
    return matches[0]


# -- curves whose answer is known independently ---------------------------


def test_secp256k1_comes_out_at_128_bits():
    result = estimate(SECP256K1)
    assert result.order == SECP256K1.n
    assert result.order_bits == 256
    assert result.largest_prime_factor == SECP256K1.n
    assert result.security_bits == 128.0
    assert result.verdict == FINE
    assert result.embedding_degree is None and result.embedding_degree_capped is True
    assert _check(result, "anomalous (#E = p)").status == "ok"
    assert _check(result, "embedding degree (MOV)").status == "ok"


def test_p256_comes_out_at_128_bits():
    result = estimate(P256)
    assert result.security_bits == 128.0
    assert result.verdict == FINE
    assert _check(result, "embedding degree (MOV)").status == "ok"


def test_n_times_g_is_verified_for_named_curves():
    result = estimate(SECP256K1)
    assert result.order_verified is True
    assert "n*G = O: yes" in result.format()


def test_a_toy_curve_is_broken_twice_and_says_which():
    result = estimate(toy_curve(24))
    assert result.verdict == BROKEN
    assert result.security_bits is not None and result.security_bits < 80
    # Supersingular by construction, so MOV applies on top of the small order.
    assert result.embedding_degree == 2
    assert _check(result, "embedding degree (MOV)").status == "fails"
    assert any("embedding degree is 2" in reason for reason in result.reasons)


def test_a_smooth_curve_is_priced_by_its_largest_prime_factor():
    result = estimate(smooth_curve(48))
    assert result.verdict == BROKEN
    assert result.largest_prime_factor is not None
    assert result.subgroup_bits is not None
    assert result.subgroup_bits < result.order_bits
    assert result.security_bits == pytest.approx(result.subgroup_bits / 2, abs=0.5)
    assert any("Pohlig-Hellman" in reason for reason in result.reasons)


def test_the_anomalous_case_fires():
    # Found by counting: y^2 = x^3 + x + 32 over F_101 has exactly 101 points.
    curve = Curve(101, 1, 32)
    assert count_points(curve) == 101
    result = estimate(curve)
    assert _check(result, "anomalous (#E = p)").status == "fails"
    assert result.verdict == BROKEN
    assert any("linear time" in reason for reason in result.reasons)


def test_count_points_satisfies_lagrange_for_every_point():
    # A point's order divides the group order, so #E * P = O for any point P.
    curve = Curve(101, 1, 32)
    counted = count_points(curve)
    rng = random.Random(1)
    for _ in range(10):
        point = curve.random_point(rng)
        assert curve.mul(counted, point) is None


# -- the honest answer when the inputs do not allow one --------------------


def test_no_order_and_a_large_field_is_unknown():
    result = estimate(Curve(1_000_003, 1, 1))
    assert result.order is None
    assert result.verdict == UNKNOWN
    assert result.security_bits is None
    assert any("no group order" in reason for reason in result.reasons)
    assert "n = unknown" in result.format()


def test_an_unfactorable_order_is_unknown_not_a_smaller_number():
    # n = 2 * A * B with A and B prime near 2^60, and p = n - 1 prime, so the
    # parameters pass Hasse. Trial division cannot split A * B, so the largest
    # prime factor is genuinely unknown.
    n = 2658455991569839078388383420106847734
    result = estimate(Curve(n - 1, 1, 1, n=n), factor_limit=1000)
    assert result.order == n
    assert result.largest_prime_factor is None
    assert result.verdict == UNKNOWN
    assert any("could not be factored" in reason for reason in result.reasons)


def test_parameters_that_fail_hasse_are_refused():
    result = estimate(Curve(101, 1, 32, n=50))
    assert result.verdict == UNKNOWN
    assert _check(result, "order consistent with Hasse").status == "fails"
    assert any("Hasse" in reason for reason in result.reasons)


def test_a_missing_cofactor_is_reported_as_not_checked():
    result = estimate(Curve(101, 1, 32, n=101))
    assert result.cofactor is None
    assert _check(result, "cofactor above 1").status == "not checked"


def test_a_cofactor_above_one_warns_but_is_not_a_break_on_its_own():
    result = estimate(toy_curve(24))
    assert result.cofactor == 6
    assert _check(result, "cofactor above 1").status == "warns"


# -- the pieces -----------------------------------------------------------


def test_embedding_degree_small_for_supersingular_and_capped_otherwise():
    degree, capped = embedding_degree(toy_curve(24).p, toy_curve(24).n or 1, 100)
    assert (degree, capped) == (2, False)
    degree, capped = embedding_degree(SECP256K1.p, SECP256K1.n, 50)
    assert (degree, capped) == (None, True)


def test_embedding_degree_is_not_defined_for_the_anomalous_case():
    assert embedding_degree(101, 101) == (None, False)


def test_factor_partial_completes_small_numbers():
    factors, remainder = factor_partial(2 * 3 * 5 * 7 * 11)
    assert factors == {2: 1, 3: 1, 5: 1, 7: 1, 11: 1}
    assert remainder == 1


def test_factor_partial_returns_a_composite_remainder_untouched():
    composite = 1000003 * 1000033
    factors, remainder = factor_partial(composite, limit=10)
    assert factors == {}
    assert remainder == composite


def test_pollard_rho_cost_tracks_the_square_root():
    for bits in (16, 24, 32, 64):
        q = (1 << bits) + 1
        ops = pollard_rho_ops(q)
        assert ops > 0
        # sqrt(pi/2) = 1.2533, so the expected cost sits between 1.2 and 1.3 sqrt(q)
        assert 1.2 * (q**0.5) < ops < 1.3 * (q**0.5) + 2


def test_estimate_params_matches_the_curve_constructor():
    curve = Curve(101, 1, 32)
    assert estimate_params(101, 1, 32).to_dict() == estimate(curve).to_dict()


# -- honesty rules --------------------------------------------------------


@pytest.mark.parametrize(
    "curve",
    [SECP256K1, P256, toy_curve(24), smooth_curve(48), Curve(101, 1, 32), Curve(1_000_003, 1, 1)],
)
def test_every_report_carries_the_caveat_next_to_the_number(curve):
    result = estimate(curve)
    assert result.caveat == CAVEAT
    text = result.format()
    assert "caveat: " + CAVEAT in text
    # The caveat comes after the verdict, so it is read with the number.
    assert text.index("verdict:") < text.index("caveat:")
    assert result.to_dict()["caveat"] == CAVEAT


def test_the_caveat_says_best_known_not_best_possible():
    assert "best known attack, not the best possible attack" in CAVEAT
    assert "not proven safe" in CAVEAT
    assert "recovers a real key" in CAVEAT


def test_a_fine_verdict_does_not_claim_safety():
    text = estimate(SECP256K1).format()
    assert "not a proof of safety" in text
    assert "2^128" in text
    assert "safe to use" not in text


def test_every_report_is_json_serialisable():
    for curve in (SECP256K1, toy_curve(24), Curve(1_000_003, 1, 1)):
        payload = json.loads(json.dumps(estimate(curve).to_dict()))
        assert payload["verdict"] in {FINE, WEAK, BROKEN, UNKNOWN}
        assert isinstance(payload["checks"], list)


# -- the command line -----------------------------------------------------


def test_estimate_command_reports_fine_and_exits_zero(capsys):
    assert main(["estimate", "--curve", "secp256k1"]) == 0
    out = capsys.readouterr().out
    assert "verdict: fine" in out
    assert "security level: 128 bits" in out
    assert "caveat:" in out


def test_estimate_command_exits_one_for_a_broken_curve(capsys):
    assert main(["estimate", "--curve", "toy-24"]) == 1
    out = capsys.readouterr().out
    assert "verdict: broken" in out


def test_estimate_command_json(capsys):
    assert main(["estimate", "--curve", "P-256", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["curve"] == "P-256"
    assert payload["verdict"] == FINE
    assert payload["security_bits"] == 128.0


def test_estimate_command_with_explicit_parameters(capsys):
    assert main(["estimate", "--p", "101", "--a", "1", "--b", "32"]) == 1
    out = capsys.readouterr().out
    assert "anomalous (#E = p): fails" in out


def test_estimate_command_all(capsys):
    assert main(["estimate", "--all"]) == 0
    out = capsys.readouterr().out
    assert "secp256k1" in out and "P-256" in out
    assert out.count("fine") == 2


def test_estimate_command_refuses_two_sources_of_parameters():
    with pytest.raises(SystemExit):
        main(["estimate", "--curve", "secp256k1", "--p", "101", "--b", "32"])


def test_estimate_command_needs_b_with_p():
    with pytest.raises(SystemExit):
        main(["estimate", "--p", "101"])
