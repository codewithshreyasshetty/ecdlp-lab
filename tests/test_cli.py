"""Tests for the command line interface."""

import json

import pytest

from ecdlp.cli import main


def test_curves_command(capsys):
    assert main(["curves"]) == 0
    out = capsys.readouterr().out
    assert "secp256k1" in out and "toy-N" in out


def test_mul_command(capsys):
    assert main(["mul", "--curve", "secp256k1", "--k", "0x2"]) == 0
    out = capsys.readouterr().out
    assert "c6047f9441ed7d6d" in out
    assert "doublings" in out


def test_mul_command_json(capsys):
    assert main(["mul", "--curve", "P-256", "--k", "3", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["curve"] == "P-256"
    assert payload["ops"]["total"] > 0


def test_mul_rejects_a_point_off_the_curve():
    with pytest.raises(SystemExit):
        main(["mul", "--curve", "secp256k1", "--k", "2", "--point", "1", "2"])


def test_attack_command(capsys):
    assert main(["attack", "--curve", "toy-16", "--k", "4242"]) == 0
    out = capsys.readouterr().out
    assert "4242" in out and "verified" in out


def test_attack_refuses_a_256_bit_curve():
    with pytest.raises(ValueError):
        main(["attack", "--curve", "secp256k1", "--k", "1"])
