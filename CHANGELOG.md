# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [semantic versioning](https://semver.org/).

## [0.1.0] - 2026-12-18

First release.

### Added

- Short Weierstrass curves over a prime field: affine group law, point validation, exact point order, SEC 1 compressed and uncompressed encoding.
- Four scalar multiplication methods: `double-and-add`, Montgomery `ladder`, windowed NAF, and a precomputed `fixed-base` table, all in Jacobian coordinates with operation counters.
- Named curves secp256k1 and P-256, with parameters checked against OpenSSL in the tests, plus generated toy curves with a known prime-order subgroup and generated smooth-order curves.
- Five attacks: brute force, baby-step giant-step, Pollard's rho with Brent's cycle detection, Pollard's kangaroo, and Pohlig-Hellman with CRT. Every recovered key is verified before it is reported.
- `python -m ecdlp` with `curves`, `mul`, `attack`, `bench` and `verify` commands.
- `benchmarks/bench.py`, which regenerates `docs/benchmarks.md`, and `benchmarks/verify.py`, a cross-check that CI runs.
- Docs: `docs/algorithms.md`, `docs/benchmarks.md`, `docs/security.md`.
- CI on Python 3.10 to 3.13 with ruff, mypy, pytest with coverage, the verifier, the benchmark and a package build.
