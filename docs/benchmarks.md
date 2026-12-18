<!-- bench:start -->
# Benchmarks

Generated on 2026-12-18 by `python benchmarks/bench.py`. This file is written by that script; do not edit it by hand.

Machine: Linux-7.3.4-x86_64-with-glibc2.35, x86_64, Python 3.10.12. Each timing is the median of 7 runs on this machine, measured with `time.perf_counter()`. Group operation counts are deterministic and compare across machines; the seconds will not.

## Scalar multiplication

| Curve | Method | Group operations | Median time | Multiplications per second |
| --- | --- | ---: | ---: | ---: |
| secp256k1 | double-and-add | 389 | 1683.0 us | 594 |
| secp256k1 | ladder | 510 | 2734.3 us | 366 |
| secp256k1 | wnaf | 301 | 1421.8 us | 703 |
| secp256k1 | fixed-base (table w=8) | 31 | 165.0 us | 6,059 |
| P-256 | double-and-add | 369 | 1737.1 us | 576 |
| P-256 | ladder | 510 | 2849.8 us | 351 |
| P-256 | wnaf | 295 | 1524.5 us | 656 |
| P-256 | fixed-base (table w=8) | 32 | 175.0 us | 5,714 |

The fixed-base row is the fair comparison for a signature or a key derivation, where the base point is fixed and the table is built once. Building that table is not free:

| Curve | Table entries | Group operations to build | Build time |
| --- | ---: | ---: | ---: |
| secp256k1 | 8,160 | 8,416 | 0.08 s |
| P-256 | 8,160 | 8,416 | 0.08 s |

So the table pays for itself after roughly 55 multiplications with the same base point on secp256k1, and it is worth it whenever a program multiplies by the same generator many times. The `wnaf` row rebuilds its smaller table on every call, which is why it is not much faster than the binary method here.

## Attacks, measured

| Order bits | Attack | Group operations | Seconds | sqrt(n) for comparison |
| ---: | --- | ---: | ---: | ---: |
| 16 | baby-step giant-step | 279 | 0.001 | 200 |
| 16 | Pollard rho | 371 | 0.002 | 200 |
| 16 | kangaroo | 434 | 0.003 | 200 |
| 20 | baby-step giant-step | 1,232 | 0.003 | 786 |
| 20 | Pollard rho | 1,294 | 0.005 | 786 |
| 20 | kangaroo | 1,533 | 0.006 | 786 |
| 24 | baby-step giant-step | 3,769 | 0.009 | 2,977 |
| 24 | Pollard rho | 9,111 | 0.026 | 2,977 |
| 24 | kangaroo | 7,196 | 0.022 | 2,977 |
| 28 | baby-step giant-step | 24,356 | 0.074 | 15,814 |
| 28 | Pollard rho | 44,603 | 0.147 | 15,814 |
| 28 | kangaroo | 21,360 | 0.076 | 15,814 |
| 32 | baby-step giant-step | 88,383 | 0.315 | 53,140 |
| 32 | Pollard rho | 149,452 | 0.572 | 53,140 |
| 32 | kangaroo | 130,905 | 0.523 | 53,140 |

The measured counts track sqrt(n) with a small constant, which is what the theory says: doubling the key size roughly doubles the attack cost in bits, and squares it in operations.

## Why 256 bits is out of reach

| Curve | Order bits | Best generic attack | Expected group operations | At 10^6 operations per second |
| --- | ---: | --- | ---: | --- |
| secp256k1 | 256 | Pollard's rho | about 2^128 = 3.403e+38 | 1.078e+25 years |
| P-256 | 256 | Pollard's rho | about 2^128 = 3.403e+38 | 1.078e+25 years |

That is the honest answer to "can this break a real key": no. The table is arithmetic, not a measurement, and no amount of optimisation of a Python lab changes the exponent.

## Smooth orders collapse regardless of size

| Order bits | Largest prime factor | Group operations | Seconds |
| ---: | ---: | ---: | ---: |
| 40 | 13 | 72 | 0.002 |
| 60 | 13 | 112 | 0.005 |
| 79 | 13 | 157 | 0.010 |
| 100 | 13 | 198 | 0.017 |

These curves are generated with a group order that is a product of small primes. Pohlig-Hellman solves them in time set by the largest prime factor, so a 100-bit smooth curve is easier than a 30-bit prime-order one. Standard curves use prime order for exactly this reason.

<!-- bench:end -->
