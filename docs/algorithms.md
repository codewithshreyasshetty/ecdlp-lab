# How the algorithms work

## The curve and its group

A short Weierstrass curve over a prime field F_p is the set of points

    y^2 = x^3 + a*x + b  (mod p),  plus the point at infinity O

with 4a^3 + 27b^2 != 0 mod p, so the curve has no repeated root and is not singular. The points form an abelian group under the chord-and-tangent law:

- **Identity:** P + O = P.
- **Inverse:** -(x, y) = (x, -y), so P + (-P) = O.
- **Addition:** for P != ±Q, the line through P and Q meets the curve at a third point R, and P + Q = -R. The slope is (y2 - y1)/(x2 - x1).
- **Doubling:** the tangent at P does the same job, with slope (3x^2 + a)/(2y).

Every affine addition needs one modular inversion, which is the expensive part. `ecdlp.curve.Curve` keeps points affine because that is the clearest form to read and to test. Scalar multiplication switches to Jacobian coordinates (X, Y, Z) with x = X/Z^2 and y = Y/Z^3, where doubling and addition need no inversion at all and one inversion at the end converts back. That is why a 256-bit multiplication costs about 1.7 ms here instead of about 100 ms.

## Scalar multiplication

Four methods, all computing the same k * P:

**Double-and-add** reads the bits of k from the top. Each bit costs one doubling, each set bit one addition. For a 256-bit k that is 255 doublings and about 128 additions, roughly 384 group operations, which is what the benchmark measures (389 for the k it uses).

**Montgomery ladder** keeps two points, R0 = m*P and R1 = (m+1)*P, and for each bit does one addition and one doubling whichever the bit is:

    bit 0:  R1 = R0 + R1,  R0 = 2*R0
    bit 1:  R0 = R0 + R1,  R1 = 2*R1

The operation sequence is the same for every k, which is why real implementations use it against timing attacks. It costs 2 operations per bit instead of about 1.5, so it is slower: 510 operations here. **The control flow is data-independent; the timing is not.** Python integers and dict lookups leak, so this is not a side-channel-safe implementation, only a data-independent-shaped one.

**Windowed NAF (wnaf)** writes k in signed digits of odd magnitude below 2^(w-1), so fewer digits are non-zero (about 1/(w+1) instead of 1/2), and precomputes the odd multiples P, 3P, 5P, ... . With w = 5 the main loop drops to 301 operations here against 389 for the binary method. The catch is the precomputation, rebuilt on every call in this implementation, so a single multiplication gains little.

**Fixed-base** is for the case that matters in practice: the base point is fixed, as it is when multiplying by the standard generator. It precomputes d * 2^(wi) * P for every digit d and block i, then a multiplication is one addition per non-zero digit and **no doublings at all**: 31 operations here, five times faster than the binary method. The table costs 0.08 s and 8,160 points and pays for itself after about 55 multiplications.

## The discrete logarithm problem

Given P of order n and Q = k*P, find k. No known algorithm beats about sqrt(n) group operations on a general curve. Every attack here is *generic*: it uses only the group operation, so it works in any group and its cost depends only on n.

**Brute force** tries k = 1, 2, 3, ... and costs up to n operations. The baseline, and the only attack that is trivially correct.

**Baby-step giant-step (BSGS)** writes k = i*m + j with m = ceil(sqrt(n)). It stores j*P for j < m in a table (baby steps), then walks Q - i*(m*P) for i < m (giant steps) until it hits the table. Cost: about 2*sqrt(n) operations and sqrt(n) memory.

**Pollard's rho** walks the group with a pseudo-random step function, keeping each visited point in the form a*P + b*Q. When two walks collide, a*P + b*Q = a'*P + b'*Q gives k = (a - a')/(b' - b) mod n. Brent's cycle detection finds the collision in O(1) memory in about sqrt(pi*n/2) steps; this implementation restarts with a new walk if a collision is degenerate.

**Pollard's kangaroo** is for a known interval, here [0, n). A tame kangaroo starts at a known multiple of P, a wild one at Q, and both jump by a fixed set of sizes whose mean is about sqrt(n)/2, so their paths cross after about 2*sqrt(n) jumps. This implementation keeps a table of visited points, which costs sqrt(n) memory; the memory-free variant uses distinguished points.

**Pohlig-Hellman** factors n into prime powers, solves the discrete log in each prime-power subgroup by BSGS, and combines the answers with the Chinese remainder theorem. Its cost is set by the *largest prime factor*, not by n. On a curve with a 100-bit smooth order it finishes in 198 group operations, which is the demonstration in the README.

## Why the cost is sqrt(n)

Shoup's generic group bound says any algorithm that only uses the group operation needs Omega(sqrt(q)) operations to solve the discrete log in a group of prime order q. That is why the security exponent halves: a 256-bit curve gives about 128 bits of security, and 128 bits of work is out of reach. The measured tables are that bound with a small constant in front.

## What is not implemented

- MOV and Frey-Ruck (embedding attacks, which break supersingular and low-embedding-degree curves), GHS for genus-2 curves, index calculus for prime fields, summation polynomials.
- GLV endomorphism acceleration, a real speedup for secp256k1.
- Edwards and Montgomery curve forms, which have faster and more uniform addition formulas.
