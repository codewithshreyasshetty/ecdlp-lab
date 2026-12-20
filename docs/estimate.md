# Design note: the `estimate` command

`ecdlp estimate` takes a curve's parameters and reports what the best known attack on its discrete logarithm costs. It shows the arithmetic behind the number, and it prints beside the number the sentence that makes the number worth anything: this is the best known attack, not the best possible attack.

This note is the spec the command was built from. It is also the reference for what the command will and will not claim.

## The question it answers

> Given these curve parameters, what does the cheapest published attack cost, and what did I have to assume to say that?

The second half is the point. A security number with no stated assumptions is a number someone will quote out of context. Every estimate this command prints carries its assumptions: which order it used, how the order was obtained, whether it could be factored, and which special-case checks ran and which did not.

## The question it refuses

> Is this curve safe?

It cannot answer that, and it says so instead of guessing. `estimate` reports the cost of the *best known generic attack* on the discrete logarithm of a subgroup. It says nothing about implementation (timing, fault, invalid-curve attacks), nothing about the protocol built on top of the curve, and nothing about an attack nobody has published yet. `docs/security.md` covers those separately.

## Inputs

One of:

- a named curve: `--curve secp256k1`, `--curve P-256`, `--curve toy-24`, `--curve smooth-48`;
- explicit parameters: `--p`, `--a`, `--b`, and optionally `--n` (subgroup order), `--h` (cofactor), `--point X Y` (generator).

The order `n` is the input that matters most. Without it there is no estimate, because point counting (`#E(F_p)`) is out of scope for this lab: the only case the command counts points itself is a field small enough to loop over (`p <= 20000`), where counting every x-coordinate is exact and instant. For a larger field with no recorded order, the answer is "unknown", not a guess.

## The algorithm, in the order it runs

1. **Fix the order.** Take `n` from the curve definition; count points by hand if `p <= 20000`; otherwise stop with "unknown".
2. **Check the parameters are possible.** Hasse's bound says `|#E - (p + 1)| <= 2*sqrt(p)`. With a cofactor recorded, `h*n` must sit inside that interval; if it does not, the parameters are wrong and the estimate is refused rather than reported.
3. **Factor the order.** Trial division to `10^6`. Pohlig-Hellman reduces the discrete log to the largest prime factor of the order, so that factor, not the order, sets the cost. A leftover composite above the limit is reported as *unknown*, never as a smaller number.
4. **Price the generic attack.** For a subgroup of prime order `q`, Pollard's rho needs about `sqrt(pi*q/2)` group operations, and baby-step giant-step needs `sqrt(q)` operations and `sqrt(q)` stored points. The security level is `log2(q)/2`.
5. **Run the special-case checks.** Anomalous (`#E = p`), and the embedding degree `k` (smallest `k` with `q | p^k - 1`), which decides whether the MOV/SSSA transfer applies. `k` is searched up to 1000; past that it is reported as "more than 1000", which is enough to rule the transfer out.
6. **Decide, and say why.** Each check contributes a reason line. The verdict follows the rules below.

## Verdict rules

| Verdict | When | What it means |
| --- | --- | --- |
| `broken` | the curve is anomalous, or its embedding degree is `k <= 20`, or the security level is under 80 bits | a published attack beats the generic bound, or the generic bound is small enough to reach |
| `weak` | security level 80 to 100 bits | no shortcut, but below the level new systems are expected to meet |
| `fine` | security level 100 bits or more, no shortcut found | no known attack beats the generic bound; **not** a claim that the curve is safe |
| `unknown` | no order, an unfactorable order, or parameters that fail the Hasse check | the command will not put a number on something it could not compute |

Exit code is 0 for `fine` and `weak`, 1 for `broken` and `unknown`, so the command can gate a script.

## What "the best known attack" excludes

Named here so nobody has to infer it from silence:

- **No point counting.** A curve with no recorded order gets "unknown". This lab does not implement SEA.
- **No index calculus, no NFS, no GHS, no summation polynomials.** The cost of the transfer target `F_{p^k}` is described qualitatively, not priced.
- **No endomorphism speedups (GLV).** They do not change the exponent.
- **No implementation attacks.** Timing, faults, invalid-curve and small-subgroup attacks depend on the code that uses the curve, not on its parameters. The cofactor is reported because it is what those attacks use, but nothing here prices them.
- **No claim of completeness.** A published attack this lab has not read about is not in the model. That is the reason for the caveat, and it is why "fine" is worded the way it is.

## Worked examples

`python -m ecdlp estimate --curve secp256k1` reports a 256-bit prime order, `q = n`, security level 128.0 bits, an embedding degree above 1000, and the verdict `fine`.

`python -m ecdlp estimate --curve toy-24` reports a 24-bit prime-order subgroup: the generic attack costs about 2^12 group operations, and the embedding degree is 2 because those curves are supersingular. Verdict `broken`, twice over, and the report says which check fired.

`python -m ecdlp estimate --curve smooth-48` reports a 48-bit group order whose largest prime factor is 13 bits. Pohlig-Hellman reduces a 48-bit problem to a 13-bit one. Verdict `broken`.

`python -m ecdlp estimate --p 1000003 --a 1 --b 1` has no recorded order, and the field is too large to count by hand here. Verdict `unknown`, with the reason printed: the order is what the whole estimate is built on.
