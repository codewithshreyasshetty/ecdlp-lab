"""Compute Q = k * P four ways and compare the cost.

python examples/01_scalar_mul.py
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


from ecdlp.curves import SECP256K1
from ecdlp.encoding import encode_compressed
from ecdlp.scalar_mul import FixedBaseTable, OpCounter

k = 0x9F2B1C7D4E6A8B0C3D5E7F9012345678ABCDEF0123456789ABCDEF0123456789
curve = SECP256K1

print(f"curve {curve.name}, k = {k:#x}")
print()

for method in ("double-and-add", "ladder", "wnaf"):
    counter = OpCounter()
    started = time.perf_counter()
    point = curve.mul(k, curve.g, method=method, counter=counter)
    elapsed = time.perf_counter() - started
    print(
        f"{method:15s} {counter.total:4d} group ops  {elapsed * 1e6:8.1f} us  x = {point[0]:#x}"[
            :96
        ]
    )

table = FixedBaseTable(curve, curve.g, width=8)
started = time.perf_counter()
table.mul(k)
print(
    f"{'fixed-base':15s} built a table of {len(table)} rows in "
    f"{(time.perf_counter() - started) * 1e3:.1f} ms"
)

started = time.perf_counter()
point = table.mul(k)
print(
    f"{'fixed-base':15s} {len(table)} group ops  "
    f"{(time.perf_counter() - started) * 1e6:8.1f} us  (no doublings at all)"
)

print()
print("compressed public key:", encode_compressed(curve, point).hex())
print("that is the 33-byte form a wallet stores; the uncompressed one is 65 bytes.")
