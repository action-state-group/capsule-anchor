# SPDX-License-Identifier: Apache-2.0
"""A log the witness already holds must keep its root under any admitted
``checkpointed-local-log``: the witness folds peaks and checks consistency with
that library's MMR math.

The values are a fixed 11-entry log (entry ``i`` is ``SHA-256(b"entry %d" % i)``)
read at 5 and at 11 entries, as release 0.4.0, the oldest admitted, computes it.
They are literals: nothing here is rebuilt with the installed library.
"""

from __future__ import annotations

from capsule_anchor.anchoring.checkpoint_cose import _expected_peaks, _root_from_peaks
from capsule_anchor.anchoring.service import verify_consistency
from cll.checkpoint.core import ConsistencyProof

OLD_SIZE, NEW_SIZE = 8, 19

OLD_PEAKS = (
    "82b9390d1d5b3d6a0ec764fc8ced00367cf2baa9e608dc3ff7bc7bf83fc61d47",
    "2351aa422d6bdddf2c439428b9bdf8de2543b126eea823ed49c4fa4cdc9f0305",
)
NEW_PEAKS = (
    "58dcd05400494b7f0adbb38e23af6e8bc0c32ef02271e780c5980da51dc6d5ca",
    "176eefb02626addc2f27ef089089468cde4184d85fb6c1515d61909a987f55f1",
    "bb61787a0dfba7c43b7397cac63bd8f908ee55a83e4bed28b915bd39528d6a78",
)
OLD_ROOT = bytes.fromhex("d9b12f8bbe971597b2798b047cf8c32a97e29398b62c5423cc025582dea8599f")
NEW_ROOT = bytes.fromhex("6078605a1f8fbe922b567c81e3913861bea98295944bb347ea54e5a7fadabc34")
WITNESS = (
    ("10cba8bd863f85ca8caa7bd27a71222c9666b96aa81b76ea395297c46f6755e9",),
    (
        "7bc4956fdc9e23e961db83224792c179f11c35ec3f393a79fe5433968887e43e",
        "7c3002f0726bf19b6849834dc165e9d9db786fe118b3550fa51218ac904272ae",
        "82b9390d1d5b3d6a0ec764fc8ced00367cf2baa9e608dc3ff7bc7bf83fc61d47",
    ),
)


def _proof() -> ConsistencyProof:
    return ConsistencyProof(
        v=1,
        kind="consistency",
        size_a=OLD_SIZE,
        size_b=NEW_SIZE,
        old_peaks=OLD_PEAKS,
        witness=WITNESS,
        new_peaks=NEW_PEAKS,
    )


def test_an_old_logs_peaks_fold_to_its_root() -> None:
    for size, peaks, root in ((OLD_SIZE, OLD_PEAKS, OLD_ROOT), (NEW_SIZE, NEW_PEAKS, NEW_ROOT)):
        assert _expected_peaks(size) == len(peaks)
        assert _root_from_peaks([bytes.fromhex(p) for p in peaks]) == root


def test_an_old_logs_consistency_proof_still_verifies() -> None:
    assert verify_consistency(OLD_ROOT, OLD_SIZE, NEW_ROOT, NEW_SIZE, _proof())
    # and it is a real check: another old root does not pass
    assert not verify_consistency(NEW_ROOT, OLD_SIZE, NEW_ROOT, NEW_SIZE, _proof())
