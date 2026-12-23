# Code for "Evaluate the Authorization, Not Only the Match"

Standard library only, Python 3.9 or later.

| Path | Contents |
|---|---|
| `conformance/` | ASCS, the authorization-soundness conformance suite: 13 tests (T1–T13) and 7 reference designs (Sec. V of the paper) |
| `analysis/budget.py` | Reproduces every number in Sec. III ("Choosing B") |
| `analysis/per_subject_fnmr.py` | Per-subject FNMR and budget exhaustion from comparison scores (not run in the paper: no scores were measured) |

Run from this folder:

```
python3 -m unittest discover -s conformance -v   # expected PASS/FAIL matrix and liveness
python3 conformance/test_ascs.py --matrix        # prints the matrix
python3 analysis/budget.py                        # Sec. III numbers
```
