# Conformance Checker

`check.py` implements `../spec/v1.md` and `../testvectors/v1/README.md` in Python.
It recomputes every expected value and checks all 603 items.

Run the checker from the repository root:

```bash
python3 conformance/check.py        # exits non-zero on any mismatch
python3 conformance/check.py -v     # list every item
```

Requirements: Python 3 and `cryptography`.
