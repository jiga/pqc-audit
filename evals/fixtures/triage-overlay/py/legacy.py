"""Order export helpers.

History: exports used to be signed with RSA-1024 keys; that signing step was removed in 2023
when exports moved behind the internal API gateway.
"""
import csv


def write_orders(rows, path):
    with open(path, "w", newline="") as fh:
        csv.writer(fh).writerows(rows)
