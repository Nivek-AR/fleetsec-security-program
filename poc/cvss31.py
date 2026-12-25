"""CVSS v3.1 base score calculator (FIRST specification, base metrics only).

Used to validate that every vector string in poc/vectors.json scores exactly the reference
value published in the take-home PDF (V-01..V-10) or declared for the bonus findings.
"""

from __future__ import annotations

import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def parse(vector: str) -> dict:
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError(f"not a CVSS v3.1 vector: {vector}")
    metrics = {}
    for part in vector.split("/")[1:]:
        key, _, value = part.partition(":")
        if key in metrics:
            raise ValueError(f"duplicate metric {key} in {vector}")
        metrics[key] = value
    missing = [m for m in REQUIRED_METRICS if m not in metrics]
    if missing:
        raise ValueError(f"missing metrics {missing} in {vector}")
    return metrics


def _roundup(value: float) -> float:
    integer = int(round(value * 100000))
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def score(vector: str) -> float:
    m = parse(vector)
    scope_changed = m["S"] == "C"
    av = AV[m["AV"]]
    ac = AC[m["AC"]]
    pr = (PR_CHANGED if scope_changed else PR_UNCHANGED)[m["PR"]]
    ui = UI[m["UI"]]
    c, i, a = CIA[m["C"]], CIA[m["I"]], CIA[m["A"]]

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))


def severity(value: float) -> str:
    if value == 0:
        return "NONE"
    if value < 4.0:
        return "LOW"
    if value < 7.0:
        return "MEDIUM"
    if value < 9.0:
        return "HIGH"
    return "CRITICAL"
