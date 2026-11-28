"""CVSS v3.1 base score calculation (FIRST specification). Scores are only computed from
vectors an analyst supplies; APIShield never invents a CVSS rating for a finding."""

from __future__ import annotations

import math

W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


class CvssError(ValueError):
    pass


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def base_score(vector: str) -> float:
    parts = vector.split("/")
    if not parts or parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        raise CvssError("Vector must start with CVSS:3.1/")
    m: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise CvssError(f"Malformed metric {part!r}")
        k, v = part.split(":", 1)
        m[k] = v
    try:
        scope = m["S"]
        iss = 1 - (1 - W["C"][m["C"]]) * (1 - W["I"][m["I"]]) * (1 - W["A"][m["A"]])
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * PR[scope][m["PR"]] * W["UI"][m["UI"]]
    except KeyError as exc:
        raise CvssError(f"Missing or invalid metric: {exc}") from exc
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _roundup(min(impact + expl, 10))
    return _roundup(min(1.08 * (impact + expl), 10))
