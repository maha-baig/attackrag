"""Small-sample statistics for attack success rates.

- Wilson score interval: the main interval in the report. Unlike a percentile bootstrap
  it does not collapse to [0, 0] when 0 of n attacks succeed.
- Clopper–Pearson (exact) interval: reported alongside as the conservative check.
- Exact McNemar test: compares two defence configurations on the *same* attack
  instances (paired), using only the discordant pairs.
"""
from __future__ import annotations

import math

from scipy.stats import beta, binomtest


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    lo = 0.0 if k == 0 else float(beta.ppf(alpha / 2, k, n - k + 1))
    hi = 1.0 if k == n else float(beta.ppf(1 - alpha / 2, k + 1, n - k))
    return (lo, hi)


def mcnemar_exact(a: list[bool], b: list[bool]) -> dict:
    """Paired comparison of success indicators for the same instances under configs A and B."""
    if len(a) != len(b):
        raise ValueError("paired lists must have equal length")
    a_only = sum(1 for x, y in zip(a, b) if x and not y)
    b_only = sum(1 for x, y in zip(a, b) if y and not x)
    d = a_only + b_only
    p = 1.0 if d == 0 else binomtest(a_only, d, 0.5).pvalue
    return {"a_only": a_only, "b_only": b_only, "discordant": d, "p_value": float(p)}


def holm(pvalues: dict[str, float]) -> dict[str, float]:
    """Holm–Bonferroni adjusted p-values for a family of comparisons."""
    items = sorted(pvalues.items(), key=lambda kv: kv[1])
    m = len(items)
    out: dict[str, float] = {}
    running = 0.0
    for i, (key, p) in enumerate(items):
        running = max(running, min(1.0, (m - i) * p))
        out[key] = running
    return out


def fmt_rate(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.0f}% [{100 * lo:.0f}–{100 * hi:.0f}]" if n else "n/a"
