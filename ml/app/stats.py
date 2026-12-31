"""Robust statistics. Median / MAD instead of mean / standard deviation, because traffic is heavy-tailed and one flood would otherwise stretch the
baseline it is judged against. Every function states what it does when the data is missing, constant or too small; none of them guesses."""
from __future__ import annotations
import math
from typing import Optional, Sequence

MAD_SCALE = 1.4826            # makes MAD comparable to a standard deviation for roughly normal data


def median(xs: Sequence[float]) -> float:
    s = sorted(xs)
    n = len(s)
    if n == 0:
        raise ValueError('median of empty sequence')
    return float(s[n // 2]) if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def summarize(xs: Sequence[float]) -> Optional[dict]:
    """median, MAD, p95, max and n of finite values; None when there are none."""
    v = [float(x) for x in xs if x is not None and math.isfinite(x)]
    if not v:
        return None
    med = median(v)
    mad = median([abs(x - med) for x in v])
    s = sorted(v)
    p95 = s[min(len(s) - 1, int(math.ceil(0.95 * len(s))) - 1)]
    return {'median': med, 'mad': mad, 'p95': p95, 'max': s[-1], 'n': len(v)}


def scale_for(median_: float, mad: float, floor_abs: float = 1.0, floor_rel: float = 0.1) -> float:
    """Spread used as the denominator. When MAD is zero (a metric that is mostly constant) a zero denominator would turn any change into an
    infinite score, so a floor is applied: at least `floor_abs`, and at least `floor_rel` of the median. The floor is part of the evidence shown."""
    return max(MAD_SCALE * mad, floor_abs, floor_rel * abs(median_))


def robust_z(value: float, median_: float, mad: float, n: int, min_samples: int, floor_abs: float = 1.0) -> Optional[float]:
    """(value - median) / (1.4826 * MAD), with the floor above. None when the baseline is too small or the value is not finite."""
    if value is None or not math.isfinite(value) or n < min_samples or not math.isfinite(median_) or not math.isfinite(mad):
        return None
    return (value - median_) / scale_for(median_, mad, floor_abs)


def to_unit(z: Optional[float], z_threshold: float, z_max: float) -> float:
    """Map a z-score to 0..1 for scoring: 0 at or below the threshold, 1 at z_max, linear between. Not a probability."""
    if z is None or z <= z_threshold:
        return 0.0
    return min(1.0, (z - z_threshold) / max(1e-9, z_max - z_threshold))


def cv(xs: Sequence[float]) -> Optional[float]:
    """Coefficient of variation (std / mean); None when undefined."""
    if len(xs) < 2:
        return None
    m = sum(xs) / len(xs)
    if m <= 0:
        return None
    var = sum((x - m) ** 2 for x in xs) / (len(xs) - 1)
    return math.sqrt(var) / m
