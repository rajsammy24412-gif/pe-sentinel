from __future__ import annotations

import math


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte for a byte sequence."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            prob = count / length
            entropy -= prob * math.log2(prob)
    return entropy


def entropy_verdict(entropy: float) -> str:
    """Return a concise human-readable label for an entropy value."""
    if entropy >= 7.2:
        return "very high (compressed/encrypted)"
    if entropy >= 6.5:
        return "elevated"
    if entropy <= 1.0:
        return "very low"
    return "normal"


def human_size(num_bytes: int) -> str:
    """Format a byte count using binary units."""
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            return f"{value:.0f} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"
