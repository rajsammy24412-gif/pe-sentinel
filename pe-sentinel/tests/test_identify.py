from pe_sentinel.identify import entropy_verdict, human_size, shannon_entropy


def test_shannon_entropy_empty() -> None:
    assert shannon_entropy(b"") == 0.0


def test_shannon_entropy_uniform() -> None:
    assert shannon_entropy(b"\x00" * 1024) == 0.0


def test_entropy_verdict_levels() -> None:
    assert "very high" in entropy_verdict(7.5)
    assert entropy_verdict(6.6) == "elevated"
    assert entropy_verdict(0.5) == "very low"
    assert entropy_verdict(4.0) == "normal"


def test_human_size() -> None:
    assert human_size(512) == "512 B"
    assert human_size(2048) == "2.0 KiB"
