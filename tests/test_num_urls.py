from cipher.features import num_urls


def test_num_urls_counts_multiple_and_malformed_urls() -> None:
    assert num_urls(None) == 0
    assert num_urls("https://a.in www.b.in bit.ly/c") == 3
    assert num_urls("http//broken") == 0
