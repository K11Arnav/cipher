from cipher.features import urgency_score


def test_urgency_score_counts_distinct_keywords_case_insensitively() -> None:
    assert urgency_score("") == 0.0
    assert urgency_score("URGENT! Verify immediately, urgent customer.") == 3.0
