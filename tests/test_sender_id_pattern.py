from cipher.features import sender_id_pattern


def test_sender_id_pattern_covers_all_prd_categories() -> None:
    assert sender_id_pattern("VK-HDFCBK: KYC update") == "alphanumeric_dlt"
    assert sender_id_pattern("+911234567890: call now") == "numeric"
    assert sender_id_pattern("56161: offer") == "numeric"
    assert sender_id_pattern(None) == "unknown"
    assert sender_id_pattern("VK-HDF: too short") == "unknown"
