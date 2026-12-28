
def classify_risk(failed_attempts):
    if failed_attempts >= 3:
        return "HIGH"
    elif failed_attempts == 2:
        return "MEDIUM"
    else:
        return "LOW"


def test_high_risk():
    assert classify_risk(3) == "HIGH"


def test_medium_risk():
    assert classify_risk(2) == "MEDIUM"


def test_low_risk():
    assert classify_risk(1) == "LOW"


def test_zero_attempts():
    assert classify_risk(0) == "LOW"
