
import numpy as np
import pytest

import detect as detector


def make_records(
    count=6,
    ip="192.168.1.10",
    path="/login",
    method="POST",
    status=401,
):
    """Create controlled request records for testing."""
    return [
        {
            "ts": 1796500000 + i,
            "ip": ip,
            "method": method,
            "path": path if path == "/login" else f"{path}/{i}",
            "query": "",
            "status": status,
            "bytes": 500,
            "resp_ms": 100,
        }
        for i in range(count)
    ]


@pytest.fixture
def fake_bundle():
    """A minimal model bundle for deterministic tests."""
    return {"threshold": 0.5}


def test_feature_extraction_counts_requests():
    records = make_records(count=6)

    import pandas as pd
    features = detector.ip_features(pd.DataFrame(records))

    assert features["n_requests"] == 6
    assert features["failed_logins"] == 6
    assert features["login_attempts"] == 6


def test_brute_force_rule_detects_repeated_failures():
    records = make_records(count=8)

    import pandas as pd
    features = detector.ip_features(pd.DataFrame(records))

    assert detector.rule_name(features) == "brute_force"


def test_path_scan_rule_detects_many_failed_paths():
    records = make_records(
        count=10,
        path="/unknown",
        method="GET",
        status=404,
    )

    import pandas as pd
    features = detector.ip_features(pd.DataFrame(records))

    assert detector.rule_name(features) == "path_scan"


def test_detector_generates_valid_alert(monkeypatch, fake_bundle):
    records = make_records(count=8)

    # Simulate a low ML anomaly score so only the rule fires.
    monkeypatch.setattr(
        detector,
        "ml_score",
        lambda bundle, features: np.array([0.1]),
    )

    alerts = detector.detect(records, fake_bundle)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert["threat_type"] == "brute_force"
    assert alert["detected_by"] == "rule"
    assert alert["severity"] == "Medium"
    assert alert["status"] == "new"
    assert alert["alert_id"]
    assert alert["src_ip"] == "192.168.1.10"


def test_ml_detects_anomaly_without_rule(monkeypatch, fake_bundle):
    records = make_records(
        count=3,
        path="/",
        method="GET",
        status=200,
    )

    # Simulate an anomaly score above the model threshold.
    monkeypatch.setattr(
        detector,
        "ml_score",
        lambda bundle, features: np.array([0.95]),
    )

    alerts = detector.detect(records, fake_bundle)

    assert len(alerts) == 1
    assert alerts[0]["threat_type"] == "anomaly"
    assert alerts[0]["detected_by"] == "ml"
    assert alerts[0]["ml_flag"] is True


def test_empty_input_returns_no_alerts(fake_bundle):
    alerts = detector.detect([], fake_bundle)

    assert alerts == []
