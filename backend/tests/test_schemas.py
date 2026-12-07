import pytest
from pydantic import ValidationError

from schemas import AlertCreate


@pytest.fixture
def valid_alert():
    return {
        "schema_version": "1.1",
        "alert_id": "test-alert-001",
        "timestamp": "2026-12-07T10:30:00+05:30",
        "src_ip": "192.168.1.10",
        "dst_ip": "192.168.1.20",
        "threat_type": "brute_force",
        "detected_by": "hybrid",
        "ml_flag": True,
        "anomaly_score": 0.95,
        "severity": "Critical",
        "features": {
            "n_requests": 15,
            "failed_logins": 12
        },
        "status": "new"
    }


def test_valid_alert_is_accepted(valid_alert):
    alert = AlertCreate.model_validate(valid_alert)

    assert alert.alert_id == "test-alert-001"
    assert alert.threat_type == "brute_force"
    assert alert.severity == "Critical"


def test_invalid_severity_is_rejected(valid_alert):
    valid_alert["severity"] = "Extreme"

    with pytest.raises(ValidationError):
        AlertCreate.model_validate(valid_alert)


def test_anomaly_score_outside_range_is_rejected(valid_alert):
    valid_alert["anomaly_score"] = 1.5

    with pytest.raises(ValidationError):
        AlertCreate.model_validate(valid_alert)


def test_destination_ip_can_be_missing(valid_alert):
    valid_alert["dst_ip"] = None

    alert = AlertCreate.model_validate(valid_alert)

    assert alert.dst_ip is None


def test_invalid_destination_port_is_rejected(valid_alert):
    valid_alert["dst_port"] = 70000

    with pytest.raises(ValidationError):
        AlertCreate.model_validate(valid_alert)


def test_unknown_detection_method_is_rejected(valid_alert):
    valid_alert["detected_by"] = "unknown"

    with pytest.raises(ValidationError):
        AlertCreate.model_validate(valid_alert)