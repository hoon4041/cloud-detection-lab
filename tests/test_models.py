from datetime import datetime, timedelta, timezone

from cdl.models import Alert, RunRecord, principal_key


def test_principal_key_assumed_role():
    a = principal_key("arn:aws:sts::123456789012:assumed-role/lab-attacker/botocore-session-1")
    b = principal_key("arn:aws:sts::123456789012:assumed-role/lab-attacker/aws-go-sdk-99")
    assert a == b == "assumed-role/lab-attacker"


def test_principal_key_iam_role_maps_to_assumed_role():
    assert principal_key("arn:aws:iam::123456789012:role/lab-attacker") == "assumed-role/lab-attacker"


def test_principal_key_user_and_root():
    assert principal_key("arn:aws:iam::123456789012:user/alice") == "user/alice"
    assert principal_key("arn:aws:iam::123456789012:root") == "root"


def test_principal_key_unknown_returns_input():
    assert principal_key("something-else") == "something-else"


def test_runrecord_roundtrip_keeps_utc(tmp_path):
    t0 = datetime(2026, 12, 22, 1, 0, tzinfo=timezone.utc)
    r = RunRecord(
        "r1",
        "attack",
        "aws.persistence.iam-backdoor-user",
        "arn:aws:sts::123456789012:assumed-role/lab-attacker/s",
        {"detonate": (t0, t0 + timedelta(seconds=5))},
        "ok",
    )
    back = RunRecord.from_json(r.to_json())
    assert back == r and back.phases["detonate"][0].tzinfo is not None
    path = r.save(tmp_path)
    assert path == tmp_path / "r1.json"
    assert RunRecord.from_json(path.read_text()) == r


def test_alert_dict_roundtrip():
    a = Alert(
        "rid",
        "title",
        "custom",
        "ev1",
        datetime(2026, 12, 22, 1, 0, tzinfo=timezone.utc),
        "StopLogging",
        "arn:aws:sts::123456789012:assumed-role/lab-attacker/s",
    )
    assert Alert.from_dict(a.to_dict()) == a
