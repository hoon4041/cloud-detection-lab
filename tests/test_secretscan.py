from cdl.lab.secretscan import scan_text


def test_finds_access_key_and_account_id():
    # Built at runtime so this file itself passes the pre-commit scan.
    key, acct = "AKIA" + "ABCDEFGHIJKLMNOP", "2109876" + "54321"
    found = scan_text(f"key={key} acct {acct}")
    assert len(found) == 2


def test_finds_secret_key_assignment():
    secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "0123456789"
    assert len(scan_text("aws_secret" + "_access_key = " + secret)) == 1


def test_ignores_dummy_secret_kwarg():
    assert scan_text('boto3.client("sts", aws_secret' + '_access_key="y")') == []


def test_ignores_repeated_digit_placeholder_ids():
    assert scan_text("222222222222 999999999999") == []


def test_ignores_documentation_placeholders():
    assert scan_text("123456789012 111111111111 AKIAIOSFODNN7EXAMPLE") == []


def test_ignores_stratus_fictitious_external_account():
    # Public, fictitious account used by Stratus Red Team detonations.
    assert scan_text("arn:aws:iam::193672423079:root") == []


def test_ignores_uuid_tail_digits():
    assert scan_text("id: 5f2c3a4e-0000-4000-8000-" + "0000000000" + "01") == []


def test_still_finds_account_id_inside_resource_name():
    assert len(scan_text("bucket cdl-benign-" + "2109876" + "54321" + "-x")) == 1
