import time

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


def test_finds_public_and_private_ip_addresses():
    v4, private, v6 = "8.8." + "4.4", "10.1." + "2.3", "2606:4700:" + ":1111"
    assert len(scan_text(f"a {v4} b {private} c [{v6}]:443")) == 3


def test_finds_ip_address_at_the_end_of_a_sentence():
    assert len(scan_text("connect to " + "8.8." + "4.4.")) == 1


def test_ignores_documentation_ip_ranges():
    assert scan_text("192.0.2.1 198.51.100.7/24 203.0.113.10 2001:db8::5 2001:db8::/32") == []


def test_ignores_things_that_only_look_like_addresses():
    assert scan_text("v7.0.2 01:02:03 arn:aws:iam::123456789012:root x[::2] 999.1.1.1 a::b") == []


def test_long_runs_of_colons_are_scanned_quickly():
    start = time.perf_counter()
    assert scan_text(":" * 5000 + "g") == [] and time.perf_counter() - start < 0.5
