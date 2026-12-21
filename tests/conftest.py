from datetime import datetime, timedelta, timezone

import boto3
import pytest
from botocore.stub import Stubber

from cdl.config import LabConfig

LAB = "123456789012"
MGMT = "111111111111"


class FakeSession:
    """Stands in for boto3.Session: hands out pre-stubbed clients by service name."""

    def __init__(self, clients, credentials=None):
        self.clients = clients
        self.credentials = credentials

    def client(self, name, **_):
        return self.clients[name]

    def get_credentials(self):
        return self.credentials


def stubbed_client(service, region="ap-northeast-2"):
    c = boto3.client(service, region_name=region, aws_access_key_id="x", aws_secret_access_key="y")
    return c, Stubber(c)


@pytest.fixture
def cfg():
    return LabConfig(
        management_account_id=MGMT,
        lab_account_id=LAB,
        attacker_profile="lab-attacker",
        admin_profile="lab-admin",
    )


@pytest.fixture
def clock():
    """Deterministic UTC clock that advances one second per call."""
    state = {"t": datetime(2026, 12, 22, 1, 0, tzinfo=timezone.utc)}

    def now():
        state["t"] += timedelta(seconds=1)
        return state["t"]

    return now
