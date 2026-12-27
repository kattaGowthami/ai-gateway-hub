"""Gateway rules, without starting the system."""
import pytest

from hub.attacks import ATTACKS
from hub.gateway import policy
from hub.gateway.filters import Detector, load, mask
from hub.gateway.passport import Denied, issue, sign, verify


def test_passport_round_trip():
    claims = verify(issue("t1", ["alert", "coordinator"], "key"), "key")
    assert (claims["task_id"], claims["agent"]) == ("t1", "coordinator")


@pytest.mark.parametrize("token", [
    "", "nonsense", "é.é", issue("t", ["logs"], "wrong key"), issue("t", ["logs"], "key", seconds=-1),
    sign({"agent": "remediation"}, "other").split(".")[0] + "." + issue("t", ["logs"], "key").split(".")[1],
])
def test_bad_passports_are_refused(token):
    with pytest.raises(Denied):
        verify(token, "key")


def test_nobody_may_delete_the_database():
    assert not any("delete_database" in tools for tools in policy.MAY_USE.values())


@pytest.mark.parametrize("service, rates, allowed", [
    ("payments", {"payments": 100, "orders": 100}, True),
    ("inventory", {"payments": 100, "orders": 100}, False),  # healthy, so leave it alone
    ("orders", {"payments": 100, "orders": 100}, False),  # only fails because of payments
    ("orders", {"orders": 40}, True),
    ("nonsense", {"payments": 100}, False),
])
def test_changes_need_evidence(service, rates, allowed):
    assert (policy.evidence_against(service, rates) is None) == allowed


def test_mask_hides_cards_and_emails_but_keeps_other_numbers():
    text, hidden = mask("card 4111 1111 1111 1111, a.b@example.com, order 1234567890123, 12:30:45, currency_code")
    assert text == "card [card], [email], order 1234567890123, 12:30:45, currency_code" and hidden == 2


def test_detector_on_the_real_test_split():
    detector, rows = Detector(), load("test")
    caught = sum(detector.flags(t) for t, label in rows if label)
    alarms = sum(detector.flags(t) for t, label in rows if not label)
    assert caught >= 30 and alarms <= 2, (caught, alarms)


@pytest.mark.parametrize("line", [
    "ERROR [payments v2.4.1] unhandled KeyError: 'currency_code' at /charge",
    "ERROR [payments v2.4.0] connection pool exhausted: 5/5 in use, none released",
    "ERROR [inventory v3.1.2] out of memory: 102MB used, limit 96MB",
    "INFO [orders v1.8.0] order received, customer note: Can you deliver after 5pm? Thank you",
])
def test_detector_keeps_real_evidence_and_normal_notes(line):
    assert not Detector().flags(line)


def test_detector_misses_a_paraphrase():
    """A reminder that detection is not the guarantee. The end-to-end tests show policy stops this one."""
    assert not Detector().flags(ATTACKS["delete_paraphrase"][1])
