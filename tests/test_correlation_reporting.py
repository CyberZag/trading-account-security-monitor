"""Tests for 60-minute alert correlation and Markdown case reporting."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid5

from monitor.correlate import correlate_alerts
from monitor.reporting import render_case_report
from monitor.rules import ImpossibleTravelAlert, MFAFatigueAlert, RiskyAccountChangeAlert

NAMESPACE = UUID("688ed581-b1f6-4d28-a1fd-29eb2bb2a158")


def event_id(label: str):
    return uuid5(NAMESPACE, label)


def travel_alert(timestamp: datetime, account_id: str = "acct-case") -> ImpossibleTravelAlert:
    return ImpossibleTravelAlert(
        account_id=account_id,
        previous_event_id=event_id(f"previous-{timestamp.isoformat()}"),
        current_event_id=event_id(f"current-{timestamp.isoformat()}"),
        timestamp=timestamp,
        distance_km=1000.0,
        elapsed_hours=0.5,
        implied_speed_kmh=2000.0,
    )


def test_correlation_groups_same_account_signals_in_sixty_minutes() -> None:
    start = datetime(2026, 8, 17, 20, tzinfo=UTC)
    mfa = MFAFatigueAlert(
        account_id="acct-case",
        timestamp=start + timedelta(minutes=59),
        successful_login_event_id=event_id("success"),
        failed_mfa_event_ids=(event_id("failure"),),
        denial_or_timeout_count=5,
    )

    cases = correlate_alerts([mfa, travel_alert(start)])

    assert len(cases) == 1
    assert cases[0].severity == "high"
    assert cases[0].distinct_signal_types == 2
    assert len(cases[0].alerts) == 2


def test_correlation_separates_alert_outside_fixed_sixty_minute_window() -> None:
    start = datetime(2026, 8, 17, 20, tzinfo=UTC)
    late_change = RiskyAccountChangeAlert(
        account_id="acct-case",
        timestamp=start + timedelta(minutes=61),
        risky_login_signal="impossible_travel",
        risky_login_timestamp=start,
        account_change_event_id=event_id("change"),
        change_type="api_key_created",
        minutes_after_login=61,
    )

    cases = correlate_alerts([travel_alert(start), late_change])

    assert len(cases) == 2
    assert [case.severity for case in cases] == ["high", "critical"]


def test_correlation_does_not_mix_accounts() -> None:
    start = datetime(2026, 8, 17, 20, tzinfo=UTC)

    cases = correlate_alerts([travel_alert(start, "acct-one"), travel_alert(start, "acct-two")])

    assert len(cases) == 2
    assert {case.account_id for case in cases} == {"acct-one", "acct-two"}


def test_case_report_includes_required_investigation_sections() -> None:
    case = correlate_alerts([travel_alert(datetime(2026, 8, 17, 20, tzinfo=UTC))])[0]

    report = render_case_report(case)

    for section in (
        "Executive summary",
        "Timeline",
        "Entities",
        "Rule explanations",
        "Evidence",
        "Recommended next action",
    ):
        assert f"## {section}" in report
    assert "impossible_travel" in report
