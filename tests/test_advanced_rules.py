"""Positive and negative coverage for MFA fatigue, risky account change, cancel ratio, and after-hours burst."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid5

from monitor.rules import (
    ImpossibleTravelAlert,
    detect_after_hours_high_notional_burst,
    detect_cancel_to_order_ratio_anomaly,
    detect_mfa_fatigue,
    detect_risky_account_changes,
)
from monitor.schemas import AccountChangeEvent, AuthenticationEvent, TradeEvent

NAMESPACE = UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


def event_id(label: str):
    """Create stable UUIDs without a random dependency in test evidence."""
    return uuid5(NAMESPACE, label)


def auth_event(label: str, timestamp: datetime, outcome: str) -> AuthenticationEvent:
    return AuthenticationEvent(
        event_id=event_id(label),
        timestamp=timestamp,
        account_id="acct-test",
        ip_address="198.51.100.1",
        device_id="device-test",
        outcome=outcome,
        method="push" if outcome != "login_success" else "password",
    )


def trade_event(label: str, timestamp: datetime, event_type: str = "order_placed") -> TradeEvent:
    return TradeEvent(
        event_id=event_id(label),
        timestamp=timestamp,
        account_id="acct-test",
        ip_address="198.51.100.1",
        device_id="device-test",
        instrument="SPY",
        side="buy",
        quantity=100,
        price=200.0,
        order_type="limit",
        event_type=event_type,
    )


def test_mfa_fatigue_fires_after_five_denials_and_success() -> None:
    start = datetime(2026, 8, 17, 18, tzinfo=UTC)
    events = [
        auth_event(f"failure-{index}", start + timedelta(minutes=index), "mfa_push_denied")
        for index in range(5)
    ]
    events.append(auth_event("success", start + timedelta(minutes=8), "login_success"))

    alerts = detect_mfa_fatigue(events)

    assert len(alerts) == 1
    assert alerts[0].denial_or_timeout_count == 5
    assert alerts[0].successful_login_event_id == event_id("success")


def test_mfa_fatigue_ignores_four_denials_before_success() -> None:
    start = datetime(2026, 8, 17, 18, tzinfo=UTC)
    events = [
        auth_event(f"failure-{index}", start + timedelta(minutes=index), "mfa_push_timeout")
        for index in range(4)
    ]
    events.append(auth_event("success", start + timedelta(minutes=8), "login_success"))

    assert detect_mfa_fatigue(events) == []


def test_risky_account_change_fires_within_thirty_minutes() -> None:
    login_time = datetime(2026, 8, 17, 20, tzinfo=UTC)
    login = ImpossibleTravelAlert(
        account_id="acct-test",
        previous_event_id=event_id("previous"),
        current_event_id=event_id("current"),
        timestamp=login_time,
        distance_km=600.0,
        elapsed_hours=0.5,
        implied_speed_kmh=1200.0,
    )
    change = AccountChangeEvent(
        event_id=event_id("api-key"),
        timestamp=login_time + timedelta(minutes=29),
        account_id="acct-test",
        ip_address="203.0.113.2",
        device_id="device-new",
        change_type="api_key_created",
        change_detail="test key",
    )

    alerts = detect_risky_account_changes([login], [change])

    assert len(alerts) == 1
    assert alerts[0].change_type == "api_key_created"
    assert alerts[0].minutes_after_login == 29


def test_risky_account_change_ignores_late_change() -> None:
    login_time = datetime(2026, 8, 17, 20, tzinfo=UTC)
    login = ImpossibleTravelAlert(
        account_id="acct-test",
        previous_event_id=event_id("previous"),
        current_event_id=event_id("current"),
        timestamp=login_time,
        distance_km=600.0,
        elapsed_hours=0.5,
        implied_speed_kmh=1200.0,
    )
    change = AccountChangeEvent(
        event_id=event_id("late-api-key"),
        timestamp=login_time + timedelta(minutes=31),
        account_id="acct-test",
        ip_address="203.0.113.2",
        device_id="device-new",
        change_type="api_key_created",
        change_detail="late test key",
    )

    assert detect_risky_account_changes([login], [change]) == []


def test_cancel_ratio_anomaly_fires_when_recent_ratio_exceeds_baseline() -> None:
    end = datetime(2026, 8, 17, 20, tzinfo=UTC)
    baseline = [trade_event(f"baseline-{day}", end - timedelta(days=day + 1)) for day in range(7)]
    current = [
        trade_event(
            f"current-{index}",
            end - timedelta(minutes=10 - index),
            "order_cancelled" if index < 8 else "order_placed",
        )
        for index in range(10)
    ]

    alerts = detect_cancel_to_order_ratio_anomaly([*baseline, *current])

    assert len(alerts) == 1
    assert alerts[0].baseline_cancel_ratio == 0
    assert alerts[0].current_cancel_ratio == 0.8
    assert alerts[0].ratio_increase >= 0.3


def test_cancel_ratio_anomaly_ignores_small_increase() -> None:
    end = datetime(2026, 8, 17, 20, tzinfo=UTC)
    baseline = [
        trade_event(
            f"baseline-{index}",
            end - timedelta(days=1, minutes=index),
            "order_cancelled" if index < 5 else "order_placed",
        )
        for index in range(10)
    ]
    current = [
        trade_event(
            f"current-{index}",
            end - timedelta(minutes=10 - index),
            "order_cancelled" if index < 7 else "order_placed",
        )
        for index in range(10)
    ]

    assert detect_cancel_to_order_ratio_anomaly([*baseline, *current]) == []


def test_after_hours_burst_fires_for_three_high_notional_orders() -> None:
    start = datetime(2026, 8, 17, 21, tzinfo=UTC)  # 17:00 EDT on Monday.
    events = [
        trade_event(f"burst-{index}", start + timedelta(minutes=index * 4)) for index in range(3)
    ]

    alerts = detect_after_hours_high_notional_burst(events)

    assert len(alerts) == 1
    assert alerts[0].order_count == 3
    assert alerts[0].total_notional == 60_000


def test_after_hours_burst_ignores_same_orders_during_regular_session() -> None:
    start = datetime(2026, 8, 17, 15, tzinfo=UTC)  # 11:00 EDT on Monday.
    events = [
        trade_event(f"regular-{index}", start + timedelta(minutes=index * 4)) for index in range(3)
    ]

    assert detect_after_hours_high_notional_burst(events) == []
