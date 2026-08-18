"""Documented detection rules for validated synthetic security telemetry."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import pairwise
from math import asin, cos, radians, sin, sqrt
from typing import Literal, Protocol
from uuid import UUID
from zoneinfo import ZoneInfo

from monitor.schemas import AccountChangeEvent, AuthenticationEvent, IdentityEvent, TradeEvent

EARTH_RADIUS_KM = 6371.0088
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
Severity = Literal["low", "medium", "high", "critical"]


class CorrelatableAlert(Protocol):
    """Common evidence fields used by alert correlation and reporting."""

    account_id: str
    timestamp: datetime
    severity: Severity
    signal_type: str


@dataclass(frozen=True)
class ImpossibleTravelAlert:
    """Evidence produced when an account's two sign-ins imply impossible travel."""

    account_id: str
    previous_event_id: UUID
    current_event_id: UUID
    timestamp: datetime
    distance_km: float
    elapsed_hours: float
    implied_speed_kmh: float
    severity: Severity = "high"
    signal_type: str = "impossible_travel"


@dataclass(frozen=True)
class MFAFatigueAlert:
    """Evidence of repeated rejected/expired MFA pushes followed by success."""

    account_id: str
    timestamp: datetime
    successful_login_event_id: UUID
    failed_mfa_event_ids: tuple[UUID, ...]
    denial_or_timeout_count: int
    severity: Severity = "high"
    signal_type: str = "mfa_fatigue"


@dataclass(frozen=True)
class RiskyAccountChangeAlert:
    """A sensitive account change occurring shortly after a risky sign-in."""

    account_id: str
    timestamp: datetime
    risky_login_signal: str
    risky_login_timestamp: datetime
    account_change_event_id: UUID
    change_type: str
    minutes_after_login: float
    severity: Severity = "critical"
    signal_type: str = "risky_account_change"


@dataclass(frozen=True)
class CancelRatioAlert:
    """A recent cancellation ratio that materially exceeds account baseline."""

    account_id: str
    timestamp: datetime
    baseline_cancel_ratio: float
    current_cancel_ratio: float
    ratio_increase: float
    current_event_ids: tuple[UUID, ...]
    severity: Severity = "medium"
    signal_type: str = "cancel_to_order_anomaly"


@dataclass(frozen=True)
class AfterHoursBurstAlert:
    """A burst of high-notional orders outside regular US market hours."""

    account_id: str
    timestamp: datetime
    order_event_ids: tuple[UUID, ...]
    order_count: int
    total_notional: float
    severity: Severity = "high"
    signal_type: str = "after_hours_high_notional_burst"


def _haversine_distance_km(first: IdentityEvent, second: IdentityEvent) -> float:
    """Return great-circle distance between the two sign-in coordinates."""
    latitude_delta = radians(second.latitude - first.latitude)
    longitude_delta = radians(second.longitude - first.longitude)
    first_latitude = radians(first.latitude)
    second_latitude = radians(second.latitude)
    haversine = (
        sin(latitude_delta / 2) ** 2
        + cos(first_latitude) * cos(second_latitude) * sin(longitude_delta / 2) ** 2
    )
    return 2 * EARTH_RADIUS_KM * asin(sqrt(haversine))


def detect_impossible_travel(
    events: Iterable[IdentityEvent],
    distance_threshold_km: float = 500.0,
    speed_threshold_kmh: float = 900.0,
) -> list[ImpossibleTravelAlert]:
    """Flag sequential sign-ins more than 500 km apart requiring >900 km/h travel.

    Events are grouped per account and sorted by UTC timestamp. Equal timestamps
    at different locations are treated as infinite speed.
    """
    events_by_account: dict[str, list[IdentityEvent]] = defaultdict(list)
    for event in events:
        events_by_account[event.account_id].append(event)

    alerts: list[ImpossibleTravelAlert] = []
    for account_events in events_by_account.values():
        ordered_events = sorted(account_events, key=lambda event: event.timestamp)
        for previous, current in pairwise(ordered_events):
            distance_km = _haversine_distance_km(previous, current)
            if distance_km <= distance_threshold_km:
                continue
            elapsed_hours = (current.timestamp - previous.timestamp).total_seconds() / 3600
            implied_speed_kmh = float("inf") if elapsed_hours == 0 else distance_km / elapsed_hours
            if implied_speed_kmh > speed_threshold_kmh:
                alerts.append(
                    ImpossibleTravelAlert(
                        account_id=current.account_id,
                        previous_event_id=previous.event_id,
                        current_event_id=current.event_id,
                        timestamp=current.timestamp,
                        distance_km=distance_km,
                        elapsed_hours=elapsed_hours,
                        implied_speed_kmh=implied_speed_kmh,
                    )
                )
    return alerts


def detect_mfa_fatigue(
    events: Iterable[AuthenticationEvent],
    minimum_failures: int = 5,
    window: timedelta = timedelta(minutes=10),
) -> list[MFAFatigueAlert]:
    """Flag 5+ MFA push denials/timeouts in 10 minutes followed by login success.

    The sequence is evaluated separately for each account. Only outcomes before
    the successful login count, preventing a later noisy sequence from changing
    the evidence for an earlier success.
    """
    events_by_account: dict[str, list[AuthenticationEvent]] = defaultdict(list)
    for event in events:
        events_by_account[event.account_id].append(event)

    alerts: list[MFAFatigueAlert] = []
    failed_outcomes = {"mfa_push_denied", "mfa_push_timeout"}
    for account_id, account_events in events_by_account.items():
        ordered_events = sorted(account_events, key=lambda event: event.timestamp)
        for event in ordered_events:
            if event.outcome != "login_success":
                continue
            failures = [
                candidate
                for candidate in ordered_events
                if candidate.outcome in failed_outcomes
                and event.timestamp - window <= candidate.timestamp < event.timestamp
            ]
            if len(failures) >= minimum_failures:
                alerts.append(
                    MFAFatigueAlert(
                        account_id=account_id,
                        timestamp=event.timestamp,
                        successful_login_event_id=event.event_id,
                        failed_mfa_event_ids=tuple(failure.event_id for failure in failures),
                        denial_or_timeout_count=len(failures),
                    )
                )
    return alerts


def detect_risky_account_changes(
    flagged_logins: Iterable[CorrelatableAlert],
    account_changes: Iterable[AccountChangeEvent],
    window: timedelta = timedelta(minutes=30),
) -> list[RiskyAccountChangeAlert]:
    """Flag API key, withdrawal destination, or MFA additions within 30 minutes.

    A caller supplies prior flagged-login alerts (for example, impossible travel).
    The allowed change types are intentionally narrow because those actions can
    directly establish persistence or move funds.
    """
    risky_change_types = {
        "api_key_created",
        "withdrawal_destination_added",
        "mfa_method_added",
    }
    logins_by_account: dict[str, list[CorrelatableAlert]] = defaultdict(list)
    for login in flagged_logins:
        logins_by_account[login.account_id].append(login)

    alerts: list[RiskyAccountChangeAlert] = []
    for change in sorted(account_changes, key=lambda event: event.timestamp):
        if change.change_type not in risky_change_types:
            continue
        for login in logins_by_account[change.account_id]:
            elapsed = change.timestamp - login.timestamp
            if timedelta(0) <= elapsed <= window:
                alerts.append(
                    RiskyAccountChangeAlert(
                        account_id=change.account_id,
                        timestamp=change.timestamp,
                        risky_login_signal=login.signal_type,
                        risky_login_timestamp=login.timestamp,
                        account_change_event_id=change.event_id,
                        change_type=change.change_type,
                        minutes_after_login=elapsed.total_seconds() / 60,
                    )
                )
    return alerts


def _cancel_ratio(events: Iterable[TradeEvent]) -> float:
    """Return cancellations divided by all order lifecycle events, or zero."""
    event_list = list(events)
    if not event_list:
        return 0.0
    cancellations = sum(event.event_type == "order_cancelled" for event in event_list)
    return cancellations / len(event_list)


def detect_cancel_to_order_ratio_anomaly(
    events: Iterable[TradeEvent],
    current_window: timedelta = timedelta(hours=1),
    baseline_window: timedelta = timedelta(days=7),
    minimum_current_events: int = 10,
    absolute_increase_threshold: float = 0.30,
) -> list[CancelRatioAlert]:
    """Flag a recent cancel ratio at least 30 percentage points above 7-day baseline.

    For each account, the most recent event ends a one-hour current window. The
    preceding seven days define its baseline. At least ten current lifecycle
    events are required to avoid alerting on very small samples.
    """
    events_by_account: dict[str, list[TradeEvent]] = defaultdict(list)
    for event in events:
        events_by_account[event.account_id].append(event)

    alerts: list[CancelRatioAlert] = []
    for account_id, account_events in events_by_account.items():
        end = max(event.timestamp for event in account_events)
        current_start = end - current_window
        baseline_start = current_start - baseline_window
        current_events = [
            event for event in account_events if current_start < event.timestamp <= end
        ]
        baseline_events = [
            event for event in account_events if baseline_start <= event.timestamp <= current_start
        ]
        if len(current_events) < minimum_current_events or not baseline_events:
            continue
        baseline_ratio = _cancel_ratio(baseline_events)
        current_ratio = _cancel_ratio(current_events)
        increase = current_ratio - baseline_ratio
        if increase >= absolute_increase_threshold:
            alerts.append(
                CancelRatioAlert(
                    account_id=account_id,
                    timestamp=end,
                    baseline_cancel_ratio=baseline_ratio,
                    current_cancel_ratio=current_ratio,
                    ratio_increase=increase,
                    current_event_ids=tuple(event.event_id for event in current_events),
                )
            )
    return alerts


def _is_after_regular_market_hours(timestamp: datetime) -> bool:
    """Return true outside 09:30–16:00 America/New_York on a weekday."""
    local_time = timestamp.astimezone(ZoneInfo("America/New_York"))
    if local_time.weekday() >= 5:
        return True
    session_start = local_time.replace(hour=9, minute=30, second=0, microsecond=0)
    session_end = local_time.replace(hour=16, minute=0, second=0, microsecond=0)
    return not session_start <= local_time <= session_end


def detect_after_hours_high_notional_burst(
    events: Iterable[TradeEvent],
    minimum_order_notional: float = 10_000.0,
    minimum_orders: int = 3,
    window: timedelta = timedelta(minutes=15),
) -> list[AfterHoursBurstAlert]:
    """Flag 3+ after-hours orders of at least $10,000 each within 15 minutes.

    Only placements are evaluated; cancellations are excluded. Regular US market
    hours are 09:30–16:00 in America/New_York on weekdays.
    """
    events_by_account: dict[str, list[TradeEvent]] = defaultdict(list)
    for event in events:
        if (
            event.event_type == "order_placed"
            and event.quantity * event.price >= minimum_order_notional
            and _is_after_regular_market_hours(event.timestamp)
        ):
            events_by_account[event.account_id].append(event)

    alerts: list[AfterHoursBurstAlert] = []
    for account_id, account_events in events_by_account.items():
        active_window: list[TradeEvent] = []
        for event in sorted(account_events, key=lambda candidate: candidate.timestamp):
            active_window.append(event)
            active_window = [
                candidate
                for candidate in active_window
                if event.timestamp - candidate.timestamp <= window
            ]
            if len(active_window) == minimum_orders:
                alerts.append(
                    AfterHoursBurstAlert(
                        account_id=account_id,
                        timestamp=event.timestamp,
                        order_event_ids=tuple(candidate.event_id for candidate in active_window),
                        order_count=len(active_window),
                        total_notional=sum(
                            candidate.quantity * candidate.price for candidate in active_window
                        ),
                    )
                )
    return alerts
