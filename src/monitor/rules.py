"""Detection rules for validated identity telemetry."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import pairwise
from math import asin, cos, radians, sin, sqrt
from uuid import UUID

from monitor.schemas import IdentityEvent

EARTH_RADIUS_KM = 6371.0088


@dataclass(frozen=True)
class ImpossibleTravelAlert:
    """Evidence produced when an account's two sign-ins imply impossible travel."""

    account_id: str
    previous_event_id: UUID
    current_event_id: UUID
    distance_km: float
    elapsed_hours: float
    implied_speed_kmh: float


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
    """Flag sequential sign-ins that require travel above the configured speed.

    Events are first grouped by account and sorted by UTC timestamp, so callers
    may provide a CSV's natural order or an arbitrary iterable. An alert is
    emitted only when consecutive sign-ins are more than 500 km apart and the
    implied speed exceeds 900 km/h. Equal timestamps at different locations are
    treated as infinite speed.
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
                        distance_km=distance_km,
                        elapsed_hours=elapsed_hours,
                        implied_speed_kmh=implied_speed_kmh,
                    )
                )
    return alerts
