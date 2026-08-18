"""Alert-to-case correlation for synthetic monitor output."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict, dataclass, is_dataclass
from datetime import datetime, timedelta
from enum import Enum
from typing import Any
from uuid import UUID, uuid5

from monitor.rules import SEVERITY_RANK, CorrelatableAlert, Severity

CASE_NAMESPACE = UUID("c8e7b55c-2dd0-4c42-b0f4-4be8f22397e1")


@dataclass(frozen=True)
class SecurityCase:
    """A set of same-account alerts falling within one 60-minute case window."""

    case_id: str
    account_id: str
    started_at: datetime
    ended_at: datetime
    severity: Severity
    distinct_signal_types: int
    alerts: tuple[CorrelatableAlert, ...]


def correlate_alerts(
    alerts: Iterable[CorrelatableAlert], window: timedelta = timedelta(minutes=60)
) -> list[SecurityCase]:
    """Group same-account alerts into fixed 60-minute windows.

    Each case window begins with its earliest alert; later alerts join only if
    their timestamp is no more than 60 minutes after that first alert. Case
    severity is the highest alert severity, while ``distinct_signal_types``
    records how many independent detection types contributed evidence.
    """
    by_account: dict[str, list[CorrelatableAlert]] = defaultdict(list)
    for alert in alerts:
        by_account[alert.account_id].append(alert)

    cases: list[SecurityCase] = []
    for account_id, account_alerts in by_account.items():
        ordered = sorted(account_alerts, key=lambda alert: alert.timestamp)
        groups: list[list[CorrelatableAlert]] = []
        current_group: list[CorrelatableAlert] = []
        group_start: datetime | None = None
        for alert in ordered:
            if group_start is None or alert.timestamp - group_start <= window:
                current_group.append(alert)
                group_start = group_start or alert.timestamp
            else:
                groups.append(current_group)
                current_group = [alert]
                group_start = alert.timestamp
        if current_group:
            groups.append(current_group)

        for group in groups:
            signal_types = {alert.signal_type for alert in group}
            severity = max(group, key=lambda alert: SEVERITY_RANK[alert.severity]).severity
            started_at = group[0].timestamp
            ended_at = group[-1].timestamp
            id_material = "|".join(
                [account_id, started_at.isoformat()]
                + [f"{alert.signal_type}:{alert.timestamp.isoformat()}" for alert in group]
            )
            cases.append(
                SecurityCase(
                    case_id=str(uuid5(CASE_NAMESPACE, id_material)),
                    account_id=account_id,
                    started_at=started_at,
                    ended_at=ended_at,
                    severity=severity,
                    distinct_signal_types=len(signal_types),
                    alerts=tuple(group),
                )
            )
    return sorted(cases, key=lambda case: case.started_at)


def _json_value(value: Any) -> Any:
    """Convert dataclass evidence to JSON-safe values for the dashboard."""
    if is_dataclass(value):
        return {key: _json_value(item) for key, item in asdict(value).items()}
    if isinstance(value, (datetime, UUID, Enum)):
        return str(value.value if isinstance(value, Enum) else value)
    if isinstance(value, tuple):
        return [_json_value(item) for item in value]
    if isinstance(value, list):
        return [_json_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _json_value(item) for key, item in value.items()}
    return value


def case_to_dict(case: SecurityCase) -> dict[str, Any]:
    """Serialize a case while retaining each alert's evidence fields."""
    payload = _json_value(case)
    payload["severity_summary"] = f"{case.severity} · {case.distinct_signal_types} signal types"
    return payload
