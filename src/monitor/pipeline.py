"""Load generated telemetry, run detections, and write case-ready output."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from monitor.correlate import _json_value, case_to_dict, correlate_alerts
from monitor.reporting import render_case_report
from monitor.rules import (
    detect_after_hours_high_notional_burst,
    detect_cancel_to_order_ratio_anomaly,
    detect_impossible_travel,
    detect_mfa_fatigue,
    detect_risky_account_changes,
)
from monitor.schemas import AccountChangeEvent, AuthenticationEvent, IdentityEvent, TradeEvent


def _read_csv(path: Path, model: type[Any]) -> list[Any]:
    with path.open(newline="", encoding="utf-8") as file:
        return [model(**row) for row in csv.DictReader(file)]


def _read_jsonl(path: Path, model: type[Any]) -> list[Any]:
    with path.open(encoding="utf-8") as file:
        return [model(**json.loads(line)) for line in file if line.strip()]


def run_pipeline(data_dir: Path) -> tuple[list[Any], list[Any]]:
    """Run every rule and write JSON alerts, JSON cases, and Markdown reports."""
    identity_events = _read_csv(data_dir / "identity_events.csv", IdentityEvent)
    trade_events = _read_csv(data_dir / "trading_events.csv", TradeEvent)
    authentication_events = _read_jsonl(
        data_dir / "authentication_events.jsonl", AuthenticationEvent
    )
    account_changes = _read_jsonl(data_dir / "account_changes.jsonl", AccountChangeEvent)

    impossible_travel = detect_impossible_travel(identity_events)
    alerts = [
        *impossible_travel,
        *detect_mfa_fatigue(authentication_events),
        *detect_risky_account_changes(impossible_travel, account_changes),
        *detect_cancel_to_order_ratio_anomaly(trade_events),
        *detect_after_hours_high_notional_burst(trade_events),
    ]
    cases = correlate_alerts(alerts)

    (data_dir / "reports").mkdir(parents=True, exist_ok=True)
    (data_dir / "alerts.json").write_text(
        json.dumps([_json_value(asdict(alert)) for alert in alerts], indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    (data_dir / "cases.json").write_text(
        json.dumps([case_to_dict(case) for case in cases], indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    for case in cases:
        (data_dir / "reports" / f"{case.case_id}.md").write_text(
            render_case_report(case), encoding="utf-8"
        )
    return alerts, cases
