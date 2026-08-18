"""Markdown reporting for correlated security-monitor cases."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID

from monitor.correlate import SecurityCase

RULE_EXPLANATIONS = {
    "impossible_travel": "Sequential sign-ins were over 500 km apart and required travel faster than 900 km/h.",
    "mfa_fatigue": "At least five MFA push denials or timeouts occurred within ten minutes before a successful login.",
    "risky_account_change": "A new API key, withdrawal destination, or MFA method was added within 30 minutes of a flagged risky login.",
    "cancel_to_order_anomaly": "The last-hour cancellation ratio was at least 30 percentage points above the account's preceding seven-day baseline.",
    "after_hours_high_notional_burst": "At least three $10,000+ order placements occurred outside regular US market hours within 15 minutes.",
}


def _safe_json(value: Any) -> Any:
    if isinstance(value, (datetime, UUID, Enum)):
        return str(value.value if isinstance(value, Enum) else value)
    if isinstance(value, tuple):
        return [_safe_json(item) for item in value]
    if isinstance(value, list):
        return [_safe_json(item) for item in value]
    if isinstance(value, dict):
        return {key: _safe_json(item) for key, item in value.items()}
    return value


def _recommended_action(case: SecurityCase) -> str:
    if case.severity == "critical":
        return "Temporarily restrict withdrawals and API-key creation; verify the account holder through an out-of-band channel."
    if case.severity == "high":
        return "Open an analyst investigation, challenge the active session, and review recent account changes before allowing sensitive actions."
    return "Queue for analyst review and compare the activity with the account holder's normal behavior."


def render_case_report(case: SecurityCase) -> str:
    """Render a self-contained Markdown report for one correlated case."""
    timeline = "\n".join(
        f"- {alert.timestamp.isoformat()} — **{alert.signal_type}** ({alert.severity})"
        for alert in case.alerts
    )
    explanations = "\n".join(
        f"- **{signal_type}:** {RULE_EXPLANATIONS.get(signal_type, 'Detection rule evidence.') }"
        for signal_type in sorted({alert.signal_type for alert in case.alerts})
    )
    evidence = "\n\n".join(
        "```json\n" + json.dumps(_safe_json(asdict(alert)), indent=2, sort_keys=True) + "\n```"
        for alert in case.alerts
    )
    return f"""# Security Case Report: {case.case_id}

## Executive summary

Account **{case.account_id}** generated a **{case.severity}** case from **{case.distinct_signal_types} distinct signal type(s)** between {case.started_at.isoformat()} and {case.ended_at.isoformat()}. This report contains synthetic data only.

## Timeline

{timeline}

## Entities

- Account: `{case.account_id}`
- Case ID: `{case.case_id}`
- Alert count: {len(case.alerts)}

## Rule explanations

{explanations}

## Evidence

{evidence}

## Recommended next action

{_recommended_action(case)}
"""
