"""Tests for the initial impossible-travel detection rule."""

import csv
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from monitor.rules import detect_impossible_travel
from monitor.schemas import IdentityEvent

PROJECT_ROOT = Path(__file__).resolve().parents[1]
GENERATOR = PROJECT_ROOT / "scripts" / "generate_demo_data.py"


def generated_identity_events(tmp_path: Path) -> list[IdentityEvent]:
    """Run the public generator and load its identity telemetry through its schema."""
    output_dir = tmp_path / "generated"
    subprocess.run(
        [sys.executable, str(GENERATOR), "--output-dir", str(output_dir)],
        check=True,
        cwd=PROJECT_ROOT,
    )
    with (output_dir / "identity_events.csv").open(newline="", encoding="utf-8") as file:
        return [IdentityEvent(**row) for row in csv.DictReader(file)]


def test_impossible_travel_rule_fires_on_injected_scenario(tmp_path: Path) -> None:
    """The injected Toronto-to-London pair must produce an impossible-travel alert."""
    alerts = detect_impossible_travel(generated_identity_events(tmp_path))

    assert len(alerts) == 2
    alert = next(alert for alert in alerts if alert.account_id == "acct-007")
    assert alert.distance_km > 500
    assert alert.implied_speed_kmh > 900


def test_impossible_travel_rule_does_not_fire_on_benign_week(tmp_path: Path) -> None:
    """The seven-day benign data window must not produce an alert."""
    injection_start = datetime(2026, 8, 17, tzinfo=UTC)
    benign_events = [
        event for event in generated_identity_events(tmp_path) if event.timestamp < injection_start
    ]

    assert detect_impossible_travel(benign_events) == []
