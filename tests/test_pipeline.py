"""End-to-end coverage for deterministic generated pipeline artifacts."""

from pathlib import Path

from monitor.pipeline import run_pipeline
from scripts.generate_demo_data import generate_demo_data


def test_pipeline_emits_all_named_demo_signals_and_case_reports(tmp_path: Path) -> None:
    data_dir = tmp_path / "generated"
    generate_demo_data(data_dir)

    alerts, cases = run_pipeline(data_dir)

    assert {alert.signal_type for alert in alerts} == {
        "impossible_travel",
        "mfa_fatigue",
        "risky_account_change",
        "cancel_to_order_anomaly",
        "after_hours_high_notional_burst",
    }
    assert len(alerts) == 6
    assert len(cases) == 5
    assert (data_dir / "alerts.json").exists()
    assert (data_dir / "cases.json").exists()
    assert len(list((data_dir / "reports").glob("*.md"))) == 5
