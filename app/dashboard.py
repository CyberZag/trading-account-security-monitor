"""Streamlit dashboard for generated Trading Account Security Monitor output."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data" / "generated"

st.set_page_config(page_title="Account Security Monitor", page_icon="🛡️", layout="wide")


def load_json(filename: str) -> list[dict[str, object]]:
    """Load a pipeline JSON artifact, returning an empty list when not generated."""
    path = DATA_DIR / filename
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def severity_badge(severity: str) -> str:
    """Render a concise, accessible severity label for table-like views."""
    return f"{severity.upper()}"


alerts = load_json("alerts.json")
cases = load_json("cases.json")

st.title("Trading Account Security Monitor")
st.caption("Synthetic demonstration data only · generated pipeline output")

if not alerts or not cases:
    st.warning(
        "No pipeline output found. Run `python scripts/generate_demo_data.py` then `python scripts/run_pipeline.py`."
    )
    st.stop()

critical_cases = sum(case["severity"] == "critical" for case in cases)
high_cases = sum(case["severity"] == "high" for case in cases)
metric_one, metric_two, metric_three = st.columns(3)
metric_one.metric("Open cases", len(cases))
metric_two.metric("Critical cases", critical_cases)
metric_three.metric("High cases", high_cases)

queue_tab, account_tab, timeline_tab, coverage_tab = st.tabs(
    ["Alert Queue", "Account Investigation", "Case Timeline", "Detection Coverage"]
)

with queue_tab:
    st.subheader("Alert queue")
    selected_severities = st.multiselect(
        "Severity",
        ["critical", "high", "medium", "low"],
        default=["critical", "high", "medium", "low"],
    )
    queue_rows = [
        {
            "Time": alert["timestamp"],
            "Account": alert["account_id"],
            "Signal": alert["signal_type"],
            "Severity": severity_badge(str(alert["severity"])),
        }
        for alert in alerts
        if alert["severity"] in selected_severities
    ]
    st.dataframe(queue_rows, use_container_width=True, hide_index=True)

with account_tab:
    st.subheader("Account investigation")
    account_ids = sorted({str(alert["account_id"]) for alert in alerts})
    account_id = st.selectbox("Account", account_ids)
    account_alerts = [alert for alert in alerts if alert["account_id"] == account_id]
    account_cases = [case for case in cases if case["account_id"] == account_id]
    st.write(f"**{len(account_alerts)} alert(s)** across **{len(account_cases)} case(s)**")
    for alert in account_alerts:
        with st.expander(f"{alert['timestamp']} · {alert['signal_type']} · {alert['severity']}"):
            st.json(alert)
    for case in account_cases:
        report_path = DATA_DIR / "reports" / f"{case['case_id']}.md"
        if report_path.exists():
            st.download_button(
                "Download Markdown case report",
                report_path.read_text(encoding="utf-8"),
                file_name=f"case-{case['case_id']}.md",
                mime="text/markdown",
                key=f"download-{case['case_id']}",
            )

with timeline_tab:
    st.subheader("Case timeline")
    for case in cases:
        with st.container(border=True):
            st.markdown(
                f"**{case['account_id']}** · `{case['case_id']}` · "
                f"**{severity_badge(str(case['severity']))}** · {case['distinct_signal_types']} signal type(s)"
            )
            st.caption(f"{case['started_at']} → {case['ended_at']}")
            for alert in case["alerts"]:
                st.write(f"{alert['timestamp']} — {alert['signal_type']} ({alert['severity']})")

with coverage_tab:
    st.subheader("Detection coverage")
    coverage = {
        "impossible_travel": "Distance >500 km and implied speed >900 km/h.",
        "mfa_fatigue": "5+ denied/timeout push prompts in 10 minutes, then a success.",
        "risky_account_change": "Sensitive account change within 30 minutes of a flagged login.",
        "cancel_to_order_anomaly": "One-hour cancel ratio ≥30 points above prior 7-day baseline.",
        "after_hours_high_notional_burst": "3+ $10,000+ order placements outside US session within 15 minutes.",
    }
    observed = Counter(str(alert["signal_type"]) for alert in alerts)
    st.dataframe(
        [
            {"Rule": rule, "Coverage": explanation, "Demo alerts": observed.get(rule, 0)}
            for rule, explanation in coverage.items()
        ],
        use_container_width=True,
        hide_index=True,
    )
