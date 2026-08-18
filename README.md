# Trading Account Security Monitor

A SIEM-style Python monitor that flags suspicious trading-account access using deterministic, synthetic event data.

## Why this project

This project turns day-trading domain knowledge into account-security detection practice: it looks for suspicious access around trading accounts, **not** market opportunities. It is **not a trading bot**, provides **no investment advice**, and uses **synthetic data only**.

## Architecture

```text
Synthetic event generator
        |
        +--> identity_events.csv --------+
        +--> authentication_events.jsonl -+--> Pydantic schemas --> rules --> alerts --> cases --> reports/dashboard
        +--> trading_events.csv ---------+
        +--> account_changes.jsonl -------+
```

## Threat-model summary

The monitored assets are trading-account identities, active sessions/devices, order activity, and account settings. The detections cover impossible travel, MFA fatigue, risky changes after a flagged login, cancellation anomalies, and after-hours high-notional order bursts. All telemetry and reports are synthetic. See [the threat model](docs/threat-model.md) for assumptions, telemetry, and boundaries.

## Quick start

```bash
git clone https://github.com/CyberZag/trading-account-security-monitor.git
cd trading-account-security-monitor
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
python scripts/generate_demo_data.py
python scripts/run_pipeline.py
pytest -q
ruff check .
black --check .
streamlit run app/dashboard.py
```

The generator uses seed `20260817` and writes ignored output under `data/generated/`. It injects five named cases: `case-001-impossible-travel`, `case-002-mfa-fatigue`, `case-003-risky-change`, `case-004-cancel-anomaly`, and `case-005-afterhours-burst`.

## Detection rules

- **Impossible travel:** sequential sign-ins over 500 km apart that require travel faster than 900 km/h.
- **MFA fatigue:** five or more push denials/timeouts in ten minutes followed by a successful login.
- **Risky account change:** new API key, withdrawal destination, or MFA method within 30 minutes of a flagged risky login.
- **Cancel-to-order ratio anomaly:** latest one-hour cancel ratio at least 30 percentage points above the preceding seven-day baseline, with at least ten current lifecycle events.
- **After-hours high-notional order burst:** three or more $10,000+ placements within 15 minutes outside 09:30–16:00 America/New_York on a weekday.

## Roadmap

- [x] **Day 1–2:** schemas, deterministic generator, impossible-travel rule, tests, and CI.
- [x] **Day 3:** MFA fatigue and risky account-change detections.
- [x] **Day 4:** cancel-to-order anomaly and after-hours high-notional burst detections.
- [x] **Day 5:** alert correlation, Markdown case reporting, and synthetic evidence example.
- [x] **Day 6:** Streamlit investigation dashboard and expanded test coverage.
- [ ] **Day 7:** screen recording and final polish.

## License

This project is released under the [MIT License](LICENSE).
