# Trading Account Security Monitor

A Python lab that runs five account-security detections over fabricated data and groups the alerts into cases, with a Streamlit dashboard.

This is a lab on synthetic data. It is not a live monitor. It does not connect to any broker or account. It is not a trading bot and gives no investment advice.

![Dashboard demo: alert queue, case timeline, detection coverage](evidence/demo.gif)

## What it is

A small SIEM-style pipeline on synthetic events. `scripts/generate_demo_data.py` writes seeded sign-in, authentication, order, and account-change events. Pydantic schemas in `src/monitor/schemas.py` mark every event `synthetic` and require a timezone-aware UTC timestamp. `src/monitor/pipeline.py` runs the five rules. Same-account alerts that fall within 60 minutes of the first alert in the group become one case (`src/monitor/correlate.py`). Each case is written as a Markdown report (`src/monitor/reporting.py`). The Streamlit app (`app/dashboard.py`) has four tabs: Alert Queue, Account Investigation, Case Timeline, and Detection Coverage.

The setting is trading accounts. The rules look for suspicious account access. The detections themselves are general account-takeover patterns.

## What the five detections do

Names in parentheses are the `signal_type` values in `src/monitor/rules.py`.

1. Impossible travel (`impossible_travel`): sequential sign-ins for the same account, sorted by timestamp, more than 500 km apart, with implied speed above 900 km/h. Distance uses the latitude and longitude on the sign-in event. Two events with the same timestamp and different coordinates are treated as infinite speed.
2. MFA fatigue (`mfa_fatigue`): five or more `mfa_push_denied` or `mfa_push_timeout` outcomes in the ten minutes before a `login_success` on the same account. A failure at the success timestamp does not count. Other authentication outcomes are not in the schema.
3. Risky account change (`risky_account_change`): an `api_key_created`, `withdrawal_destination_added`, or `mfa_method_added` event from 0 to 30 minutes after an impossible-travel alert on the same account. `run_pipeline` passes only impossible-travel alerts into this rule. `password_reset` and `recovery_email_changed` are valid account-change types and are not flagged.
4. Cancel-to-order ratio anomaly (`cancel_to_order_anomaly`): for each account, the latest order event ends a one-hour window. The cancel ratio in that window (cancellations divided by all order lifecycle events) is at least 30 percentage points above the ratio in the preceding seven days. The current window needs at least ten events, and the baseline window needs at least one.
5. After-hours high-notional burst (`after_hours_high_notional_burst`): `order_placed` events whose quantity times price is at least $10,000, before 09:30 or after 16:00 America/New_York on a weekday, or at any time on Saturday or Sunday. The rule records a window when it reaches three qualifying placements at most 15 minutes apart. Cancellations are not counted. 09:30 and 16:00 themselves are inside the regular session.

## Results on the demo data

With seed `20260817` the pipeline writes 6 alerts and 5 cases. The generator injects five named scenarios: `case-001-impossible-travel`, `case-002-mfa-fatigue`, `case-003-risky-change`, `case-004-cancel-anomaly`, and `case-005-afterhours-burst`. The risky-change scenario also includes an impossible-travel sign-in, so that scenario contributes two alerts. Those two alerts share an account and fall inside one 60-minute case, which is why five scenarios produce six alerts and five cases. The command log is [evidence/logs/demo_pipeline_output.txt](evidence/logs/demo_pipeline_output.txt).

Account identifiers in the generator are synthetic (`acct-001` and similar). The files do not describe a real broker, customer, account, or incident. City labels are real place names with approximate coordinates.

## Screenshots

`evidence/demo.gif` is three frames, two seconds each, built from the Alert Queue, Case Timeline, and Detection Coverage captures (`evidence/build_demo_assets.py`). `evidence/capture_dashboard.py` takes those three screenshots from a local headless Chromium session against a Streamlit app on `127.0.0.1:8501`.

![Alert Queue](evidence/screenshots/alert_queue.png)

![Case Timeline](evidence/screenshots/case_timeline.png)

![Detection Coverage](evidence/screenshots/detection_coverage.png)

![Rendered pipeline log](evidence/screenshots/pipeline_run.png)

`evidence/screenshots/pipeline_run.png` is a rendered image of the verbatim command log, not a photograph of a terminal.

## How to run it

Requires Python 3.10 or newer. Continuous integration in `.github/workflows/ci.yml` uses Python 3.11.

```bash
git clone https://github.com/CyberZag/trading-account-security-monitor.git
cd trading-account-security-monitor
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python scripts/generate_demo_data.py --seed 20260817
python scripts/run_pipeline.py
pytest -q
ruff check .
black --check .
streamlit run app/dashboard.py
```

On Windows, activate with `.venv\Scripts\activate` instead of the `source` line.

The generator's default seed is `20260817`. It writes `data/generated/`, which is gitignored. The dashboard reads that directory and shows a warning if the pipeline output is missing.

## Layout

- `src/monitor/schemas.py`: Pydantic event schemas
- `src/monitor/rules.py`: the five detections
- `src/monitor/pipeline.py`: load the generated files, run the rules, write alerts, cases, and reports
- `src/monitor/correlate.py`: group same-account alerts into 60-minute cases
- `src/monitor/reporting.py`: Markdown case reports, including a written recommended next check
- `scripts/generate_demo_data.py`: seeded synthetic data
- `scripts/run_pipeline.py`: command-line entry point for the pipeline
- `app/dashboard.py`: Streamlit dashboard
- `tests/`: tests for each rule, correlation, reporting, and the pipeline
- `docs/threat-model.md`: assets, abuse paths, assumptions, and what is out of scope

## Limits

- All data is synthetic. Schemas require timezone-aware UTC timestamps, and the lab treats those timestamps as correct.
- City coordinates are approximate. The distance rule does not geolocate IP addresses. There is no VPN or proxy detection and no device fingerprinting.
- Case reports include a recommended next check as text. The program does not lock accounts, disable keys, or send a response.
- Thresholds are the defaults in `src/monitor/rules.py`. They are the lab's starting values on synthetic data.

## License

MIT. See [LICENSE](LICENSE).
