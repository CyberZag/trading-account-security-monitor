# Trading Account Security Monitor

A SIEM-style Python monitor that flags suspicious trading-account access using deterministic, synthetic event data.

## Why this project

This project turns day-trading domain knowledge into account-security detection practice: it looks for suspicious access around trading accounts, **not** market opportunities. It is **not a trading bot**, provides **no investment advice**, and uses **synthetic data only**.

## Architecture

```text
Synthetic event generator
        |
        +--> identity_events.csv ----+
        +--> trading_events.csv -----+--> Pydantic schemas --> detection rules --> alerts/tests
        +--> account_changes.jsonl --+
```

## Threat-model summary

The monitored assets are trading-account identities, active sessions/devices, order activity, and account settings. The initial abuse path is account takeover: an attacker signs in from a geographically distant location before a legitimate session could plausibly travel there. Identity telemetry is correlated by account and timestamp; all examples are synthetic. See [the threat model](docs/threat-model.md) for assumptions, telemetry, and boundaries.

## Quick start

```bash
git clone https://github.com/CyberZag/trading-account-security-monitor.git
cd trading-account-security-monitor
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
python scripts/generate_demo_data.py
pytest -q
ruff check .
black --check .
```

The generator writes ignored demo files to `data/generated/`, including an injected impossible-travel case.

## Roadmap

The following Day 3–7 items are intentionally **not yet built**:

- Trade-behavior rules
- Alert correlation
- Streamlit dashboard
- Evidence capture
- More tests

## License

This project is released under the [MIT License](LICENSE).
