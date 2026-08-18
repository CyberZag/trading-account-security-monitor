# Security Case Report: c02ea71f-3048-583c-ad66-dfb10a7dfd4b

## Executive summary

Account **acct-009** generated a **critical** case from **2 distinct signal type(s)** between 2026-08-17T20:00:00+00:00 and 2026-08-17T20:15:00+00:00. This report contains synthetic data only.

## Timeline

- 2026-08-17T20:00:00+00:00 — **impossible_travel** (high)
- 2026-08-17T20:15:00+00:00 — **risky_account_change** (critical)

## Entities

- Account: `acct-009`
- Case ID: `c02ea71f-3048-583c-ad66-dfb10a7dfd4b`
- Alert count: 2

## Rule explanations

- **impossible_travel:** Sequential sign-ins were over 500 km apart and required travel faster than 900 km/h.
- **risky_account_change:** A new API key, withdrawal destination, or MFA method was added within 30 minutes of a flagged risky login.

## Evidence

```json
{
  "account_id": "acct-009",
  "current_event_id": "db765c62-f0b6-5fe7-98fb-23aa66dc93d6",
  "distance_km": 5712.5095967402685,
  "elapsed_hours": 4.0,
  "implied_speed_kmh": 1428.1273991850671,
  "previous_event_id": "d9f4478f-951b-5e08-a4f5-d4a01674ca49",
  "severity": "high",
  "signal_type": "impossible_travel",
  "timestamp": "2026-08-17 20:00:00+00:00"
}
```

```json
{
  "account_change_event_id": "0afabd64-59c8-5173-8dd6-28c272c1c34b",
  "account_id": "acct-009",
  "change_type": "api_key_created",
  "minutes_after_login": 15.0,
  "risky_login_signal": "impossible_travel",
  "risky_login_timestamp": "2026-08-17 20:00:00+00:00",
  "severity": "critical",
  "signal_type": "risky_account_change",
  "timestamp": "2026-08-17 20:15:00+00:00"
}
```

## Recommended next action

Temporarily restrict withdrawals and API-key creation; verify the account holder through an out-of-band channel.
