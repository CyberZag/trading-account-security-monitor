# Threat Model

## Assets

- Trading-account identity and authentication history
- Active sessions, device identifiers, and source IP addresses
- Order activity and account-setting changes
- Analyst confidence in generated security alerts

## Abuse paths

1. An attacker uses stolen credentials to access a trading account from a distant location.
2. The attacker changes account settings or recovery details to retain access.
3. The attacker submits orders that diverge from the account's normal behavior.
4. The attacker attempts to blend in by using a known device or a proxy.

Impossible travel covers the first path. A new API key, withdrawal destination, or MFA method after an impossible-travel alert covers part of the second path. Password resets and recovery-email changes are not flagged. The cancel-ratio and after-hours rules cover order activity on the third path. The fourth path is not detected.

## Telemetry sources

- Identity-provider sign-in events: timestamp, account, source IP, device, city, country, latitude, and longitude
- Trading/order events: timestamp, account, instrument, side, quantity, and price
- Account-change audit events: timestamp, account, source IP, device, change type, and change detail

## Assumptions

- Every event timestamp is UTC and trustworthy enough for demonstration.
- City coordinates approximate the sign-in location.
- An account normally cannot travel more than 900 km/h between sign-ins.
- Generated data is synthetic, deterministic, and contains no personal or brokerage information.

## Out of scope

- Brokerage integration, live account monitoring, and execution of trades
- Investment recommendations, trading signals, or market prediction
- IP geolocation accuracy, VPN/proxy detection, and device fingerprint integrity
- Automated account lockouts, incident response workflows, and regulatory reporting
- Detection of every account-takeover technique
