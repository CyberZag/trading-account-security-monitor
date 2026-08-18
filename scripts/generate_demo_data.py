"""Generate deterministic, synthetic telemetry for every documented detection rule."""

from __future__ import annotations

import argparse
import csv
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid5

from monitor.schemas import AccountChangeEvent, AuthenticationEvent, IdentityEvent, TradeEvent

SEED = 20260817
NAMESPACE = UUID("3b50ee43-f655-4f5b-a7fd-3e5c0cd736f1")
START = datetime(2026, 8, 10, tzinfo=UTC)
CITIES = [
    ("Toronto", "CA", 43.6532, -79.3832),
    ("Vancouver", "CA", 49.2827, -123.1207),
    ("New York", "US", 40.7128, -74.0060),
    ("Chicago", "US", 41.8781, -87.6298),
    ("Calgary", "CA", 51.0447, -114.0719),
]


def event_uuid(label: str) -> UUID:
    """Create reproducible IDs so repeated runs produce byte-identical data."""
    return uuid5(NAMESPACE, label)


def ip_for(account_number: int, event_number: int, randomizer: random.Random) -> str:
    """Return a documentation-range IP address for a synthetic account event."""
    return (
        f"198.51.{account_number % 255}.{20 + ((event_number + randomizer.randint(0, 30)) % 200)}"
    )


def generate_demo_data(output_dir: Path, seed: int = SEED) -> None:
    """Write benign telemetry plus named, deterministic injected attack scenarios.

    Injected scenarios are ``case-001-impossible-travel``,
    ``case-002-mfa-fatigue``, ``case-003-risky-change``,
    ``case-004-cancel-anomaly``, and ``case-005-afterhours-burst``.
    """
    randomizer = random.Random(seed)
    output_dir.mkdir(parents=True, exist_ok=True)

    identity_events: list[IdentityEvent] = []
    authentication_events: list[AuthenticationEvent] = []
    trade_events: list[TradeEvent] = []
    account_changes: list[AccountChangeEvent] = []

    for account_number in range(1, 21):
        account_id = f"acct-{account_number:03d}"
        city, country, latitude, longitude = CITIES[(account_number - 1) % len(CITIES)]
        device_id = f"device-{account_number:03d}-primary"

        for day in range(7):
            for sign_in_number, hour in enumerate((8, 16)):
                timestamp = START + timedelta(days=day, hours=hour, minutes=account_number)
                identity_events.append(
                    IdentityEvent(
                        event_id=event_uuid(f"identity:{account_id}:{day}:{sign_in_number}"),
                        timestamp=timestamp,
                        account_id=account_id,
                        ip_address=ip_for(account_number, day * 2 + sign_in_number, randomizer),
                        device_id=device_id,
                        city=city,
                        country=country,
                        latitude=latitude,
                        longitude=longitude,
                    )
                )

            trade_timestamp = START + timedelta(days=day, hours=14, minutes=account_number)
            trade_events.append(
                TradeEvent(
                    event_id=event_uuid(f"trade:{account_id}:{day}"),
                    timestamp=trade_timestamp,
                    account_id=account_id,
                    ip_address=ip_for(account_number, 100 + day, randomizer),
                    device_id=device_id,
                    instrument=("SPY", "QQQ", "AAPL")[account_number % 3],
                    side="buy" if (account_number + day) % 2 == 0 else "sell",
                    quantity=10 + ((account_number + day) % 5) * 5,
                    price=round(100 + account_number * 3.25 + day * 0.75, 2),
                    order_type="limit" if day % 2 == 0 else "market",
                )
            )

        account_changes.append(
            AccountChangeEvent(
                event_id=event_uuid(f"account-change:{account_id}"),
                timestamp=START + timedelta(days=3, hours=12, minutes=account_number),
                account_id=account_id,
                ip_address=ip_for(account_number, 200, randomizer),
                device_id=device_id,
                change_type="mfa_method_added",
                change_detail="Synthetic authenticator app enrolled for demo telemetry.",
            )
        )

    # case-001-impossible-travel: Toronto to London in four hours (~1,425 km/h).
    identity_events.extend(
        [
            IdentityEvent(
                event_id=event_uuid("case-001-impossible-travel:toronto"),
                timestamp=START + timedelta(days=7, hours=16),
                account_id="acct-007",
                ip_address="198.51.100.77",
                device_id="device-007-primary",
                city="Toronto",
                country="CA",
                latitude=43.6532,
                longitude=-79.3832,
            ),
            IdentityEvent(
                event_id=event_uuid("case-001-impossible-travel:london"),
                timestamp=START + timedelta(days=7, hours=20),
                account_id="acct-007",
                ip_address="203.0.113.77",
                device_id="device-007-new",
                city="London",
                country="GB",
                latitude=51.5072,
                longitude=-0.1276,
            ),
        ]
    )

    # case-002-mfa-fatigue: five rejected/expired pushes, then login success.
    fatigue_start = START + timedelta(days=7, hours=18)
    for attempt, outcome in enumerate(
        (
            "mfa_push_denied",
            "mfa_push_timeout",
            "mfa_push_denied",
            "mfa_push_timeout",
            "mfa_push_denied",
        )
    ):
        authentication_events.append(
            AuthenticationEvent(
                event_id=event_uuid(f"case-002-mfa-fatigue:{attempt}"),
                timestamp=fatigue_start + timedelta(minutes=attempt * 2),
                account_id="acct-008",
                ip_address="203.0.113.88",
                device_id="device-008-new",
                outcome=outcome,
                method="push",
            )
        )
    authentication_events.append(
        AuthenticationEvent(
            event_id=event_uuid("case-002-mfa-fatigue:success"),
            timestamp=fatigue_start + timedelta(minutes=9),
            account_id="acct-008",
            ip_address="203.0.113.88",
            device_id="device-008-new",
            outcome="login_success",
            method="password",
        )
    )

    # case-003-risky-change: another impossible login followed by a new API key.
    identity_events.extend(
        [
            IdentityEvent(
                event_id=event_uuid("case-003-risky-change:toronto"),
                timestamp=START + timedelta(days=7, hours=16),
                account_id="acct-009",
                ip_address="198.51.100.99",
                device_id="device-009-primary",
                city="Toronto",
                country="CA",
                latitude=43.6532,
                longitude=-79.3832,
            ),
            IdentityEvent(
                event_id=event_uuid("case-003-risky-change:london"),
                timestamp=START + timedelta(days=7, hours=20),
                account_id="acct-009",
                ip_address="203.0.113.99",
                device_id="device-009-new",
                city="London",
                country="GB",
                latitude=51.5072,
                longitude=-0.1276,
            ),
        ]
    )
    account_changes.append(
        AccountChangeEvent(
            event_id=event_uuid("case-003-risky-change:api-key"),
            timestamp=START + timedelta(days=7, hours=20, minutes=15),
            account_id="acct-009",
            ip_address="203.0.113.99",
            device_id="device-009-new",
            change_type="api_key_created",
            change_detail="Synthetic API key created after a flagged login.",
        )
    )

    # case-004-cancel-anomaly: 8 cancellations among 12 order lifecycle events in one hour.
    cancel_start = START + timedelta(days=7, hours=19)
    for event_number in range(12):
        trade_events.append(
            TradeEvent(
                event_id=event_uuid(f"case-004-cancel-anomaly:{event_number}"),
                timestamp=cancel_start + timedelta(minutes=event_number * 4),
                account_id="acct-010",
                ip_address="198.51.100.10",
                device_id="device-010-primary",
                instrument="SPY",
                side="buy",
                quantity=25,
                price=575.0,
                order_type="limit",
                event_type="order_cancelled" if event_number < 8 else "order_placed",
            )
        )

    # case-005-afterhours-burst: three $20k+ placements at 17:00 ET within 15 minutes.
    burst_start = START + timedelta(days=7, hours=21)
    for event_number in range(3):
        trade_events.append(
            TradeEvent(
                event_id=event_uuid(f"case-005-afterhours-burst:{event_number}"),
                timestamp=burst_start + timedelta(minutes=event_number * 4),
                account_id="acct-011",
                ip_address="203.0.113.11",
                device_id="device-011-new",
                instrument="QQQ",
                side="buy",
                quantity=100,
                price=510.0,
                order_type="market",
            )
        )

    identity_events.sort(key=lambda event: event.timestamp)
    authentication_events.sort(key=lambda event: event.timestamp)
    trade_events.sort(key=lambda event: event.timestamp)
    account_changes.sort(key=lambda event: event.timestamp)

    with (output_dir / "identity_events.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(IdentityEvent.model_fields))
        writer.writeheader()
        writer.writerows(event.model_dump(mode="json") for event in identity_events)

    with (output_dir / "trading_events.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(TradeEvent.model_fields))
        writer.writeheader()
        writer.writerows(event.model_dump(mode="json") for event in trade_events)

    with (output_dir / "authentication_events.jsonl").open("w", encoding="utf-8") as file:
        for event in authentication_events:
            file.write(json.dumps(event.model_dump(mode="json"), sort_keys=True) + "\n")

    with (output_dir / "account_changes.jsonl").open("w", encoding="utf-8") as file:
        for event in account_changes:
            file.write(json.dumps(event.model_dump(mode="json"), sort_keys=True) + "\n")


def main() -> None:
    """Parse CLI options and generate demo files."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data/generated"),
        help="directory for generated synthetic files (default: data/generated)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=SEED,
        help=f"random seed for reproducible synthetic telemetry (default: {SEED})",
    )
    args = parser.parse_args()
    generate_demo_data(args.output_dir, seed=args.seed)
    print(f"Wrote deterministic synthetic telemetry to {args.output_dir} (seed={args.seed})")


if __name__ == "__main__":
    main()
