"""Run all detection rules against generated synthetic telemetry."""

from __future__ import annotations

import argparse
from pathlib import Path

from monitor.pipeline import run_pipeline


def main() -> None:
    """Parse a data directory and write alert, case, and report outputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("data/generated"))
    args = parser.parse_args()
    alerts, cases = run_pipeline(args.data_dir)
    print(f"Wrote {len(alerts)} alerts and {len(cases)} cases to {args.data_dir}")


if __name__ == "__main__":
    main()
