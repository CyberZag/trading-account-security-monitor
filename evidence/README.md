# Evidence folder

All telemetry, alert artifacts, case reports, IP addresses, account identifiers, and scenarios in this repository are **synthetic and generated** for educational use. They do not represent a real broker, real customer, real account, or actual security incident.

Run `python scripts/generate_demo_data.py --seed 20260817` followed by `python scripts/run_pipeline.py`
to recreate ignored working evidence under `data/generated/`. The committed
`sample_case_report.md` is a representative, deterministic example for portfolio review.

## Day 7 captured evidence

- `demo.gif` is a three-frame, two-seconds-per-frame walkthrough of the running dashboard.
- `screenshots/alert_queue.png`, `screenshots/case_timeline.png`, and
  `screenshots/detection_coverage.png` are direct Playwright screenshots from the local
  Streamlit session.
- `screenshots/pipeline_run.png` is a rendered image of the verbatim terminal log in
  `logs/demo_pipeline_output.txt`; it records the seeded generator and pipeline output.

The capture and asset-building scripts are kept alongside the evidence so the screenshots and
animation can be recreated from a local dashboard run.
