"""Capture required Streamlit dashboard tabs from a running local app."""

from pathlib import Path

from playwright.sync_api import sync_playwright

BASE_URL = "http://127.0.0.1:8501"
OUTPUT_DIR = Path("evidence/screenshots")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

with sync_playwright() as playwright:
    browser = playwright.chromium.launch(headless=True)
    page = browser.new_page(viewport={"width": 1440, "height": 1000}, device_scale_factor=1)
    page.goto(BASE_URL, wait_until="domcontentloaded", timeout=30000)
    page.get_by_text("Trading Account Security Monitor", exact=True).wait_for(timeout=30000)
    page.wait_for_timeout(1500)

    captures = [
        ("Alert Queue", "alert_queue.png"),
        ("Case Timeline", "case_timeline.png"),
        ("Detection Coverage", "detection_coverage.png"),
    ]
    for label, filename in captures:
        page.get_by_text(label, exact=True).click()
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUTPUT_DIR / filename), full_page=True)
        print(f"Captured {label}: {OUTPUT_DIR / filename}")

    browser.close()
