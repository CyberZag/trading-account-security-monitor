"""Render authentic terminal output and combine dashboard captures into a GIF."""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent
SCREENSHOTS = ROOT / "screenshots"
LOG = ROOT / "logs" / "demo_pipeline_output.txt"

# GIF frames are direct captures of the running Streamlit dashboard.
frames = [
    Image.open(SCREENSHOTS / name).convert("P", palette=Image.Palette.ADAPTIVE)
    for name in ("alert_queue.png", "case_timeline.png", "detection_coverage.png")
]
frames[0].save(ROOT / "demo.gif", save_all=True, append_images=frames[1:], duration=2000, loop=0)

# The terminal image is rendered verbatim from the successful captured command log.
text = LOG.read_text(encoding="utf-8").rstrip().splitlines()
font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 22)
line_height = 34
padding = 48
width = 1520
height = padding * 2 + line_height * len(text)
image = Image.new("RGB", (width, height), "#111827")
draw = ImageDraw.Draw(image)
draw.rounded_rectangle(
    (16, 16, width - 16, height - 16), radius=16, fill="#0b1220", outline="#334155", width=2
)
for index, line in enumerate(text):
    color = "#86efac" if line.startswith("$") else "#e2e8f0"
    draw.text((padding, padding + index * line_height), line, font=font, fill=color)
image.save(SCREENSHOTS / "pipeline_run.png")
print(f"Wrote {ROOT / 'demo.gif'}")
print(f"Wrote {SCREENSHOTS / 'pipeline_run.png'}")
