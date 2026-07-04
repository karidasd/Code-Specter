from flask import Flask, Response
from .analyzer import get_score_badge
import threading
import os

app = Flask(__name__)
_current_score = {"score": 100, "label": "Unknown"}

COLORS = {
    "green": ("#2EA043", "#3FB950"),
    "yellow": ("#D29922", "#E3B341"),
    "red": ("#F85149", "#FF6B6B"),
}


def _score_to_color(score: int) -> str:
    if score >= 80:
        return "green"
    elif score >= 50:
        return "yellow"
    return "red"


def generate_badge_svg(score: int, label: str = "security") -> str:
    color_key = _score_to_color(score)
    left_color = "#555"
    right_color, _ = COLORS[color_key]
    value_text = f"{score}/100"
    label_width = len(label) * 6 + 20
    value_width = len(value_text) * 7 + 20
    total_width = label_width + value_width

    if score >= 80:
        emoji = "✓"
    elif score >= 50:
        emoji = "⚠"
    else:
        emoji = "✗"

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="20">
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="{total_width}" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="{label_width}" height="20" fill="{left_color}"/>
    <rect x="{label_width}" width="{value_width}" height="20" fill="{right_color}"/>
    <rect width="{total_width}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="DejaVu Sans,Verdana,Geneva,sans-serif" font-size="11">
    <text x="{label_width//2}" y="15" fill="#010101" fill-opacity=".3">{label}</text>
    <text x="{label_width//2}" y="14">{label}</text>
    <text x="{label_width + value_width//2}" y="15" fill="#010101" fill-opacity=".3">{emoji} {value_text}</text>
    <text x="{label_width + value_width//2}" y="14">{emoji} {value_text}</text>
  </g>
</svg>"""


@app.route("/badge.svg")
def badge():
    score = _current_score.get("score", 100)
    svg = generate_badge_svg(score)
    return Response(svg, mimetype="image/svg+xml",
                    headers={"Cache-Control": "no-cache", "Content-Type": "image/svg+xml"})


@app.route("/score")
def score_json():
    return _current_score


def update_score(score: int, label: str = "Code-Specter"):
    global _current_score
    _current_score = {"score": score, "label": label}


def start_badge_server(port: int = 7777):
    """Start the badge server in a background thread."""
    thread = threading.Thread(target=lambda: app.run(port=port, debug=False, use_reloader=False))
    thread.daemon = True
    thread.start()
    return port
