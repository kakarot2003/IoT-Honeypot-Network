#!/usr/bin/env python3
"""Flask dashboard for the honeypot. Serves data/iocs.json and data/blocked.json."""
from __future__ import annotations

import json
import os
from pathlib import Path

from flask import Flask, jsonify, render_template

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("HONEYPOT_DATA") or ROOT / "data")

app = Flask(__name__)


def _serve(name: str, default):
    """Return a data file as JSON; the default if it doesn't exist yet, 503 if unreadable."""
    path = DATA / name
    if not path.exists():
        return jsonify(default)
    try:
        return jsonify(json.loads(path.read_text()))
    except (OSError, ValueError) as exc:
        return jsonify({"error": f"{name} unreadable: {exc.__class__.__name__}"}), 503


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/iocs")
def iocs():
    return _serve("iocs.json", {"summary": {"sessions": 0}})


@app.get("/api/blocked")
def blocked():
    return _serve("blocked.json", {})


if __name__ == "__main__":
    # Bind to localhost only; reach it through an SSH tunnel, never expose it publicly.
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
