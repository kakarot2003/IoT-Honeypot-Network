#!/usr/bin/env python3
"""Flask dashboard for the honeypot. Serves data/iocs.json and data/blocked.json."""
from __future__ import annotations

import json
import os
from pathlib import Path

from flask import Flask, jsonify, render_template

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("HONEYPOT_DATA", ROOT / "data"))

app = Flask(__name__)


def _read(name: str, default):
    path = DATA / name
    return json.loads(path.read_text()) if path.exists() else default


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/iocs")
def iocs():
    return jsonify(_read("iocs.json", {"summary": {"sessions": 0}}))


@app.get("/api/blocked")
def blocked():
    return jsonify(_read("blocked.json", {}))


if __name__ == "__main__":
    # Bind to localhost only; reach it through an SSH tunnel, never expose it publicly.
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
