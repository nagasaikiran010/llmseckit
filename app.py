"""Interactive Flask dashboard for scan results."""

import json
import os
from flask import Flask, render_template, jsonify

app = Flask(__name__)
app.config["RESULTS_FILE"] = None


def create_app(results_file):
    app.config["RESULTS_FILE"] = results_file
    return app


@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/api/results")
def get_results():
    results_file = app.config["RESULTS_FILE"]
    if not results_file or not os.path.exists(results_file):
        return jsonify({"error": "No results file loaded"}), 404
    with open(results_file) as f:
        data = json.load(f)
    return jsonify(data)


def run_dashboard(results_file, host="127.0.0.1", port=5000):
    create_app(results_file)
    print(f"\n  Dashboard running at http://{host}:{port}")
    print(f"  Loaded results from: {results_file}\n")
    app.run(host=host, port=port, debug=False)
