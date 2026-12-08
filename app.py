"""
Pi-AdBlock Standalone Web Dashboard & API Server.
"""

import os
from flask import Flask, jsonify, render_template, request

import adblock

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/status", methods=["GET"])
def api_status():
    return jsonify({"status": "ok", "data": adblock.get_status()})


@app.route("/api/toggle", methods=["POST"])
def api_toggle():
    data = request.get_json(silent=True) or {}
    pause_min = int(data.get("pause_minutes", 0) or 0)
    enabled = data.get("enabled")
    return jsonify({"status": "ok", "data": adblock.toggle_adblock(enabled=enabled, pause_minutes=pause_min)})


@app.route("/api/update", methods=["POST"])
def api_update():
    return jsonify({"status": "ok", "data": adblock.update_blocklists()})


@app.route("/api/domain", methods=["POST"])
def api_domain():
    data = request.get_json(silent=True) or {}
    res = adblock.manage_domain(data.get("action", ""), data.get("domain", ""))
    code = 200 if res.get("status") == "ok" else 400
    return jsonify(res), code


@app.route("/api/upstream", methods=["POST"])
def api_upstream():
    data = request.get_json(silent=True) or {}
    res = adblock.set_upstream(data.get("upstream", ""))
    code = 400 if res.get("status") == "error" else 200
    return jsonify({"status": "ok" if code == 200 else "error", "data": res}), code


@app.route("/api/list", methods=["POST"])
def api_list():
    data = request.get_json(silent=True) or {}
    res = adblock.toggle_list(data.get("id", ""), bool(data.get("enabled", True)))
    code = 400 if res.get("status") == "error" else 200
    return jsonify({"status": "ok" if code == 200 else "error", "data": res}), code


@app.route("/api/add-list", methods=["POST"])
def api_add_list():
    data = request.get_json(silent=True) or {}
    res = adblock.add_custom_list(data.get("name", ""), data.get("url", ""))
    code = 400 if res.get("status") == "error" else 200
    return jsonify({"status": "ok" if code == 200 else "error", "data": res}), code


if __name__ == "__main__":
    port = int(os.environ.get("PI_ADBLOCK_PORT", "8080"))
    app.run(host="0.0.0.0", port=port)
