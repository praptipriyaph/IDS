"""
Flask app for simple IDS dashboard and endpoints.
"""
from flask import Flask, render_template, request, redirect, url_for, jsonify
from ids import network_scanner, process_scanner, logger, model
import threading
import os


app = Flask(__name__)


@app.route("/")
def index():
    nets = logger.fetch_recent_network(50)
    procs = logger.fetch_recent_process(1)
    latest_proc = procs[0] if procs else None
    # simple health: anomalous if open_count > threshold
    devices = []
    for n in nets:
        health = "healthy"
        if n.get("open_count", 0) >= 3:
            health = "suspicious"
        devices.append({"ip": n.get("ip"), "open_count": n.get("open_count"), "health": health})
    return render_template("index.html", devices=devices, latest_proc=latest_proc)


@app.route("/scan", methods=["POST"])
def scan():
    cidr = request.form.get("cidr") or request.json.get("cidr") if request.is_json else request.form.get("cidr")
    if not cidr:
        return jsonify({"error": "cidr required"}), 400

    def _run():
        results = network_scanner.scan_subnet(cidr)
        for r in results:
            logger.save_network_sample(r)

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "scan started", "cidr": cidr})


@app.route("/scan-process", methods=["POST"])
def scan_process():
    s = process_scanner.scan_processes()
    logger.save_process_sample(s)
    return jsonify({"status": "ok", "sample": s})


@app.route("/train", methods=["POST"])
def train():
    det = model.AnomalyDetector()
    try:
        det.fit_from_db()
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500
    return jsonify({"status": "trained"})


@app.route("/predict-latest", methods=["GET"])
def predict_latest():
    # load model and predict on last network sample + last process sample
    det = model.AnomalyDetector()
    if not det.load():
        return jsonify({"error": "model not trained"}), 400
    nets = logger.fetch_recent_network(1)
    procs = logger.fetch_recent_process(1)
    if not nets or not procs:
        return jsonify({"error": "no samples"}), 400
    net = nets[0]
    proc = procs[0]
    X = [[net.get("open_count", 0), proc.get("total_cpu", 0), proc.get("total_mem", 0), proc.get("process_count", 0)]]
    import numpy as np

    X = np.array(X)
    pred = det.predict(X)[0]
    score = float(det.score_samples(X)[0])
    is_anom = pred == -1
    if is_anom:
        logger.save_anomaly("combined", {"net": net, "proc": proc}, score)
    return jsonify({"anomaly": bool(is_anom), "score": score})


if __name__ == "__main__":
    from ids.logger import init_db

    init_db()
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
