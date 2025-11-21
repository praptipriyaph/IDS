# Simple Local Network & Process IDS (Isolation Forest)

Overview
- This project is a minimal, end-to-end local IDS demonstration that scans a subnet for open TCP ports, captures a process snapshot from the host, logs samples to a local SQLite DB, and uses an Isolation Forest model to detect anomalies.
- Includes a small Flask dashboard to run scans, train the model, and display device health.

Contents
- `ids/network_scanner.py`: TCP port scanner across a CIDR.
- `ids/process_scanner.py`: Collects process counts, CPU and memory usage using `psutil`.
- `ids/logger.py`: Stores network/process samples and anomalies in `ids/ids.db` (SQLite).
- `ids/model.py`: Wraps `sklearn.ensemble.IsolationForest` and trains from stored DB samples.
- `app.py`: Flask dashboard and API endpoints for scanning, training and inference.

Cybersecurity concepts & domains touched
- Network reconnaissance: Scanning hosts and ports is similar to the reconnaissance phase of an attacker chain. Monitoring for unexpected open ports helps catch lateral movement or exposed services.
- Host-based telemetry: Process lists, CPU and memory metrics are common signals used by EDR (Endpoint Detection & Response) tools to detect suspicious behavior.
- Anomaly detection (unsupervised ML): Isolation Forest is an unsupervised model that identifies samples that are 'different' from the majority without needing malicious labels. It's useful for novel attack patterns and zero-day detection.
- Logging & persistence: Storing telemetry centrally (here in an SQLite DB) is necessary for correlation, model training and retrospective analysis.
- Dashboards & alerting: Visualizing device health and surfacing anomalous events helps operators triage threats.

How it works (high level)
1. Run network scans across a provided CIDR; for each host the scanner records how many common TCP ports are open.
2. Periodically take a process snapshot of the host (CPU, memory, top processes).
3. Samples are inserted into the SQLite DB.
4. Train the Isolation Forest on recent samples (function tries to use recent network samples paired with the latest process snapshot).
5. Predict on new samples; samples predicted as anomalies are logged in the anomalies table.

Limitations & safety
- This is a demo. Port scanning can be noisy and may trigger IDS/IPS on production networks — only run in labs or on networks you own/are authorized to scan.
- The feature engineering is intentionally minimal (open port counts + host CPU/memory) to keep the example small. Real IDS solutions use many richer signals.
- Isolation Forest hyperparameters and training strategy here are simplistic; for production you'd want robust baseline collection, cross-validation, and drift handling.

Quick start (Windows PowerShell)
1. Create and activate a virtual environment (recommended):

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
```

2. Install dependencies:

```powershell
pip install -r requirements.txt
```

3. Initialize DB and run the Flask app:

```powershell
python app.py
```

4. Open browser at `http://localhost:5000`.

Typical workflow
- On the dashboard provide a CIDR (e.g., `192.168.1.0/28`) and click `Start Scan`.
- Click `Scan Processes` to insert a host snapshot.
- Click `Train Model` to fit the Isolation Forest using recent samples.
- Click `Predict Latest` to classify the last sample; anomalies are saved to the DB.

Next steps / ideas
- Expand features (counts per port, uncommon process names, network bytes, connection patterns).
- Add periodic background collectors (system service) and a remote ingestion endpoint.
- Add user authentication and stronger visualization (Grafana, Kibana) for production.

Contact
- This is a sample educational project. Use carefully and only on authorized networks.
