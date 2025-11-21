"""
Lightweight SQLite logger for scan results and model labels.
"""
import sqlite3
import json
import os
import time
from typing import Any


DB_PATH = os.path.join(os.path.dirname(__file__), "ids.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
    CREATE TABLE IF NOT EXISTS network_samples (
        id INTEGER PRIMARY KEY,
        ip TEXT,
        sample_time REAL,
        open_ports_json TEXT,
        open_count INTEGER,
        scan_time REAL
    )
    """
    )
    cur.execute(
        """
    CREATE TABLE IF NOT EXISTS process_samples (
        id INTEGER PRIMARY KEY,
        sample_time REAL,
        process_count INTEGER,
        total_cpu REAL,
        total_mem REAL,
        top_processes_json TEXT
    )
    """
    )
    cur.execute(
        """
    CREATE TABLE IF NOT EXISTS anomalies (
        id INTEGER PRIMARY KEY,
        sample_time REAL,
        source TEXT,
        details TEXT,
        score REAL
    )
    """
    )
    conn.commit()
    return conn


def save_network_sample(sample: dict):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO network_samples (ip, sample_time, open_ports_json, open_count, scan_time) VALUES (?, ?, ?, ?, ?)",
        (
            sample.get("ip"),
            sample.get("timestamp"),
            json.dumps(sample.get("open_ports")),
            sample.get("open_count"),
            sample.get("scan_time"),
        ),
    )
    conn.commit()


def save_process_sample(sample: dict):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO process_samples (sample_time, process_count, total_cpu, total_mem, top_processes_json) VALUES (?, ?, ?, ?, ?)",
        (
            sample.get("timestamp"),
            sample.get("process_count"),
            sample.get("total_cpu"),
            sample.get("total_mem"),
            json.dumps(sample.get("top_processes")),
        ),
    )
    conn.commit()


def save_anomaly(source: str, details: Any, score: float | None = None):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO anomalies (sample_time, source, details, score) VALUES (?, ?, ?, ?)",
        (time.time(), source, json.dumps(details), score),
    )
    conn.commit()


def fetch_recent_network(limit=100):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM network_samples ORDER BY id DESC LIMIT ?", (limit,))
    return [dict(r) for r in cur.fetchall()]


def fetch_recent_process(limit=100):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM process_samples ORDER BY id DESC LIMIT ?", (limit,))
    return [dict(r) for r in cur.fetchall()]


if __name__ == "__main__":
    init_db()
    print("DB initialized at", DB_PATH)
