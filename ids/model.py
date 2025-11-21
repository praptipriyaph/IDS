"""
IsolationForest-based anomaly detector for IDS samples.
"""
import os
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from typing import Optional
import sqlite3
import pandas as pd

MODEL_PATH = os.path.join(os.path.dirname(__file__), "if_model.joblib")


class AnomalyDetector:
    def __init__(self, n_estimators=100, contamination=0.05):
        self.model = IsolationForest(n_estimators=n_estimators, contamination=contamination, random_state=42)

    def fit(self, X: np.ndarray):
        self.model.fit(X)
        joblib.dump(self.model, MODEL_PATH)

    def load(self) -> bool:
        if os.path.exists(MODEL_PATH):
            self.model = joblib.load(MODEL_PATH)
            return True
        return False

    def predict(self, X: np.ndarray) -> np.ndarray:
        # isolation forest predict: -1 anomaly, 1 normal
        return self.model.predict(X)

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        return self.model.score_samples(X)

    @staticmethod
    def _get_db_path():
        return os.path.join(os.path.dirname(__file__), "ids.db")

    def fit_from_db(self, min_records=50):
        db = self._get_db_path()
        if not os.path.exists(db):
            raise RuntimeError("DB not found; run scans to collect samples first")
        conn = sqlite3.connect(db)
        # gather features: use network_samples open_count and latest process sample totals
        net = pd.read_sql_query("SELECT * FROM network_samples ORDER BY id DESC LIMIT 1000", conn)
        proc = pd.read_sql_query("SELECT * FROM process_samples ORDER BY id DESC LIMIT 1000", conn)
        if net.empty or proc.empty:
            raise RuntimeError("Not enough samples to train")
        # join by approximate timestamp: create simple features per-sample pairing
        # For simplicity, create feature vectors from each network sample using latest process sample
        proc_latest = proc.iloc[0]
        X = []
        for _, row in net.iterrows():
            open_count = row.get("open_count", 0)
            total_cpu = proc_latest.get("total_cpu", 0)
            total_mem = proc_latest.get("total_mem", 0)
            process_count = proc_latest.get("process_count", 0)
            X.append([open_count, total_cpu, total_mem, process_count])
        X = np.array(X)
        if len(X) < min_records:
            # allow smaller datasets but warn
            pass
        self.fit(X)


if __name__ == "__main__":
    print("AnomalyDetector helper. Use from the Flask app to train and predict.")
