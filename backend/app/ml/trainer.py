# ML training pipeline for Cyber Sentinel AI
from pathlib import Path
from typing import Any, Dict, List
import json
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

from app.config import settings

FEATURE_COLUMNS: List[str] = [
    "duration",
    "src_bytes",
    "dst_bytes",
    "packet_count",
    "bytes_per_packet",
    "src_port",
    "dst_port",
    "protocol_num",
    "syn_flag_ratio",
    "failed_logins",
    "unique_dst_ports",
    "payload_entropy",
]

THREAT_CLASSES: List[str] = [
    "Normal",
    "DDoS",
    "Port Scan",
    "Brute Force",
    "Data Exfiltration",
    "Malware C2",
]


def _generate_training_dataset(seed: int = 42) -> pd.DataFrame:
    """Generate a reproducible multi-class cybersecurity flow dataset for model initialization."""
    rng = np.random.default_rng(seed)
    rows: List[Dict[str, Any]] = []

    def add_samples(label: str, n: int, spec: Dict[str, tuple]) -> None:
        for _ in range(n):
            dur = max(0.001, float(rng.uniform(*spec["duration"])))
            s_bytes = max(40.0, float(rng.uniform(*spec["src_bytes"])))
            d_bytes = max(0.0, float(rng.uniform(*spec["dst_bytes"])))
            pkts = max(1, int(rng.integers(*spec["packet_count"])))
            bpp = (s_bytes + d_bytes) / pkts
            rows.append(
                {
                    "duration": dur,
                    "src_bytes": s_bytes,
                    "dst_bytes": d_bytes,
                    "packet_count": pkts,
                    "bytes_per_packet": bpp,
                    "src_port": int(rng.integers(*spec["src_port"])),
                    "dst_port": int(rng.choice(spec["dst_ports"]))
                    if "dst_ports" in spec
                    else int(rng.integers(*spec["dst_port"])),
                    "protocol_num": int(rng.choice(spec["protocols"])),
                    "syn_flag_ratio": float(np.clip(rng.uniform(*spec["syn_flag_ratio"]), 0.0, 1.0)),
                    "failed_logins": int(rng.integers(*spec["failed_logins"])),
                    "unique_dst_ports": int(rng.integers(*spec["unique_dst_ports"])),
                    "payload_entropy": float(np.clip(rng.uniform(*spec["payload_entropy"]), 0.0, 8.0)),
                    "label": label,
                }
            )

    add_samples(
        "Normal",
        1200,
        {
            "duration": (0.05, 12.0),
            "src_bytes": (180, 18000),
            "dst_bytes": (200, 45000),
            "packet_count": (4, 120),
            "src_port": (1024, 65000),
            "dst_ports": [80, 443, 53, 8080, 5432, 27017],
            "protocols": [6, 17],
            "syn_flag_ratio": (0.02, 0.28),
            "failed_logins": (0, 2),
            "unique_dst_ports": (1, 4),
            "payload_entropy": (2.5, 5.8),
        },
    )
    add_samples(
        "DDoS",
        450,
        {
            "duration": (0.01, 2.5),
            "src_bytes": (25000, 850000),
            "dst_bytes": (0, 1200),
            "packet_count": (600, 18000),
            "src_port": (1024, 65000),
            "dst_ports": [80, 443, 53],
            "protocols": [6, 17, 1],
            "syn_flag_ratio": (0.72, 1.0),
            "failed_logins": (0, 1),
            "unique_dst_ports": (1, 3),
            "payload_entropy": (1.0, 4.2),
        },
    )
    add_samples(
        "Port Scan",
        400,
        {
            "duration": (0.005, 1.5),
            "src_bytes": (60, 1600),
            "dst_bytes": (0, 400),
            "packet_count": (15, 350),
            "src_port": (30000, 65000),
            "dst_port": (1, 65535),
            "protocols": [6],
            "syn_flag_ratio": (0.80, 1.0),
            "failed_logins": (0, 1),
            "unique_dst_ports": (18, 250),
            "payload_entropy": (0.5, 2.5),
        },
    )
    add_samples(
        "Brute Force",
        350,
        {
            "duration": (1.0, 35.0),
            "src_bytes": (900, 14000),
            "dst_bytes": (600, 9000),
            "packet_count": (20, 220),
            "src_port": (1024, 65000),
            "dst_ports": [22, 3389, 21, 445],
            "protocols": [6],
            "syn_flag_ratio": (0.15, 0.45),
            "failed_logins": (5, 45),
            "unique_dst_ports": (1, 3),
            "payload_entropy": (3.2, 5.5),
        },
    )
    add_samples(
        "Data Exfiltration",
        320,
        {
            "duration": (15.0, 240.0),
            "src_bytes": (250000, 4500000),
            "dst_bytes": (400, 9000),
            "packet_count": (450, 7500),
            "src_port": (1024, 65000),
            "dst_ports": [443, 53, 8443, 21],
            "protocols": [6, 17],
            "syn_flag_ratio": (0.04, 0.22),
            "failed_logins": (0, 2),
            "unique_dst_ports": (1, 3),
            "payload_entropy": (6.6, 7.98),
        },
    )
    add_samples(
        "Malware C2",
        330,
        {
            "duration": (8.0, 180.0),
            "src_bytes": (1800, 45000),
            "dst_bytes": (2500, 85000),
            "packet_count": (25, 400),
            "src_port": (1024, 65000),
            "dst_ports": [4444, 8081, 8443, 9001, 443],
            "protocols": [6],
            "syn_flag_ratio": (0.10, 0.35),
            "failed_logins": (0, 3),
            "unique_dst_ports": (1, 5),
            "payload_entropy": (6.2, 7.85),
        },
    )

    return pd.DataFrame(rows)


def train_and_save_models(model_dir: Path | None = None) -> Dict[str, Any]:
    target_dir = model_dir or settings.MODEL_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    started = time.perf_counter()
    df = _generate_training_dataset()
    X = df[FEATURE_COLUMNS].astype(float)
    y_raw = df["label"]

    encoder = LabelEncoder()
    encoder.fit(THREAT_CLASSES)
    y = encoder.transform(y_raw)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.22, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    xgb = XGBClassifier(
        n_estimators=120,
        max_depth=5,
        learning_rate=0.1,
        subsample=0.9,
        colsample_bytree=0.9,
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=2,
    )
    xgb.fit(X_train_scaled, y_train)

    rf = RandomForestClassifier(
        n_estimators=120,
        max_depth=12,
        random_state=42,
        n_jobs=2,
    )
    rf.fit(X_train_scaled, y_train)

    normal_idx = int(encoder.transform(["Normal"])[0])
    X_normal_train = X_train_scaled[y_train == normal_idx]
    iso_forest = IsolationForest(
        n_estimators=100,
        contamination=0.05,
        random_state=42,
    )
    iso_forest.fit(X_normal_train)

    xgb_preds = xgb.predict(X_test_scaled)
    rf_preds = rf.predict(X_test_scaled)

    xgb_probs = xgb.predict_proba(X_test_scaled)
    rf_probs = rf.predict_proba(X_test_scaled)
    ensemble_probs = 0.6 * xgb_probs + 0.4 * rf_probs
    ensemble_preds = np.argmax(ensemble_probs, axis=1)

    benign_means = X_train[y_train == normal_idx].mean().to_dict()
    benign_stds = X_train[y_train == normal_idx].std().replace(0, 1.0).to_dict()

    metadata = {
        "model_name": "CyberSentinel-Hybrid-XGBoost-RF",
        "model_version": "2.4.0",
        "algorithms": ["XGBoost Classifier", "Random Forest", "Isolation Forest"],
        "features": FEATURE_COLUMNS,
        "classes": list(encoder.classes_),
        "training_samples": int(len(X_train)),
        "validation_samples": int(len(X_test)),
        "metrics": {
            "ensemble_accuracy": round(float(accuracy_score(y_test, ensemble_preds)), 4),
            "ensemble_precision": round(float(precision_score(y_test, ensemble_preds, average="weighted")), 4),
            "ensemble_recall": round(float(recall_score(y_test, ensemble_preds, average="weighted")), 4),
            "ensemble_f1": round(float(f1_score(y_test, ensemble_preds, average="weighted")), 4),
            "xgboost_accuracy": round(float(accuracy_score(y_test, xgb_preds)), 4),
            "rf_accuracy": round(float(accuracy_score(y_test, rf_preds)), 4),
            "training_time_sec": round(time.perf_counter() - started, 3),
        },
        "feature_importances": {
            col: round(float(imp), 4)
            for col, imp in zip(FEATURE_COLUMNS, xgb.feature_importances_)
        },
        "benign_baseline": {
            "mean": {k: round(float(v), 4) for k, v in benign_means.items()},
            "std": {k: round(float(v), 4) for k, v in benign_stds.items()},
        },
    }

    joblib.dump(xgb, target_dir / "xgb_classifier.joblib")
    joblib.dump(rf, target_dir / "rf_classifier.joblib")
    joblib.dump(iso_forest, target_dir / "iso_forest.joblib")
    joblib.dump(scaler, target_dir / "scaler.joblib")
    joblib.dump(encoder, target_dir / "label_encoder.joblib")
    (target_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    return metadata
