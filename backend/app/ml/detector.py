from pathlib import Path
from typing import Any, Dict, List
import json
import math
import socket
import struct
import time

import joblib
import numpy as np
import pandas as pd

from app.config import settings
from app.ml.trainer import FEATURE_COLUMNS, train_and_save_models

PROTOCOL_MAP = {
    "ICMP": 1,
    "TCP": 6,
    "UDP": 17,
    "HTTP": 6,
    "HTTPS": 6,
    "SSH": 6,
    "DNS": 17,
}

REVERSE_PROTO = {1: "ICMP", 6: "TCP", 17: "UDP"}


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 3.2
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    probs = counts[counts > 0] / len(data)
    return float(-np.sum(probs * np.log2(probs)))


class ThreatDetectorEngine:
    """Loads XGBoost, RandomForest, and IsolationForest artifacts for real-time flow inspection."""

    def __init__(self, model_dir: Path | None = None) -> None:
        self.model_dir = model_dir or settings.MODEL_DIR
        self.xgb = None
        self.rf = None
        self.iso_forest = None
        self.scaler = None
        self.encoder = None
        self.metadata: Dict[str, Any] = {}
        self.loaded = False

    def load_or_train(self) -> None:
        required = [
            "xgb_classifier.joblib",
            "rf_classifier.joblib",
            "iso_forest.joblib",
            "scaler.joblib",
            "label_encoder.joblib",
            "metadata.json",
        ]
        if not all((self.model_dir / f).exists() for f in required):
            train_and_save_models(self.model_dir)

        self.xgb = joblib.load(self.model_dir / "xgb_classifier.joblib")
        self.rf = joblib.load(self.model_dir / "rf_classifier.joblib")
        self.iso_forest = joblib.load(self.model_dir / "iso_forest.joblib")
        self.scaler = joblib.load(self.model_dir / "scaler.joblib")
        self.encoder = joblib.load(self.model_dir / "label_encoder.joblib")
        self.metadata = json.loads((self.model_dir / "metadata.json").read_text(encoding="utf-8"))
        self.loaded = True

    def _extract_feature_vector(self, event: Dict[str, Any]) -> Dict[str, float]:
        proto_raw = event.get("protocol", 6)
        if isinstance(proto_raw, str):
            proto_num = PROTOCOL_MAP.get(proto_raw.strip().upper(), 6)
        else:
            proto_num = int(proto_raw)

        src_bytes = float(event.get("src_bytes", event.get("bytes_out", 512)) or 512)
        dst_bytes = float(event.get("dst_bytes", event.get("bytes_in", 1024)) or 0)
        packet_count = max(1.0, float(event.get("packet_count", event.get("packets", 10)) or 1))
        bytes_per_packet = float(
            event.get("bytes_per_packet", (src_bytes + dst_bytes) / packet_count)
        )
        return {
            "duration": max(0.001, float(event.get("duration", 0.45) or 0.45)),
            "src_bytes": src_bytes,
            "dst_bytes": dst_bytes,
            "packet_count": packet_count,
            "bytes_per_packet": bytes_per_packet,
            "src_port": float(event.get("src_port", 49152) or 49152),
            "dst_port": float(event.get("dst_port", 443) or 443),
            "protocol_num": float(proto_num),
            "syn_flag_ratio": float(event.get("syn_flag_ratio", 0.12) or 0.0),
            "failed_logins": float(event.get("failed_logins", 0) or 0),
            "unique_dst_ports": float(event.get("unique_dst_ports", 1) or 1),
            "payload_entropy": float(event.get("payload_entropy", 4.1) or 4.1),
        }

    def predict_event(
        self, event: Dict[str, Any], anomaly_threshold: float = 0.62
    ) -> Dict[str, Any]:
        if not self.loaded:
            self.load_or_train()

        started = time.perf_counter()
        features = self._extract_feature_vector(event)
        df = pd.DataFrame([features], columns=FEATURE_COLUMNS)
        scaled = self.scaler.transform(df)

        xgb_probs = self.xgb.predict_proba(scaled)[0]
        rf_probs = self.rf.predict_proba(scaled)[0]
        ensemble_probs = 0.6 * xgb_probs + 0.4 * rf_probs

        pred_idx = int(np.argmax(ensemble_probs))
        pred_label = str(self.encoder.inverse_transform([pred_idx])[0])
        confidence = float(ensemble_probs[pred_idx])

        iso_raw = float(self.iso_forest.decision_function(scaled)[0])
        anomaly_score = float(np.clip(0.5 - iso_raw, 0.0, 1.0))
        is_anomaly = bool(pred_label != "Normal" or anomaly_score >= anomaly_threshold)

        normal_idx = list(self.encoder.classes_).index("Normal")
        threat_prob = float(1.0 - ensemble_probs[normal_idx])
        risk_score = round(min(99.5, max(1.0, (0.72 * threat_prob + 0.28 * anomaly_score) * 100.0)), 1)

        if risk_score >= 85:
            severity = "Critical"
        elif risk_score >= 65:
            severity = "High"
        elif risk_score >= 38:
            severity = "Medium"
        else:
            severity = "Low"

        means = self.metadata.get("benign_baseline", {}).get("mean", {})
        stds = self.metadata.get("benign_baseline", {}).get("std", {})
        importances = self.metadata.get("feature_importances", {})

        explanations: List[Dict[str, Any]] = []
        for col in FEATURE_COLUMNS:
            val = features[col]
            mean_v = float(means.get(col, 0.0))
            std_v = max(1e-3, float(stds.get(col, 1.0)))
            z_score = (val - mean_v) / std_v
            impact = abs(z_score) * float(importances.get(col, 0.05))
            explanations.append(
                {
                    "feature": col,
                    "value": round(val, 3),
                    "baseline_mean": round(mean_v, 3),
                    "z_score": round(z_score, 2),
                    "importance": float(importances.get(col, 0.05)),
                    "contribution_score": round(impact, 3),
                    "direction": "elevated" if z_score > 0.5 else ("depressed" if z_score < -0.5 else "nominal"),
                }
            )

        explanations.sort(key=lambda x: x["contribution_score"], reverse=True)
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

        class_breakdown = {
            str(cls): round(float(prob), 4)
            for cls, prob in zip(self.encoder.classes_, ensemble_probs)
        }

        return {
            "model_name": self.metadata.get("model_name", "CyberSentinel-Hybrid-XGBoost-RF"),
            "model_version": self.metadata.get("model_version", "2.4.0"),
            "detection_result": "Threat Detected" if pred_label != "Normal" else ("Anomalous Behavior" if is_anomaly else "Benign Traffic"),
            "threat_category": pred_label,
            "confidence": round(confidence, 4),
            "risk_score": risk_score,
            "severity": severity,
            "is_anomaly": is_anomaly,
            "anomaly_score": round(anomaly_score, 4),
            "latency_ms": latency_ms,
            "class_probabilities": class_breakdown,
            "explanations": explanations[:6],
            "extracted_features": features,
        }

    def parse_pcap_bytes(self, raw_bytes: bytes, max_flows: int = 100) -> List[Dict[str, Any]]:
        """Parse standard libpcap (.pcap) binary bytes into aggregated network flow records."""
        if len(raw_bytes) < 24:
            raise ValueError("Invalid PCAP file: header shorter than 24 bytes")

        magic = raw_bytes[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise ValueError("Unsupported capture format: expected standard libpcap (.pcap) header")

        offset = 24
        flows: Dict[tuple, Dict[str, Any]] = {}

        while offset + 16 <= len(raw_bytes) and len(flows) < max_flows * 4:
            ts_sec, ts_usec, incl_len, _orig_len = struct.unpack(
                f"{endian}IIII", raw_bytes[offset : offset + 16]
            )
            offset += 16
            if offset + incl_len > len(raw_bytes):
                break
            pkt = raw_bytes[offset : offset + incl_len]
            offset += incl_len

            if len(pkt) < 34:
                continue
            eth_type = struct.unpack("!H", pkt[12:14])[0]
            if eth_type != 0x0800:
                continue

            ip_start = 14
            ihl = (pkt[ip_start] & 0x0F) * 4
            if len(pkt) < ip_start + ihl:
                continue

            proto_num = pkt[ip_start + 9]
            src_ip = socket.inet_ntoa(pkt[ip_start + 12 : ip_start + 16])
            dst_ip = socket.inet_ntoa(pkt[ip_start + 16 : ip_start + 20])
            l4_start = ip_start + ihl

            src_port = 0
            dst_port = 0
            is_syn = 0
            payload = b""

            if proto_num == 6 and len(pkt) >= l4_start + 20:
                src_port, dst_port = struct.unpack("!HH", pkt[l4_start : l4_start + 4])
                flags = pkt[l4_start + 13]
                is_syn = 1 if (flags & 0x02) else 0
                tcp_hlen = ((pkt[l4_start + 12] >> 4) & 0x0F) * 4
                payload = pkt[l4_start + tcp_hlen :]
            elif proto_num == 17 and len(pkt) >= l4_start + 8:
                src_port, dst_port = struct.unpack("!HH", pkt[l4_start : l4_start + 4])
                payload = pkt[l4_start + 8 :]

            ts = ts_sec + ts_usec / 1_000_000.0
            key = (src_ip, dst_ip, dst_port, proto_num)
            if key not in flows:
                flows[key] = {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": REVERSE_PROTO.get(proto_num, "TCP"),
                    "protocol_num": proto_num,
                    "src_bytes": 0,
                    "dst_bytes": 0,
                    "packet_count": 0,
                    "syn_count": 0,
                    "first_ts": ts,
                    "last_ts": ts,
                    "payload_sample": bytearray(),
                }
            fl = flows[key]
            fl["src_bytes"] += incl_len
            fl["packet_count"] += 1
            fl["syn_count"] += is_syn
            fl["last_ts"] = max(fl["last_ts"], ts)
            if len(fl["payload_sample"]) < 2048 and payload:
                fl["payload_sample"].extend(payload[:512])

        # Compute unique destination ports per source IP
        ports_by_src: Dict[str, set] = {}
        for (s_ip, _d_ip, d_port, _p) in flows:
            ports_by_src.setdefault(s_ip, set()).add(d_port)

        records: List[Dict[str, Any]] = []
        for fl in list(flows.values())[:max_flows]:
            pkt_cnt = max(1, fl["packet_count"])
            records.append(
                {
                    "src_ip": fl["src_ip"],
                    "dst_ip": fl["dst_ip"],
                    "src_port": fl["src_port"],
                    "dst_port": fl["dst_port"],
                    "protocol": fl["protocol"],
                    "duration": round(max(0.01, fl["last_ts"] - fl["first_ts"]), 4),
                    "src_bytes": fl["src_bytes"],
                    "dst_bytes": fl["dst_bytes"],
                    "packet_count": pkt_cnt,
                    "bytes_per_packet": round(fl["src_bytes"] / pkt_cnt, 2),
                    "syn_flag_ratio": round(fl["syn_count"] / pkt_cnt, 3),
                    "failed_logins": 0,
                    "unique_dst_ports": len(ports_by_src.get(fl["src_ip"], {fl["dst_port"]})),
                    "payload_entropy": round(_shannon_entropy(bytes(fl["payload_sample"])), 3),
                    "source_format": "pcap",
                }
            )
        return records


detector_engine = ThreatDetectorEngine()
