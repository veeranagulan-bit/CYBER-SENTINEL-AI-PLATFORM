# CYBER SENTINEL AI

**AI-Powered Real-Time Cybersecurity Threat Detection and Prevention System**

## Architecture

- **Frontend**: React 18 + TypeScript + Vite + Tailwind CSS + Framer Motion + Recharts + React Flow (`@xyflow/react`) + Geist Sans & General Sans.
- **Backend**: FastAPI + WebSockets + JWT & RBAC (`Admin`, `Security Analyst`, `Viewer`) + Motor/MongoDB (with automatic local SQLite document store fallback when MongoDB is not running locally).
- **ML Engine**: Hybrid ensemble combining `XGBoost`, `RandomForestClassifier`, and `IsolationForest` (`scikit-learn` + `joblib`) with z-score feature attribution and native libpcap (`.pcap`) + JSON flow parsing.

## Quick Start

### 1. Backend (FastAPI + ML)

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 2. Frontend (Vite + React)

```powershell
cd frontend
npm.cmd run dev
```

### Optional: Encrypted HTTPS Mode for LAN Transfers

```powershell
cd backend
.\.venv\Scripts\python.exe scripts\generate_dev_cert.py
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem
```

Open `http://localhost:5173`.

## Seeded Local RBAC Accounts

- **Admin**: `admin@cybersentinel.ai` / `SentinelAdmin!2026`
- **Security Analyst**: `analyst@cybersentinel.ai` / `SentinelAnalyst!2026`
- **Viewer**: `viewer@cybersentinel.ai` / `SentinelViewer!2026`
