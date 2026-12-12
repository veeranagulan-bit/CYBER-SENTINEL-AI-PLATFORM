from contextlib import asynccontextmanager
from typing import Any, Dict

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.auth import ensure_default_accounts
from app.config import settings
from app.database import db_manager
from app.ml.detector import detector_engine
from app.routers import (
    alerts_router,
    analytics_router,
    assistant_router,
    auth_router,
    dashboard_router,
    detection_router,
    incidents_router,
    intel_router,
    network_router,
    reports_router,
    settings_router,
    transfer_router,
)
from app.ws.manager import ws_manager


@asynccontextmanager
async def lifespan(app: FastAPI):
    await db_manager.connect()
    await ensure_default_accounts()
    detector_engine.load_or_train()
    yield
    await db_manager.close()


app = FastAPI(
    title=settings.APP_NAME,
    description=settings.APP_TITLE,
    version=settings.VERSION,
    lifespan=lifespan,
)

origins = [o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_origin_regex=r"https://cyber-sentinel-ai-platform.*\.vercel\.app",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

for r in (
    auth_router.router,
    dashboard_router.router,
    network_router.router,
    detection_router.router,
    alerts_router.router,
    incidents_router.router,
    intel_router.router,
    analytics_router.router,
    assistant_router.router,
    reports_router.router,
    settings_router.router,
    transfer_router.router,
):
    app.include_router(r)


@app.get("/api/health")
async def health_check() -> Dict[str, Any]:
    return {
        "status": "operational",
        "app": settings.APP_NAME,
        "title": settings.APP_TITLE,
        "version": settings.VERSION,
        "database_mode": db_manager.mode,
        "mongodb_connected": db_manager.mongodb_connected,
        "ml_engine_loaded": detector_engine.loaded,
        "websocket_clients": len(ws_manager.active_connections),
    }


@app.websocket("/ws/telemetry")
async def telemetry_websocket(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "connection_ack",
                "message": "Connected to Cyber Sentinel AI real-time telemetry stream",
                "database_mode": db_manager.mode,
            }
        )
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
