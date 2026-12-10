"""FastAPI application entrypoint."""
from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import __version__
from app.config import get_settings
from app.database import check_db, init_db
from app.detection.dl_model import ModelManager
from app.detection.pipeline import DetectionPipeline
from app.detection.rule_engine import RuleThresholds
from app.routers import alerts, analyze, metrics
from app.schemas import HealthOut

settings = get_settings()


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {"ts": datetime.now(timezone.utc).isoformat(), "level": record.levelname,
                   "logger": record.name, "message": record.getMessage()}
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload)


def configure_logging() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(settings.log_level.upper())


configure_logging()
logger = logging.getLogger("nids.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    manager = ModelManager(settings.model_dir, settings.active_model, settings.ml_device, settings.ml_threshold)
    manager.load()  # absence of a model is NOT an error
    app.state.manager = manager
    app.state.pipeline = DetectionPipeline(manager, RuleThresholds.from_settings(settings),
                                           settings.ml_threshold, settings.ml_alert_threshold)
    logger.info("Startup complete (ml_available=%s)", manager.available)
    yield


app = FastAPI(title=settings.app_name, version=__version__, lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origin_list, allow_credentials=False,
                   allow_methods=["GET", "POST", "OPTIONS"], allow_headers=["*"])


def _error(status: int, message: str, details=None) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"code": status, "message": message, "details": details}})


@app.exception_handler(StarletteHTTPException)
async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
    return _error(exc.status_code, str(exc.detail))


@app.exception_handler(RequestValidationError)
async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
    return _error(422, "Request validation failed", jsonable_encoder(exc.errors()))


@app.exception_handler(Exception)
async def unhandled_error(_: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled error")
    return _error(500, "Internal server error")


@app.get("/api/health", response_model=HealthOut, tags=["system"])
def health(request: Request):
    db_ok = check_db()
    body = HealthOut(status="ok" if db_ok else "degraded", database=db_ok,
                     ml_available=request.app.state.manager.available, version=__version__,
                     time=datetime.now(timezone.utc))
    return JSONResponse(status_code=200 if db_ok else 503, content=jsonable_encoder(body))


app.include_router(analyze.router)
app.include_router(alerts.router)
app.include_router(metrics.router)
