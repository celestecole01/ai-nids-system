"""Shared FastAPI dependencies (objects created at startup live on app.state)."""
from __future__ import annotations

from fastapi import Request

from app.detection.dl_model import ModelManager
from app.detection.pipeline import DetectionPipeline


def get_manager(request: Request) -> ModelManager:
    return request.app.state.manager


def get_pipeline(request: Request) -> DetectionPipeline:
    return request.app.state.pipeline
