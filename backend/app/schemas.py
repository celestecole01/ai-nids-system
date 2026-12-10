"""Pydantic v2 request/response schemas (the API contract)."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    low = "Low"
    medium = "Medium"
    high = "High"
    critical = "Critical"


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class AlertOut(ORMModel):
    id: int
    job_id: int
    category: str
    severity: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    detected_at: datetime
    rules: list[dict[str, Any]] = Field(default_factory=list)
    features: dict[str, Any] = Field(default_factory=dict)
    dl_prediction: str
    confidence: Optional[float] = None
    explanation: str
    ml_explanation: Optional[dict[str, Any]] = None
    recommended_action: str
    flow_count: int = 0


class PaginatedAlerts(BaseModel):
    items: list[AlertOut]
    total: int
    page: int
    page_size: int
    pages: int


class JobOut(ORMModel):
    id: int
    filename: str
    source: str
    status: str
    created_at: datetime
    completed_at: Optional[datetime] = None
    packet_count: int
    flow_count: int
    alert_count: int
    protocol_counts: dict[str, int] = Field(default_factory=dict)
    service_counts: dict[str, int] = Field(default_factory=dict)
    ml_available: bool
    ml_architecture: Optional[str] = None
    timings: dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = None


class ModelStatus(BaseModel):
    available: bool
    reason: Optional[str] = None
    active_model: str
    architecture: Optional[str] = None
    model_dir: str
    trained_at: Optional[str] = None
    seq_len: Optional[int] = None
    feature_count: Optional[int] = None
    test_metrics: Optional[dict[str, Any]] = None
    available_architectures: list[str] = Field(default_factory=list)
    ml_threshold: float


class SummaryOut(BaseModel):
    total_packets: int
    total_flows: int
    total_alerts: int
    critical_alerts: int
    total_jobs: int
    severity_distribution: dict[str, int]
    category_distribution: dict[str, int]
    protocol_distribution: dict[str, int]
    ml: ModelStatus


class TrafficPoint(BaseModel):
    timestamp: datetime
    packets: int
    bytes: int


class TrafficOut(BaseModel):
    job_id: Optional[int] = None
    filename: Optional[str] = None
    points: list[TrafficPoint] = Field(default_factory=list)


class HealthOut(BaseModel):
    status: str
    database: bool
    ml_available: bool
    version: str
    time: datetime


class LiveCaptureRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=64)
    duration_seconds: int = Field(default=10, ge=1)
    max_packets: int = Field(default=5000, ge=1)


class ErrorBody(BaseModel):
    code: int
    message: str
    details: Optional[Any] = None


class ErrorOut(BaseModel):
    error: ErrorBody
