"""Dashboard metrics and model status endpoints."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_manager
from app.detection.dl_model import ModelManager
from app.models import Alert, AnalysisJob
from app.schemas import ModelStatus, SummaryOut, TrafficOut, TrafficPoint

router = APIRouter(prefix="/api", tags=["metrics"])
SEVERITIES = ("Low", "Medium", "High", "Critical")


@router.get("/metrics/summary", response_model=SummaryOut)
def summary(db: Session = Depends(get_db), manager: ModelManager = Depends(get_manager)) -> SummaryOut:
    done = AnalysisJob.status == "completed"
    packets = db.scalar(select(func.coalesce(func.sum(AnalysisJob.packet_count), 0)).where(done)) or 0
    flows = db.scalar(select(func.coalesce(func.sum(AnalysisJob.flow_count), 0)).where(done)) or 0
    jobs = db.scalar(select(func.count()).select_from(AnalysisJob).where(done)) or 0
    sev = {s: 0 for s in SEVERITIES}
    for name, n in db.execute(select(Alert.severity, func.count()).group_by(Alert.severity)):
        sev[name] = int(n)
    cats = {name: int(n) for name, n in db.execute(select(Alert.category, func.count()).group_by(Alert.category))}
    proto: Counter[str] = Counter()
    for (pc,) in db.execute(select(AnalysisJob.protocol_counts).where(done)):
        proto.update(pc or {})
    return SummaryOut(total_packets=int(packets), total_flows=int(flows), total_alerts=sum(sev.values()),
                      critical_alerts=sev["Critical"], total_jobs=int(jobs), severity_distribution=sev,
                      category_distribution=cats, protocol_distribution=dict(proto),
                      ml=ModelStatus(**manager.status()))


@router.get("/metrics/traffic", response_model=TrafficOut)
def traffic(job_id: Optional[int] = Query(None, ge=1), db: Session = Depends(get_db)) -> TrafficOut:
    stmt = select(AnalysisJob).where(AnalysisJob.status == "completed")
    stmt = stmt.where(AnalysisJob.id == job_id) if job_id else stmt.order_by(AnalysisJob.id.desc())
    job = db.scalars(stmt.limit(1)).first()
    if job is None:
        return TrafficOut()
    pts = [TrafficPoint(timestamp=datetime.fromtimestamp(p["t"], timezone.utc), packets=p["packets"], bytes=p["bytes"])
           for p in (job.timeline or [])]
    return TrafficOut(job_id=job.id, filename=job.filename, points=pts)


@router.get("/models/status", response_model=ModelStatus)
def model_status(manager: ModelManager = Depends(get_manager)) -> ModelStatus:
    return ModelStatus(**manager.status())


@router.post("/models/reload", response_model=ModelStatus)
def reload_model(manager: ModelManager = Depends(get_manager)) -> ModelStatus:
    """Reload weights from disk after training (no server restart needed)."""
    manager.load()
    return ModelStatus(**manager.status())
