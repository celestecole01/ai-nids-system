"""GET /api/alerts and GET /api/alerts/{id}."""
from __future__ import annotations

import math
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert
from app.schemas import AlertOut, PaginatedAlerts, Severity

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


@router.get("", response_model=PaginatedAlerts)
def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    severity: Optional[Severity] = None,
    category: Optional[str] = Query(None, max_length=64),
    job_id: Optional[int] = Query(None, ge=1),
    db: Session = Depends(get_db),
) -> PaginatedAlerts:
    stmt = select(Alert)
    if severity:
        stmt = stmt.where(Alert.severity == severity.value)
    if category:
        stmt = stmt.where(func.lower(Alert.category) == category.lower())
    if job_id:
        stmt = stmt.where(Alert.job_id == job_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(Alert.detected_at.desc(), Alert.id.desc())
                      .offset((page - 1) * page_size).limit(page_size)).all()
    return PaginatedAlerts(items=[AlertOut.model_validate(r) for r in rows], total=total, page=page,
                           page_size=page_size, pages=math.ceil(total / page_size) if total else 0)


@router.get("/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: int, db: Session = Depends(get_db)) -> AlertOut:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    return AlertOut.model_validate(alert)
