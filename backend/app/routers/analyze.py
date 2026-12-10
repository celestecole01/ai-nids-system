"""POST /api/analyze/pcap (primary) and POST /api/analyze/live (optional, gated)."""
from __future__ import annotations

import logging
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.deps import get_pipeline
from app.detection.pipeline import DetectionPipeline, PipelineResult
from app.ingestion.live_capture import LiveCaptureError, capture_packets
from app.ingestion.pcap_parser import ParsedCapture, PcapParseError, parse_packets, parse_pcap
from app.models import Alert, AnalysisJob, TrafficFlow
from app.schemas import JobOut, LiveCaptureRequest

logger = logging.getLogger("nids.analyze")
router = APIRouter(prefix="/api/analyze", tags=["analysis"])

ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}
# classic pcap (LE/BE, us/ns) and pcapng section header block
PCAP_MAGICS = {bytes.fromhex(h) for h in ("d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d", "0a0d0d0a")}


def _safe_name(name: str | None) -> str:
    base = Path(name or "upload").name
    return re.sub(r"[^A-Za-z0-9._-]", "_", base)[:200] or "upload"


def _save_upload(upload: UploadFile, max_bytes: int) -> tuple[Path, str]:
    """Stream to a temp file with size, extension and magic-byte validation."""
    name = _safe_name(upload.filename)
    suffix = Path(name).suffix.lower()
    if suffix not in ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=400, detail="Only .pcap and .pcapng files are accepted")
    fd, tmp = tempfile.mkstemp(prefix="nids_", suffix=suffix)
    size = 0
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := upload.file.read(1024 * 1024):
                size += len(chunk)
                if size > max_bytes:
                    raise HTTPException(status_code=413, detail=f"File exceeds the {max_bytes // (1024 * 1024)} MB limit")
                out.write(chunk)
        if size == 0:
            raise HTTPException(status_code=400, detail="Uploaded file is empty")
        with open(tmp, "rb") as fh:
            if fh.read(4) not in PCAP_MAGICS:
                raise HTTPException(status_code=415, detail="File content is not a valid pcap/pcapng capture")
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return Path(tmp), name


def persist_analysis(db: Session, job: AnalysisJob, parsed: ParsedCapture, result: PipelineResult) -> AnalysisJob:
    """Store flows + alerts and finalise the job in ONE transaction."""
    cap = get_settings().max_persisted_flows
    try:
        for f in result.flows[:cap]:
            db.add(TrafficFlow(
                job_id=job.id, src_ip=f["src_ip"], dst_ip=f["dst_ip"], src_port=f["src_port"],
                dst_port=f["dst_port"], protocol=f["protocol"],
                start_time=datetime.fromtimestamp(f["start_ts"], timezone.utc),
                end_time=datetime.fromtimestamp(f["end_ts"], timezone.utc),
                features=f["features"], ml_probability=f["ml_probability"], ml_label=f["ml_label"]))
        for a in result.alerts:
            db.add(Alert(job_id=job.id, **a))
        job.status, job.completed_at = "completed", datetime.now(timezone.utc)
        job.packet_count, job.flow_count, job.alert_count = parsed.packet_count, len(result.flows), len(result.alerts)
        job.protocol_counts, job.service_counts = parsed.protocol_counts, parsed.service_counts
        job.timeline, job.timings = result.timeline, result.timings
        job.ml_available, job.ml_architecture = result.ml_available, result.ml_architecture
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(job)
    return job


def _fail_job(db: Session, job: AnalysisJob, message: str) -> None:
    job.status, job.error_message, job.completed_at = "failed", message[:500], datetime.now(timezone.utc)
    db.commit()


def _run(db: Session, pipeline: DetectionPipeline, job: AnalysisJob, parsed: ParsedCapture) -> AnalysisJob:
    try:
        result = pipeline.run(parsed)
        return persist_analysis(db, job, parsed, result)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Analysis failed for job %s", job.id)
        _fail_job(db, job, "Internal analysis error")
        raise HTTPException(status_code=500, detail="Analysis failed") from exc


@router.post("/pcap", response_model=JobOut, status_code=201)
def analyze_pcap(request: Request, file: UploadFile = File(...), db: Session = Depends(get_db),
                 pipeline: DetectionPipeline = Depends(get_pipeline)) -> JobOut:
    settings = get_settings()
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > settings.max_upload_bytes + 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"File exceeds the {settings.max_upload_mb} MB limit")
    path, name = _save_upload(file, settings.max_upload_bytes)
    try:
        job = AnalysisJob(filename=name, source="pcap", status="running")
        db.add(job)
        db.commit()
        try:
            parsed = parse_pcap(path, settings.max_packets)
        except PcapParseError as exc:
            _fail_job(db, job, str(exc))
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        job = _run(db, pipeline, job, parsed)
        logger.info("Analysed %s: %d packets, %d flows, %d alerts", name, job.packet_count, job.flow_count, job.alert_count)
        return JobOut.model_validate(job)
    finally:
        path.unlink(missing_ok=True)  # always remove the temporary upload


@router.post("/live", response_model=JobOut, status_code=201)
def analyze_live(body: LiveCaptureRequest, db: Session = Depends(get_db),
                 pipeline: DetectionPipeline = Depends(get_pipeline)) -> JobOut:
    s = get_settings()
    if not s.live_capture_enabled:
        raise HTTPException(status_code=403, detail="Live capture is disabled (set LIVE_CAPTURE_ENABLED=true)")
    if not s.live_capture_ack_isolated_lab:
        raise HTTPException(status_code=403, detail="Set LIVE_CAPTURE_ACK_ISOLATED_LAB=true to confirm an authorised, isolated lab network")
    if not s.live_capture_interface or body.interface != s.live_capture_interface:
        raise HTTPException(status_code=403, detail="Interface does not match the configured LIVE_CAPTURE_INTERFACE")
    if body.duration_seconds > s.live_capture_max_duration or body.max_packets > s.live_capture_max_packets:
        raise HTTPException(status_code=422, detail="Requested duration or packet limit exceeds configured maximums")
    job = AnalysisJob(filename=f"live:{body.interface}", source="live", status="running")
    db.add(job)
    db.commit()
    try:
        packets = capture_packets(body.interface, body.duration_seconds, body.max_packets)
        parsed = parse_packets(packets, s.max_packets)
    except (LiveCaptureError, PcapParseError) as exc:
        _fail_job(db, job, str(exc))
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return JobOut.model_validate(_run(db, pipeline, job, parsed))
