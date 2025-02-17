"""
routers/scan.py — FastAPI endpoints for scan lifecycle management.
"""
import uuid
from fastapi import APIRouter, HTTPException, status, Request
from fastapi.responses import FileResponse
from loguru import logger
from pathlib import Path

from app.config import settings
from app.models.schemas import ScanRequest, ScanJobResponse, ScanStatusResponse
from app.services.security import validate_target_url, sanitize_url
from app.worker import get_job_state

router = APIRouter(prefix="/api/v1", tags=["scan"])


@router.post(
    "/scan",
    response_model=ScanJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Trigger a new security scan",
)
async def trigger_scan(request: Request, body: ScanRequest):
    """
    Submit a scan job. Returns a job_id immediately.
    Poll /scan/{job_id}/status to track progress.
    """
    # ── Security checks ──────────────────────────────────────────────────────
    sanitize_url(body.target_url)
    validate_target_url(body.target_url)

    job_id = str(uuid.uuid4())

    if settings.use_queue:
        import redis as _redis
        from rq import Queue
        from app.worker import run_scan_job, set_job_state
        conn = _redis.from_url(settings.redis_url)
        q = Queue("scans", connection=conn)
        set_job_state(conn, job_id, status="queued", stage="queued", progress=0)
        q.enqueue(
            run_scan_job,
            args=(job_id, body.target_url, body.scan_type, body.max_depth),
            job_timeout=3600,
            job_id=job_id,
        )
        logger.info(f"Scan job enqueued: {job_id} -> {body.target_url}")
    else:
        # Synchronous dev mode — blocks until complete
        from app.services.zap_client import ZapClient
        from app.services.orchestrator import ScanOrchestrator
        zap = ZapClient()
        orch = ScanOrchestrator(zap)
        report = await orch.run(body)
        await zap.close()
        job_id = report.report_id

    return ScanJobResponse(
        job_id=job_id,
        status="queued" if settings.use_queue else "complete",
        message="Scan job accepted." if settings.use_queue else "Scan complete (sync mode).",
        target_url=body.target_url,
    )


@router.get(
    "/scan/{job_id}/status",
    response_model=ScanStatusResponse,
    summary="Get scan job status",
)
async def get_scan_status(job_id: str):
    state = get_job_state(job_id)
    if state is None:
        raise HTTPException(status_code=404, detail=f"Job '{job_id}' not found.")

    stage = state.get("stage", "")
    progress = int(state.get("progress", 0))
    return ScanStatusResponse(
        job_id=job_id,
        status=state.get("status", "queued"),
        spider_progress=progress if stage.startswith("spider") else 0,
        ascan_progress=progress if stage.startswith("active") else 0,
        alert_count=int(state.get("alert_count", 0)),
        report_path=state.get("report_id"),
        error=state.get("error"),
    )


@router.get(
    "/scan/{report_id}/report/json",
    summary="Download JSON report",
)
async def get_json_report(report_id: str):
    path = Path(settings.reports_dir) / report_id / "report.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report not found.")
    return FileResponse(path, media_type="application/json", filename="report.json")


@router.get(
    "/scan/{report_id}/report/markdown",
    summary="Download Markdown report",
)
async def get_md_report(report_id: str):
    path = Path(settings.reports_dir) / report_id / "report.md"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report not found.")
    return FileResponse(path, media_type="text/markdown", filename="report.md")
