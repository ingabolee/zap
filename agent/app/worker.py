"""
worker.py — RQ background worker for async scan jobs.

Run with:  python -m app.worker
"""
import asyncio
import json
import os
from datetime import datetime
from typing import Optional

import redis
from rq import Queue, Worker
from loguru import logger

from app.config import settings

# ─── Job state (stored in Redis) ─────────────────────────────────────────────

def _redis_conn():
    import redis as _redis
    return _redis.from_url(settings.redis_url)


def job_key(job_id: str) -> str:
    return f"scan:state:{job_id}"


def set_job_state(r, job_id: str, **kwargs) -> None:
    """Update job state hash in Redis."""
    r.hset(job_key(job_id), mapping={k: str(v) for k, v in kwargs.items()})
    r.expire(job_key(job_id), 86400)  # 24h TTL


def get_job_state(job_id: str) -> Optional[dict]:
    r = _redis_conn()
    data = r.hgetall(job_key(job_id))
    if not data:
        return None
    return {k.decode(): v.decode() for k, v in data.items()}


# ─── The actual job function (run in worker process) ─────────────────────────

def run_scan_job(job_id: str, target_url: str, scan_type: str, max_depth: int) -> str:
    """
    Synchronous wrapper around async orchestration.
    Executed by RQ worker in a subprocess.
    """
    from app.services.zap_client import ZapClient
    from app.services.orchestrator import ScanOrchestrator
    from app.models.schemas import ScanRequest

    r = _redis_conn()

    def progress_cb(stage: str, pct: int) -> None:
        set_job_state(r, job_id, status="running", stage=stage, progress=pct)

    try:
        set_job_state(r, job_id, status="running", stage="starting", progress=0)
        req = ScanRequest(target_url=target_url, scan_type=scan_type, max_depth=max_depth)

        zap = ZapClient()
        orch = ScanOrchestrator(zap, progress_callback=progress_cb)

        report = asyncio.run(orch.run(req))
        report_id = report.report_id

        set_job_state(
            r,
            job_id,
            status="complete",
            stage="done",
            progress=100,
            report_id=report_id,
            alert_count=report.total_alerts,
            completed_at=datetime.utcnow().isoformat(),
        )
        asyncio.run(zap.close())
        return report_id

    except Exception as exc:
        logger.error(f"[Worker] Job {job_id} failed: {exc}", exc_info=True)
        set_job_state(r, job_id, status="failed", error=str(exc))
        raise


# ─── Worker entry point ───────────────────────────────────────────────────────

if __name__ == "__main__":
    conn = _redis_conn()
    q = Queue("scans", connection=conn)
    logger.info("RQ worker starting, listening on 'scans' queue …")
    w = Worker([q], connection=conn)
    w.work()
