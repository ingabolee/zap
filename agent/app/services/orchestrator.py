"""
orchestrator.py — End-to-end scan orchestration logic.

Flow:
    1. Receive target URL  →  validate
    2. Spider              →  wait for completion
    3. Active scan         →  wait for completion
    4. Fetch alerts        →  deduplicate
    5. Send to AI          →  get VulnAnalysis list
    6. Generate report     →  JSON + Markdown
    7. Return report path
"""
from __future__ import annotations
import asyncio
from datetime import datetime
from typing import Callable, Optional
from loguru import logger

from app.services.zap_client import ZapClient
from app.services.ai_agent import analyze_alerts, generate_executive_summary
from app.services.report_generator import generate_report
from app.models.schemas import ScanRequest, ScanReport, ZapAlert


class ScanOrchestrator:
    """
    Runs the full spider → active scan → AI analysis pipeline.
    Accepts an optional progress_callback(stage, percent) for live updates.
    """

    def __init__(
        self,
        zap: ZapClient,
        progress_callback: Optional[Callable[[str, int], None]] = None,
    ):
        self.zap = zap
        self._cb = progress_callback or (lambda stage, pct: None)

    async def run(self, request: ScanRequest) -> ScanReport:
        started_at = datetime.utcnow()
        target = request.target_url
        logger.info(f"[Orchestrator] Starting scan: {target}")

        # ── Step 1: Ensure ZAP is alive ──────────────────────────────────────
        self._cb("waiting_for_zap", 0)
        await self.zap.wait_until_ready(timeout=120)

        # ── Step 2: Spider ───────────────────────────────────────────────────
        self._cb("spider", 5)
        spider_id = await self.zap.start_spider(target, max_depth=request.max_depth)
        await self._poll_spider(spider_id)
        self._cb("spider", 40)

        if request.scan_type == "spider_only":
            ascan_id = None
        else:
            # ── Step 3: Active scan ──────────────────────────────────────────
            self._cb("active_scan", 42)
            ascan_id = await self.zap.start_active_scan(target)
            await self._poll_ascan(ascan_id)
            self._cb("active_scan", 80)

        # ── Step 4: Fetch alerts ─────────────────────────────────────────────
        self._cb("fetching_alerts", 82)
        alerts = await self.zap.get_alerts(target_url=target)
        alerts = _deduplicate_alerts(alerts)
        logger.info(f"[Orchestrator] {len(alerts)} unique alerts fetched.")
        self._cb("fetching_alerts", 85)

        # ── Step 5: AI analysis ──────────────────────────────────────────────
        self._cb("ai_analysis", 86)
        analyses = await analyze_alerts(alerts)
        self._cb("ai_analysis", 95)

        # ── Step 6: Counts ───────────────────────────────────────────────────
        counts = _count_by_risk(alerts)
        summary = await generate_executive_summary(
            target, analyses, **counts
        )

        # ── Step 7: Assemble report ──────────────────────────────────────────
        completed_at = datetime.utcnow()
        report = ScanReport(
            target_url=target,
            scan_started_at=started_at,
            scan_completed_at=completed_at,
            total_alerts=len(alerts),
            high_count=counts["high"],
            medium_count=counts["medium"],
            low_count=counts["low"],
            info_count=counts["info"],
            analyses=analyses,
            executive_summary=summary,
            raw_alerts=alerts,
        )
        paths = await generate_report(report)
        self._cb("done", 100)
        logger.info(f"[Orchestrator] Scan complete. Reports: {paths}")
        return report

    async def _poll_spider(self, scan_id: str) -> None:
        while True:
            pct = await self.zap.spider_status(scan_id)
            logger.debug(f"Spider: {pct}%")
            if pct >= 100:
                return
            await asyncio.sleep(5)

    async def _poll_ascan(self, scan_id: str) -> None:
        while True:
            pct = await self.zap.active_scan_status(scan_id)
            logger.debug(f"Active scan: {pct}%")
            if pct >= 100:
                return
            await asyncio.sleep(10)


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _deduplicate_alerts(alerts: list[ZapAlert]) -> list[ZapAlert]:
    """Remove exact duplicate (name, url, param) triples."""
    seen: set[tuple] = set()
    unique = []
    for a in alerts:
        key = (a.name, a.url, a.param)
        if key not in seen:
            seen.add(key)
            unique.append(a)
    return unique


def _count_by_risk(alerts: list[ZapAlert]) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for a in alerts:
        if a.risk == "High":
            counts["high"] += 1
        elif a.risk == "Medium":
            counts["medium"] += 1
        elif a.risk == "Low":
            counts["low"] += 1
        else:
            counts["info"] += 1
    return counts
