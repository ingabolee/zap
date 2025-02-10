"""
chat_agent.py — Conversational intent parser and streaming response engine.

Handles natural language input, dispatches to ZAP/LLM, and streams
back structured events over WebSocket.

Event types emitted:
    {"type": "text",     "content": "...", "role": "assistant"}
    {"type": "progress", "stage": "spider|active_scan|ai_analysis", "percent": 0-100, "label": "..."}
    {"type": "report",   "data": {...ScanReport...}}
    {"type": "error",    "content": "..."}
    {"type": "done"}
"""
from __future__ import annotations

import asyncio
import json
import re
import uuid
from datetime import datetime
from typing import AsyncGenerator, Dict, List, Optional, Any

from loguru import logger

from app.config import settings
from app.models.schemas import ScanRequest, ScanReport
from app.services.security import validate_target_url, sanitize_url
from fastapi import HTTPException

# ─── Conversation memory (in-process, per WebSocket session) ─────────────────

class ConversationSession:
    def __init__(self):
        self.history: List[Dict[str, str]] = []
        self.last_job_id: Optional[str] = None
        self.last_report: Optional[ScanReport] = None

    def add(self, role: str, content: str):
        self.history.append({"role": role, "content": content})
        # Keep last 20 turns to manage token usage
        if len(self.history) > 20:
            self.history = self.history[-20:]


# ─── Intent detection ─────────────────────────────────────────────────────────

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_STATUS_RE = re.compile(r"\b(status|progress|how is|done yet|finished|check)\b", re.IGNORECASE)
_REPORT_RE = re.compile(r"\b(report|results|findings|show|download|vulnerabilities found)\b", re.IGNORECASE)
_STOP_RE = re.compile(r"\b(stop|abort|cancel)\b", re.IGNORECASE)
_HELP_RE = re.compile(r"\b(help|what can you|how do i|commands|usage)\b", re.IGNORECASE)


def detect_intent(message: str, session: ConversationSession) -> Dict[str, Any]:
    """Classify the user message into an intent dict."""
    msg = message.strip()
    urls = _URL_RE.findall(msg)

    if urls:
        return {"intent": "start_scan", "url": urls[0], "raw": msg}
    if _STATUS_RE.search(msg) and session.last_job_id:
        return {"intent": "check_status", "job_id": session.last_job_id}
    if _REPORT_RE.search(msg) and session.last_report:
        return {"intent": "show_report"}
    if _STOP_RE.search(msg):
        return {"intent": "stop"}
    if _HELP_RE.search(msg):
        return {"intent": "help"}
    return {"intent": "question", "message": msg}


# ─── Help text ────────────────────────────────────────────────────────────────

HELP_TEXT = """Here's what I can do:

🔍 **Scan a target** — just paste a URL:
> `scan http://testphp.vulnweb.com`
> `http://example.com`

📊 **Check scan progress** — while a scan is running:
> `what's the status?` / `is it done yet?`

📄 **See results** — after a scan completes:
> `show me the report` / `what did you find?`

💬 **Ask security questions** — anything:
> `what is SQL injection?`
> `how do I fix XSS?`
> `explain the OWASP Top 10`

> ⚠️ Only scan systems you own or have explicit permission to test."""


# ─── LLM call (reuses ai_agent backend) ──────────────────────────────────────

async def _llm_chat(session: ConversationSession, user_message: str) -> str:
    """General-purpose LLM chat with conversation history."""
    system = (
        "You are ZAP-AI, a senior application security engineer assistant. "
        "You help users understand web vulnerabilities, interpret scan results, "
        "and fix security issues. Be concise, technical, and specific. "
        "Use markdown formatting for clarity."
    )

    messages = [{"role": "system", "content": system}]
    messages.extend(session.history[-10:])  # last 10 turns only
    messages.append({"role": "user", "content": user_message})

    if settings.llm_backend == "ollama":
        import ollama as _ollama
        client = _ollama.AsyncClient(host=settings.ollama_host)
        resp = await client.chat(
            model=settings.ollama_model,
            messages=messages,
            options={"temperature": 0.3, "num_predict": 1024},
        )
        return resp["message"]["content"]

    elif settings.llm_backend == "openai_compat":
        from openai import AsyncOpenAI
        client = AsyncOpenAI(
            base_url=settings.openai_compat_base_url,
            api_key=settings.openai_compat_api_key,
        )
        resp = await client.chat.completions.create(
            model=settings.openai_compat_model,
            messages=messages,
            temperature=0.3,
            max_tokens=1024,
        )
        return resp.choices[0].message.content or ""

    return "LLM backend not configured. Set LLM_BACKEND in your .env file."


# ─── Main streaming handler ───────────────────────────────────────────────────

async def handle_message(
    message: str,
    session: ConversationSession,
) -> AsyncGenerator[Dict, None]:
    """
    Process a user chat message and yield a stream of event dicts.
    This is an async generator — yield each event as it's ready.
    """
    session.add("user", message)
    intent = detect_intent(message, session)
    logger.info(f"[Chat] Intent: {intent['intent']}")

    # ── HELP ──────────────────────────────────────────────────────────────────
    if intent["intent"] == "help":
        yield {"type": "text", "content": HELP_TEXT, "role": "assistant"}
        session.add("assistant", HELP_TEXT)
        yield {"type": "done"}
        return

    # ── GENERAL QUESTION ─────────────────────────────────────────────────────
    if intent["intent"] == "question":
        yield {"type": "text", "content": "Thinking…", "role": "assistant", "ephemeral": True}
        try:
            answer = await _llm_chat(session, message)
        except Exception as exc:
            answer = f"LLM unavailable ({exc}). Make sure Ollama is running and `llama3` is pulled."
        session.add("assistant", answer)
        yield {"type": "text", "content": answer, "role": "assistant"}
        yield {"type": "done"}
        return

    # ── SHOW REPORT ───────────────────────────────────────────────────────────
    if intent["intent"] == "show_report":
        if session.last_report:
            yield {
                "type": "text",
                "content": f"Here are the full findings from the last scan:",
                "role": "assistant",
            }
            yield {"type": "report", "data": session.last_report.model_dump(mode="json")}
        else:
            yield {"type": "text", "content": "No completed scan yet. Paste a URL to start one!", "role": "assistant"}
        yield {"type": "done"}
        return

    # ── CHECK STATUS ──────────────────────────────────────────────────────────
    if intent["intent"] == "check_status":
        from app.worker import get_job_state
        state = get_job_state(intent["job_id"])
        if not state:
            yield {"type": "text", "content": "Couldn't find that job. It may have expired.", "role": "assistant"}
        else:
            status = state.get("status", "unknown")
            stage = state.get("stage", "")
            pct = state.get("progress", "0")
            msg = f"**Status:** {status}\n**Stage:** {stage}\n**Progress:** {pct}%"
            if state.get("error"):
                msg += f"\n**Error:** {state['error']}"
            yield {"type": "text", "content": msg, "role": "assistant"}
        yield {"type": "done"}
        return

    # ── START SCAN ────────────────────────────────────────────────────────────
    if intent["intent"] == "start_scan":
        target_url = intent["url"].rstrip("/.,;")
        async for event in _run_scan_stream(target_url, session):
            yield event
        return

    yield {"type": "text", "content": "I didn't understand that. Type `help` to see what I can do.", "role": "assistant"}
    yield {"type": "done"}


async def _run_scan_stream(
    target_url: str,
    session: ConversationSession,
) -> AsyncGenerator[Dict, None]:
    """Run a full scan and stream progress + findings events."""
    # Validate
    try:
        sanitize_url(target_url)
        validate_target_url(target_url)
    except HTTPException as exc:
        yield {"type": "error", "content": exc.detail}
        yield {"type": "done"}
        return

    intro = (
        f"Starting security scan of **{target_url}**\n\n"
        "I'll spider the site, run an active scan, and analyze findings **in real-time** as I discover them."
    )
    yield {"type": "text", "content": intro, "role": "assistant"}

    job_id = str(uuid.uuid4())
    session.last_job_id = job_id
    started_at = datetime.utcnow()
    
    # State for streaming findings
    seen_alert_keys: set[tuple] = set()
    all_analyses: List[VulnAnalysis] = []
    
    async def poll_and_stream_findings(zap: ZapClient) -> AsyncGenerator[Dict, None]:
        """Fetch current alerts from ZAP, analyze new ones, and yield 'finding' events."""
        try:
            alerts = await zap.get_alerts(target_url=target_url)
            new_alerts = []
            for a in alerts:
                key = (a.name, a.url, a.param)
                if key not in seen_alert_keys:
                    seen_alert_keys.add(key)
                    new_alerts.append(a)
            
            if new_alerts:
                logger.info(f"[Chat] Found {len(new_alerts)} new alerts. Analyzing…")
                # Analyze in small batches
                analyses = await analyze_alerts(new_alerts)
                for res in analyses:
                    all_analyses.append(res)
                    yield {"type": "finding", "data": res.model_dump(mode="json")}
        except Exception as exc:
            logger.warning(f"[Chat] Background alert polling failed: {exc}")

    try:
        from app.services.zap_client import ZapClient
        from app.services.orchestrator import ScanOrchestrator, _count_by_risk
        from app.services.ai_agent import analyze_alerts, generate_executive_summary
        from app.services.report_generator import generate_report

        zap = ZapClient()

        # ── Wait for ZAP ────────────────────────────────────────────────────
        yield {"type": "progress", "stage": "startup", "percent": 0, "label": "Connecting to ZAP…"}
        await zap.wait_until_ready(timeout=60)
        yield {"type": "progress", "stage": "startup", "percent": 100, "label": "ZAP ready ✓"}

        # ── Spider ──────────────────────────────────────────────────────────
        yield {"type": "progress", "stage": "spider", "percent": 0, "label": "Starting crawler…"}
        spider_id = await zap.start_spider(target_url, max_depth=5)

        while True:
            pct = await zap.spider_status(spider_id)
            yield {"type": "progress", "stage": "spider", "percent": pct, "label": f"Crawling site… {pct}%"}
            
            # Progressive polling
            async for finding in poll_and_stream_findings(zap):
                yield finding
                
            if pct >= 100:
                break
            await asyncio.sleep(5)

        yield {"type": "text", "content": "✅ Site crawl complete. Starting active vulnerability scan…", "role": "assistant"}

        # ── Active scan ──────────────────────────────────────────────────────
        ascan_id = await zap.start_active_scan(target_url)
        yield {"type": "progress", "stage": "active_scan", "percent": 0, "label": "Probing for vulnerabilities…"}

        while True:
            pct = await zap.active_scan_status(ascan_id)
            yield {"type": "progress", "stage": "active_scan", "percent": pct, "label": f"Active scanning… {pct}%"}
            
            # Progressive polling
            async for finding in poll_and_stream_findings(zap):
                yield finding
                
            if pct >= 100:
                break
            await asyncio.sleep(10)

        # ── Final analysis & Summary ─────────────────────────────────────────
        # Catch any final results that might have popped up in the last second
        async for finding in poll_and_stream_findings(zap):
            yield finding
            
        counts = _count_by_risk([ZapAlert(name=a.alert_name, risk=a.risk, url=a.url, confidence="Low", description="", solution="") for a in all_analyses])
        
        yield {
            "type": "text",
            "content": (
                f"Scan complete. Found **{len(all_analyses)} unique findings**.\n"
                "Generating final executive summary…"
            ),
            "role": "assistant",
        }

        yield {"type": "progress", "stage": "ai_analysis", "percent": 80, "label": "Generating executive summary…"}
        summary = await generate_executive_summary(target_url, all_analyses, **counts)
        yield {"type": "progress", "stage": "ai_analysis", "percent": 100, "label": "Analysis complete ✓"}

        # ── Build report ─────────────────────────────────────────────────────
        completed_at = datetime.utcnow()
        from app.models.schemas import ScanReport, ZapAlert
        
        # We need the original alerts for the full report if possible, or we reconstruct enough
        # Re-fetching all alerts one last time for the final report integrity
        final_alerts = await zap.get_alerts(target_url=target_url)
        
        report = ScanReport(
            target_url=target_url,
            scan_started_at=started_at,
            scan_completed_at=completed_at,
            total_alerts=len(all_analyses),
            high_count=counts["high"],
            medium_count=counts["medium"],
            low_count=counts["low"],
            info_count=counts["info"],
            analyses=all_analyses,
            executive_summary=summary,
            raw_alerts=final_alerts,
        )
        await generate_report(report)
        session.last_report = report
        session.add("assistant", f"Scan of {target_url} complete. {len(all_analyses)} findings analyzed.")

        yield {"type": "text", "content": summary, "role": "assistant"}
        yield {"type": "report", "data": report.model_dump(mode="json")}
        await zap.close()

    except Exception as exc:
        logger.error(f"[Chat scan] Failed: {exc}", exc_info=True)
        err_str = str(exc)
        if "[Errno -3]" in err_str:
            err_str = (
                "Name resolution failed ([Errno -3]). The AI Agent cannot reach ZAP or the target URL. "
                "This is often a transient Docker Desktop issue on Windows. "
                "FIX: Restart Docker Desktop and try again."
            )
        yield {"type": "error", "content": f"Scan failed: {err_str}"}

    yield {"type": "done"}
