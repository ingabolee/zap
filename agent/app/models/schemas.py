"""
models.py — Pydantic data models for API requests/responses and internal types.
"""
from __future__ import annotations
from pydantic import BaseModel, HttpUrl, field_validator
from typing import List, Optional, Literal
from datetime import datetime
import uuid


# ─── Request / Response schemas ──────────────────────────────────────────────

class ScanRequest(BaseModel):
    target_url: str
    scan_type: Literal["spider_only", "full"] = "full"
    max_depth: int = 5
    context_name: Optional[str] = None

    @field_validator("target_url")
    @classmethod
    def url_must_be_http(cls, v: str) -> str:
        if not v.startswith(("http://", "https://")):
            raise ValueError("target_url must start with http:// or https://")
        return v


class ScanJobResponse(BaseModel):
    job_id: str
    status: str
    message: str
    target_url: str
    created_at: datetime = datetime.utcnow()


class ScanStatusResponse(BaseModel):
    job_id: str
    status: Literal["queued", "running", "complete", "failed"]
    spider_progress: int = 0       # 0-100
    ascan_progress: int = 0        # 0-100
    alert_count: int = 0
    report_path: Optional[str] = None
    error: Optional[str] = None


# ─── ZAP Alert model ─────────────────────────────────────────────────────────

class ZapAlert(BaseModel):
    alert_id: str = ""
    name: str
    risk: Literal["Informational", "Low", "Medium", "High"]
    confidence: Literal["Low", "Medium", "High", "Confirmed"]
    url: str
    description: str
    solution: str
    reference: str = ""
    cwe_id: Optional[int] = None
    wasc_id: Optional[int] = None
    evidence: str = ""
    param: str = ""
    attack: str = ""
    other_info: str = ""


# ─── AI Analysis models ───────────────────────────────────────────────────────

class VulnAnalysis(BaseModel):
    alert_name: str
    risk: str
    url: str
    severity_score: float           # 0.0–10.0 CVSS-style
    plain_explanation: str
    remediation_steps: List[str]
    is_likely_false_positive: bool
    false_positive_reason: Optional[str] = None
    priority: Literal["critical", "high", "medium", "low", "info"]
    # New detail fields
    evidence: str = ""
    param: str = ""
    attack: str = ""
    other_info: str = ""


class ScanReport(BaseModel):
    report_id: str = str(uuid.uuid4())
    target_url: str
    scan_started_at: datetime
    scan_completed_at: datetime
    total_alerts: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    analyses: List[VulnAnalysis]
    executive_summary: str
    raw_alerts: List[ZapAlert]
