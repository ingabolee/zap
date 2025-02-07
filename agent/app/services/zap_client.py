"""
zap_client.py — Async wrapper for all OWASP ZAP REST API interactions.

ZAP REST endpoints used:
    POST /JSON/spider/action/scan/
    GET  /JSON/spider/view/status/
    POST /JSON/ascan/action/scan/
    GET  /JSON/ascan/view/status/
    GET  /JSON/core/view/alerts/
    GET  /JSON/core/view/version/
"""
import asyncio
import httpx
from loguru import logger
from typing import List, Dict, Any, Optional
from app.config import settings
from app.models.schemas import ZapAlert


class ZapError(Exception):
    """Raised when ZAP returns an unexpected response."""


class ZapClient:
    """Async HTTP client for OWASP ZAP REST API."""

    def __init__(self) -> None:
        self.base = settings.zap_base
        self.api_key = settings.zap_api_key
        # Short timeout for status polls, longer for scan starts
        self._client = httpx.AsyncClient(timeout=30.0)

    # ─── Low-level helpers ───────────────────────────────────────────────────

    def _params(self, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Merge API key into every request."""
        p = {"apikey": self.api_key}
        if extra:
            p.update(extra)
        return p

    async def _get(self, path: str, params: Optional[Dict] = None) -> Dict:
        url = f"{self.base}{path}"
        max_retries = 3
        for attempt in range(max_retries):
            try:
                resp = await self._client.get(url, params=self._params(params))
                resp.raise_for_status()
                data = resp.json()
                if "code" in data and data.get("code") != "OK":
                    raise ZapError(f"ZAP error on {path}: {data}")
                return data
            except (httpx.RequestError, httpx.HTTPStatusError) as exc:
                if attempt == max_retries - 1:
                    logger.error(f"ZAP GET failed for {url} after {max_retries} attempts: {exc}")
                    raise
                wait = (attempt + 1) * 2
                logger.warning(f"ZAP GET failed (attempt {attempt+1}/{max_retries}), retrying in {wait}s: {exc}")
                await asyncio.sleep(wait)
            except Exception as exc:
                logger.error(f"ZAP GET failed for {url}: {exc}")
                raise

    async def _post(self, path: str, params: Optional[Dict] = None) -> Dict:
        url = f"{self.base}{path}"
        max_retries = 3
        for attempt in range(max_retries):
            try:
                resp = await self._client.post(url, params=self._params(params))
                resp.raise_for_status()
                data = resp.json()
                if isinstance(data, dict) and data.get("Result") != "OK" and "scan" not in data:
                    logger.warning(f"ZAP POST response for {url}: {data}")
                return data
            except (httpx.RequestError, httpx.HTTPStatusError) as exc:
                if attempt == max_retries - 1:
                    logger.error(f"ZAP POST failed for {url} after {max_retries} attempts: {exc}")
                    raise
                wait = (attempt + 1) * 2
                logger.warning(f"ZAP POST failed (attempt {attempt+1}/{max_retries}), retrying in {wait}s: {exc}")
                await asyncio.sleep(wait)
            except Exception as exc:
                logger.error(f"ZAP POST failed for {url}: {exc}")
                raise
        return {} # Should not be reached

    # ─── Health check ────────────────────────────────────────────────────────

    async def is_ready(self) -> bool:
        try:
            data = await self._get("/JSON/core/view/version/")
            return "version" in data
        except Exception as exc:
            logger.warning(f"ZAP not ready yet: {exc}")
            return False

    async def wait_until_ready(self, timeout: int = 120, poll: int = 5) -> None:
        """Block until ZAP API responds or timeout expires."""
        for _ in range(timeout // poll):
            if await self.is_ready():
                logger.info("ZAP is ready.")
                return
            await asyncio.sleep(poll)
        raise ZapError("ZAP did not become ready within timeout.")

    # ─── Spider ──────────────────────────────────────────────────────────────

    async def start_spider(self, target_url: str, max_depth: int = 5) -> str:
        """
        Configure max depth then start spider scan. Returns scan ID.

        ZAP spider action endpoint valid params:
            url, maxChildren, recurse, contextName, subtreeOnly
        maxDepth must be set separately via setOptionMaxDepth.
        """
        # Step 1: configure max depth
        await self._get(
            "/JSON/spider/action/setOptionMaxDepth/",
            {"Integer": max_depth},
        )
        # Step 2: start the spider (maxDepth NOT valid here)
        data = await self._get(
            "/JSON/spider/action/scan/",
            params={"url": target_url, "recurse": "true"},
        )
        scan_id = str(data.get("scan", "0"))
        logger.info(f"Spider started. scan_id={scan_id} target={target_url}")
        return scan_id

    async def spider_status(self, scan_id: str) -> int:
        """Returns spider progress 0-100."""
        data = await self._get("/JSON/spider/view/status/", {"scanId": scan_id})
        return int(data.get("status", 0))

    async def wait_for_spider(self, scan_id: str, poll: int = 5) -> None:
        while True:
            progress = await self.spider_status(scan_id)
            logger.debug(f"Spider progress: {progress}%")
            if progress >= 100:
                logger.info("Spider complete.")
                return
            await asyncio.sleep(poll)

    # ─── Active Scan ─────────────────────────────────────────────────────────

    async def start_active_scan(self, target_url: str) -> str:
        """Start active scan. Returns scan ID.

        Valid params for /JSON/ascan/action/scan/:
            url, recurse, inScopeOnly, scanPolicyName, method, postData, contextId
        inScopeOnly=false is omitted — it conflicts when no ZAP context/scope is defined.
        """
        data = await self._get(
            "/JSON/ascan/action/scan/",
            params={"url": target_url, "recurse": "true"},
        )
        scan_id = str(data.get("scan", "0"))
        logger.info(f"Active scan started. scan_id={scan_id}")
        return scan_id

    async def active_scan_status(self, scan_id: str) -> int:
        """Returns active scan progress 0–100."""
        data = await self._get("/JSON/ascan/view/status/", {"scanId": scan_id})
        return int(data.get("status", 0))

    async def wait_for_active_scan(self, scan_id: str, poll: int = 10) -> None:
        while True:
            progress = await self.active_scan_status(scan_id)
            logger.debug(f"Active scan progress: {progress}%")
            if progress >= 100:
                logger.info("Active scan complete.")
                return
            await asyncio.sleep(poll)

    # ─── Alerts ──────────────────────────────────────────────────────────────

    async def get_alerts(self, target_url: str = "", risk_filter: str = "") -> List[ZapAlert]:
        """Fetch all alerts, optionally filtering by URL or risk level."""
        params: Dict[str, Any] = {"start": 0, "count": 5000}
        if target_url:
            params["baseurl"] = target_url
        if risk_filter:
            params["riskId"] = risk_filter

        data = await self._get("/JSON/core/view/alerts/", params)
        raw_alerts: List[Dict] = data.get("alerts", [])
        alerts: List[ZapAlert] = []

        for a in raw_alerts:
            try:
                risk = a.get("risk", "Informational")
                confidence = a.get("confidence", "Low")
                alerts.append(
                    ZapAlert(
                        alert_id=a.get("id", ""),
                        name=a.get("alert", a.get("name", "Unknown")),
                        risk=risk if risk in ("Informational", "Low", "Medium", "High") else "Informational",
                        confidence=confidence if confidence in ("Low", "Medium", "High", "Confirmed") else "Low",
                        url=a.get("url", ""),
                        description=a.get("description", ""),
                        solution=a.get("solution", ""),
                        reference=a.get("reference", ""),
                        cwe_id=int(a["cweid"]) if a.get("cweid", "0") not in ("", "0") else None,
                        wasc_id=int(a["wascid"]) if a.get("wascid", "0") not in ("", "0") else None,
                        evidence=a.get("evidence", ""),
                        param=a.get("param", ""),
                        attack=a.get("attack", ""),
                        other_info=a.get("other", ""),
                    )
                )
            except Exception as exc:
                logger.warning(f"Skipping malformed alert: {exc}")
        return alerts

    # ─── Cleanup ─────────────────────────────────────────────────────────────

    async def close(self) -> None:
        await self._client.aclose()
