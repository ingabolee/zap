"""
security.py — Input validation, URL allowlist, rate limiting helpers.

LEGAL WARNING:
    Only scan systems you OWN or have EXPLICIT WRITTEN PERMISSION to test.
    Unauthorized scanning is illegal under the Computer Fraud and Abuse Act
    (CFAA), the Computer Misuse Act (CMA), and equivalent laws globally.
    This tool embeds a URL allowlist to prevent accidental misuse.
"""
from fastapi import Request, HTTPException, status
from app.config import settings
from loguru import logger
import re


# ─── URL Allowlist ───────────────────────────────────────────────────────────

_PRIVATE_RANGES = re.compile(
    r"^https?://(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|"
    r"172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)"
)


def validate_target_url(url: str) -> None:
    """
    Raises HTTPException if the target URL is not in the allowed list.
    Private/loopback ranges are always allowed (useful for lab/dev targets).
    """
    # Strip trailing slashes for comparison
    normalized = url.rstrip("/")

    # Always allow private network ranges (lab targets)
    if _PRIVATE_RANGES.match(normalized):
        return

    # Check configured allowlist
    for prefix in settings.allowed_prefixes:
        if normalized.startswith(prefix.rstrip("/")):
            return

    logger.warning(f"Blocked scan attempt to disallowed URL: {url}")
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=(
            f"Target URL '{url}' is not in the allowed list. "
            "Update ALLOWED_URL_PREFIXES in your .env file. "
            "Remember: only scan systems you own or have permission to test."
        ),
    )


# ─── Injection / SSRF guard ──────────────────────────────────────────────────

_DANGEROUS_PATTERNS = re.compile(
    r"(\.\./|%2e%2e|file://|ftp://|gopher://|dict://|ldap://)",
    re.IGNORECASE,
)


def sanitize_url(url: str) -> str:
    """Block path traversal and non-HTTP schemes."""
    if _DANGEROUS_PATTERNS.search(url):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL contains forbidden patterns.",
        )
    return url


# ─── Rate limiting (via SlowAPI) ─────────────────────────────────────────────
# Applied as FastAPI dependency — configured in main.py via Limiter.

def get_client_ip(request: Request) -> str:
    """Extract real IP respecting X-Forwarded-For."""
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.client.host if request.client else "unknown"
