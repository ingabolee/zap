"""
ai_agent.py — LLM integration for vulnerability analysis.

Supports:
  - Ollama (local, fully free)
  - Any OpenAI-compatible API endpoint (Groq, Together, OpenRouter, etc.)

Token control strategy:
  - Alerts batched by risk tier (High first, then Medium, Low, Info)
  - Each batch capped at MAX_ALERTS_PER_BATCH
  - Description + solution fields truncated to DESC_MAX_CHARS
  - System prompt is kept minimal to save tokens
"""
import json
import textwrap
from typing import List, Tuple
from loguru import logger

from app.config import settings
from app.models.schemas import ZapAlert, VulnAnalysis

# ─── Token / batch control ───────────────────────────────────────────────────
MAX_ALERTS_PER_BATCH = 10
DESC_MAX_CHARS = 400


# ─── Prompt templates ────────────────────────────────────────────────────────

SYSTEM_PROMPT = textwrap.dedent("""\
    You are a senior application security engineer.
    You will be given a batch of web vulnerability findings from OWASP ZAP.
    Your goal is to provide a deep, expert analysis of each finding.
    
    For EACH finding, respond with a JSON array element containing:
    {
      "alert_name": "<exact name from input>",
      "risk": "<High|Medium|Low|Informational>",
      "url": "<url from input>",
      "severity_score": <float 0.0-10.0, CVSS-style estimate based on actual impact>,
      "plain_explanation": "<Detailed 3-5 sentence expert explanation of why this matters and how it could be exploited>",
      "remediation_steps": ["<detailed step1>", "<detailed step2>", "..."],
      "is_likely_false_positive": <true|false>,
      "false_positive_reason": "<technical reason or null>",
      "priority": "<critical|high|medium|low|info>"
    }
    Output ONLY the JSON array. No markdown, no prose.
""")


def _build_user_prompt(alerts: List[ZapAlert]) -> str:
    """Serialize a batch of alerts to a compact prompt string."""
    items = []
    for a in alerts:
        items.append({
            "alert_name": a.name,
            "risk": a.risk,
            "confidence": a.confidence,
            "url": a.url,
            "description": a.description,
            "solution": a.solution,
            "cwe_id": a.cwe_id,
            "param": a.param,
            "attack": a.attack,
            "evidence": a.evidence[:400] if a.evidence else "",
            "other_info": a.other_info[:400] if a.other_info else "",
        })
    return f"Deeply analyze these {len(items)} findings with full context:\n{json.dumps(items, indent=2)}"


def _risk_sort_key(alert: ZapAlert) -> int:
    return {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}.get(alert.risk, 4)


def _batch_alerts(alerts: List[ZapAlert]) -> List[List[ZapAlert]]:
    """Sort by risk descending, then split into batches."""
    sorted_alerts = sorted(alerts, key=_risk_sort_key)
    return [
        sorted_alerts[i: i + MAX_ALERTS_PER_BATCH]
        for i in range(0, len(sorted_alerts), MAX_ALERTS_PER_BATCH)
    ]


def _parse_llm_response(raw: str, batch: List[ZapAlert]) -> List[VulnAnalysis]:
    """Parse LLM JSON output into VulnAnalysis objects with fallback."""
    try:
        # Strip any accidental code fences
        cleaned = raw.strip().lstrip("```json").lstrip("```").rstrip("```").strip()
        parsed = json.loads(cleaned)
        if not isinstance(parsed, list):
            parsed = [parsed]
        results = []
        for item in parsed:
            try:
                results.append(VulnAnalysis(**item))
            except Exception as exc:
                logger.warning(f"Could not parse analysis item: {exc} | raw: {item}")
        return results
    except json.JSONDecodeError as exc:
        logger.error(f"LLM returned invalid JSON: {exc}\nRaw:\n{raw[:500]}")
        # Fallback: create minimal analyses from raw alert data
        return [
            VulnAnalysis(
                alert_name=a.name,
                risk=a.risk,
                url=a.url,
                severity_score={"High": 8.0, "Medium": 5.0, "Low": 2.0, "Informational": 0.5}.get(a.risk, 1.0),
                plain_explanation="LLM analysis failed for this finding. Review manually. " + a.description[:200],
                remediation_steps=[a.solution[:300]] if a.solution else ["Review manually."],
                is_likely_false_positive=False,
                false_positive_reason=None,
                priority={"High": "high", "Medium": "medium", "Low": "low", "Informational": "info"}.get(a.risk, "info"),
                evidence=a.evidence,
                param=a.param,
                attack=a.attack,
                other_info=a.other_info
            )
            for a in batch
        ]


# ─── Backend implementations ─────────────────────────────────────────────────

async def _call_ollama(user_prompt: str) -> str:
    import ollama as _ollama  # type: ignore
    client = _ollama.AsyncClient(host=settings.ollama_host)
    response = await client.chat(
        model=settings.ollama_model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        options={"temperature": 0.1, "num_predict": 2048},
    )
    return response["message"]["content"]


async def _call_openai_compat(user_prompt: str) -> str:
    from openai import AsyncOpenAI  # type: ignore
    client = AsyncOpenAI(
        base_url=settings.openai_compat_base_url,
        api_key=settings.openai_compat_api_key,
    )
    resp = await client.chat.completions.create(
        model=settings.openai_compat_model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        temperature=0.1,
        max_tokens=2048,
    )
    return resp.choices[0].message.content or ""


async def _call_llm(user_prompt: str) -> str:
    if settings.llm_backend == "ollama":
        return await _call_ollama(user_prompt)
    elif settings.llm_backend == "openai_compat":
        return await _call_openai_compat(user_prompt)
    else:
        raise ValueError(f"Unknown LLM_BACKEND: {settings.llm_backend}")


# ─── Public interface ─────────────────────────────────────────────────────────

async def analyze_alerts(alerts: List[ZapAlert]) -> List[VulnAnalysis]:
    """
    Send all alerts to LLM in batches and return structured VulnAnalysis list.
    Ordering: High → Medium → Low → Info
    """
    if not alerts:
        return []

    batches = _batch_alerts(alerts)
    all_results: List[VulnAnalysis] = []

    for i, batch in enumerate(batches):
        logger.info(f"Sending batch {i+1}/{len(batches)} ({len(batch)} alerts) to LLM …")
        prompt = _build_user_prompt(batch)
        try:
            raw = await _call_llm(prompt)
            results = _parse_llm_response(raw, batch)
            
            # Map original ZAP detail fields back to the results
            for res in results:
                match = next((a for a in batch if a.name == res.alert_name and a.url == res.url), None)
                if match:
                    res.evidence = match.evidence
                    res.param = match.param
                    res.attack = match.attack
                    res.other_info = match.other_info
            
            all_results.extend(results)
        except Exception as exc:
            logger.error(f"LLM call failed for batch {i+1}: {exc}")
            # Add minimal fallback entries so report is still generated
            all_results.extend(_parse_llm_response("", batch))

    # Sort final output by severity_score descending
    all_results.sort(key=lambda x: x.severity_score, reverse=True)
    return all_results


async def generate_executive_summary(
    target_url: str,
    analyses: List[VulnAnalysis],
    high: int,
    medium: int,
    low: int,
    info: int,
) -> str:
    """Ask LLM to write a brief executive summary paragraph."""
    prompt = textwrap.dedent(f"""
        Write a 4-6 sentence executive summary for a security scan of: {target_url}

        Finding counts: High={high}, Medium={medium}, Low={low}, Informational={info}

        Top 5 prioritized issues:
        {json.dumps([a.dict() for a in analyses[:5]], indent=2)}

        Write for a non-technical manager audience. Be concise and specific.
        Output plain text only.
    """)
    try:
        return await _call_llm(prompt)
    except Exception as exc:
        logger.error(f"Executive summary generation failed: {exc}")
        return (
            f"Automated scan of {target_url} identified {high} High, {medium} Medium, "
            f"{low} Low, and {info} Informational findings. Manual review recommended."
        )
