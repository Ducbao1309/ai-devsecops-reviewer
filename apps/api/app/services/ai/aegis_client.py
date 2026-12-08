"""OpenAI-compatible client routing AI calls through Chặng 1 AegisGate."""

import json
import re
from dataclasses import dataclass

import httpx

from app.core.config import get_settings


@dataclass
class AegisCompletionResult:
    """Normalized AI reply plus Chặng 1 AegisGate gateway telemetry."""

    content: str
    provider: str
    model: str
    cache_status: str
    cost_usd: float
    saved_usd: float
    pii_redacted: str
    used_gateway: bool
    latency_ms: float = 0.0


def extract_json_object(raw_text: str) -> dict:
    """Parse JSON object from LLM response, tolerating markdown code fences."""
    cleaned = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1)
    else:
        brace_match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if brace_match:
            cleaned = brace_match.group(0)
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


class AegisGateClient:
    """HTTP client calling Chặng 1 AegisGate (`POST /v1/chat/completions`)."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        settings = get_settings()
        self.base_url = (base_url or settings.aegisgate_base_url).rstrip("/")
        self.api_key = api_key if api_key is not None else settings.aegisgate_api_key
        self.model = model or settings.aegisgate_model
        self.timeout_seconds = timeout_seconds

    @property
    def is_configured(self) -> bool:
        """Return True when a Virtual Key for AegisGate is set."""
        return bool(self.api_key and self.api_key.strip())

    async def chat(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float = 0.1,
        max_tokens: int = 700,
    ) -> AegisCompletionResult:
        """Send chat completion request to AegisGate using OpenAI-compatible payload."""
        if not self.is_configured:
            raise RuntimeError("AEGISGATE_API_KEY is not configured")

        use_env_proxy = not any(
            host in self.base_url
            for host in ("localhost", "127.0.0.1", "host.docker.internal")
        )
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }

        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            trust_env=use_env_proxy,
        ) as client:
            resp = await client.post(
                f"{self.base_url}/chat/completions",
                headers=headers,
                json=payload,
            )
            resp.raise_for_status()

        data = resp.json()
        content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
        return AegisCompletionResult(
            content=content,
            provider=resp.headers.get("X-Aegis-Provider", "aegisgate"),
            model=resp.headers.get("X-Aegis-Model", data.get("model", self.model)),
            cache_status=resp.headers.get("X-Aegis-Cache-Status", "MISS"),
            cost_usd=float(resp.headers.get("X-Aegis-Cost-USD", "0") or 0.0),
            saved_usd=float(resp.headers.get("X-Aegis-Saved-USD", "0") or 0.0),
            pii_redacted=resp.headers.get("X-Aegis-PII-Redacted", "none"),
            used_gateway=True,
            latency_ms=float(resp.headers.get("X-Aegis-Latency-MS", "0") or 0.0),
        )
