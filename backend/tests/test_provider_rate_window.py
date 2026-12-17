"""Groq-style free-tier limits: a 429 note shows the provider's numbers, and ONE request larger than the
per-minute token allowance (413) is compacted once, then reported as a plan limit — never retried forever as a
rate limit."""

import httpx
import openai

from app import live_agents
from app import openai_adapter as oa

URL = "https://api.groq.com/openai/v1/chat/completions"


def _err(cls, status, msg, code="rate_limit_exceeded"):
    resp = httpx.Response(status, request=httpx.Request("POST", URL))
    body = {"error": {"message": msg, "type": "tokens", "code": code}}
    return cls(f"Error code: {status} - {body}", response=resp, body=body)


TOO_LARGE = _err(openai.APIStatusError, 413,
                 "Request too large for model `openai/gpt-oss-120b` in organization `org_x` service tier "
                 "`on_demand` on tokens per minute (TPM): Limit 8000, Requested 8814, please reduce your message "
                 "size and try again. Need more tokens? Upgrade to Dev Tier today at https://console.groq.com")
TPM_429 = _err(openai.RateLimitError, 429,
               "Rate limit reached for model `openai/gpt-oss-120b` in organization `org_x` service tier `on_demand` "
               "on tokens per minute (TPM): Limit 8000, Used 6100, Requested 2300. Please try again in 3.1s. "
               "Need more tokens? Upgrade to Dev Tier today at https://console.groq.com")


def test_request_larger_than_the_window_is_detected():
    assert oa.request_exceeds_rate_window(TOO_LARGE) == (8000, 8814)
    assert oa.request_exceeds_rate_window(TPM_429) is None  # an ordinary 429: wait and retry


def test_provider_message_keeps_the_numbers_and_drops_the_upsell():
    m = oa.provider_message(TPM_429)
    assert "Limit 8000, Used 6100, Requested 2300" in m and "try again in 3.1s" in m
    assert "Upgrade" not in m and "Need more tokens" not in m


def test_plan_limit_error_is_not_classified_as_a_rate_limit():
    exc = oa.RequestTooLargeForPlanError("a single request is larger than m's per-minute token limit")
    reason, _ = live_agents.classify_error(exc)
    assert reason == "error"


def test_provider_message_includes_openrouters_upstream_text():
    e = _err(openai.RateLimitError, 429, "Provider returned error")
    e.body["error"]["metadata"] = {"raw": "z-ai/glm-5.3:free is temporarily rate-limited upstream.",
                                   "provider_name": "Upstream"}
    m = oa.provider_message(e)
    assert m.startswith("Provider returned error: z-ai/glm-5.3:free is temporarily rate-limited upstream")
