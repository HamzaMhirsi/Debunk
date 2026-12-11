"""Bring-your-own-key LLM providers.

* ``anthropic``         – official Anthropic SDK (``pip install cyberdebunk[anthropic]``)
* ``openai``            – api.openai.com
* ``openrouter``        – openrouter.ai
* ``ollama``            – local models, no key, nothing leaves the machine
* ``openai-compatible`` – any /v1/chat/completions endpoint (LM Studio, vLLM, Groq, Mistral, Azure…)

Keys are read from env vars or ``~/.debunk/credentials.json`` and are only
ever sent to the provider you chose.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from ..config import LLMSettings


class LLMError(RuntimeError):
    pass


@dataclass
class LLMResult:
    text: str
    input_tokens: int = 0
    output_tokens: int = 0
    model: str = ""


def complete(settings: LLMSettings, system: str, user: str, max_tokens: int = 16000) -> LLMResult:
    if settings.provider == "anthropic":
        return _anthropic(settings, system, user, max_tokens)
    return _openai_compatible(settings, system, user, max_tokens)


def _anthropic(s: LLMSettings, system: str, user: str, max_tokens: int) -> LLMResult:
    try:
        import anthropic
    except ImportError as e:
        raise LLMError("Install the Anthropic SDK: pip install 'cyberdebunk[anthropic]'") from e

    client = anthropic.Anthropic(api_key=s.api_key or None, base_url=s.base_url or None)
    model = s.resolved_model
    kwargs = dict(
        model=model,
        max_tokens=max_tokens,
        system=system,
        messages=[{"role": "user", "content": user}],
        output_config={"effort": s.effort or "high"},
    )
    try:
        if model in _FALLBACK_MODELS:
            # Defensive security work can occasionally trip a safety classifier;
            # let the API reroute a declined request to its default fallback model.
            resp = client.beta.messages.create(betas=["server-side-fallback-2026-07-01"], fallbacks="default",
                                               **kwargs)
        else:
            resp = client.messages.create(**kwargs)
    except anthropic.AuthenticationError as e:
        raise LLMError("Anthropic rejected the API key") from e
    except anthropic.RateLimitError as e:
        raise LLMError("Anthropic rate limit hit — try again shortly") from e
    except anthropic.APIStatusError as e:
        raise LLMError(f"Anthropic API error {e.status_code}: {e.message}") from e
    except anthropic.APIConnectionError as e:
        raise LLMError(f"Could not reach the Anthropic API: {e}") from e

    if resp.stop_reason == "refusal":
        raise LLMError("The model declined this request. Try another model or fix this one manually.")
    text = "".join(b.text for b in resp.content if b.type == "text")
    if resp.stop_reason == "max_tokens":
        raise LLMError("The model ran out of output tokens before finishing the patch.")
    return LLMResult(text=text, input_tokens=resp.usage.input_tokens, output_tokens=resp.usage.output_tokens,
                     model=resp.model)


_FALLBACK_MODELS = {"claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5", "claude-fable-5-2", "claude-fable-5-1"}


def _openai_compatible(s: LLMSettings, system: str, user: str, max_tokens: int) -> LLMResult:
    base = s.resolved_base_url.rstrip("/")
    if not base:
        raise LLMError("Set a base URL for the openai-compatible provider")
    if s.provider not in ("ollama",) and not s.api_key and "localhost" not in base and "127.0.0.1" not in base:
        raise LLMError(f"No API key configured for {s.provider}")
    headers = {"Content-Type": "application/json"}
    if s.api_key:
        headers["Authorization"] = f"Bearer {s.api_key}"
    if s.provider == "openrouter":
        headers["X-Title"] = "Debunk by CyberDebunk"
    payload = {
        "model": s.resolved_model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "max_tokens": max_tokens,
    }
    try:
        r = httpx.post(f"{base}/chat/completions", json=payload, headers=headers, timeout=600)
    except httpx.HTTPError as e:
        raise LLMError(f"Could not reach {base}: {e}") from e
    if r.status_code >= 400:
        raise LLMError(f"{s.provider} returned {r.status_code}: {r.text[:300]}")
    data = r.json()
    choice = (data.get("choices") or [{}])[0]
    usage = data.get("usage") or {}
    return LLMResult(
        text=(choice.get("message") or {}).get("content") or "",
        input_tokens=usage.get("prompt_tokens", 0),
        output_tokens=usage.get("completion_tokens", 0),
        model=data.get("model", s.resolved_model),
    )


def ping(settings: LLMSettings) -> LLMResult:
    return complete(settings, "Reply with the single word: ok", "ping", max_tokens=2000)
