"""Runtime configuration.

Everything lives under ``DEBUNK_HOME`` (default ``~/.debunk``):

* ``debunk.db``        – SQLite database (vulns, CVEs, projects, findings, fixes)
* ``credentials.json`` – BYOK API keys saved from the dashboard (chmod 600)
* ``settings.json``    – non-secret settings (LLM provider/model, sync options)

Environment variables always win over saved settings, so CI and Docker users
never need to touch the files.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_ECOSYSTEMS = ["PyPI", "npm", "Go", "Maven", "crates.io", "RubyGems", "Packagist", "NuGet"]

# Default models per provider. Users can override any of them.
DEFAULT_MODELS = {
    "anthropic": "claude-opus-5-5",
    "openai": "gpt-5",
    "openrouter": "anthropic/claude-opus-5-5",
    "ollama": "qwen2.5-coder:14b",
    "openai-compatible": "",
}

PROVIDER_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "ollama": "http://localhost:11434/v1",
}

PROVIDER_KEY_ENV = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "ollama": "",
    "openai-compatible": "DEBUNK_LLM_API_KEY",
}


def home() -> Path:
    p = Path(os.environ.get("DEBUNK_HOME", Path.home() / ".debunk")).expanduser()
    p.mkdir(parents=True, exist_ok=True)
    return p


def db_path() -> Path:
    return Path(os.environ.get("DEBUNK_DB", home() / "debunk.db"))


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _write_json(path: Path, data: dict, secret: bool = False) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    if secret:
        os.chmod(tmp, 0o600)
    tmp.replace(path)


@dataclass
class LLMSettings:
    provider: str = "anthropic"
    model: str = ""
    base_url: str = ""
    effort: str = "high"
    api_key: str = field(default="", repr=False)

    @property
    def resolved_model(self) -> str:
        return self.model or DEFAULT_MODELS.get(self.provider, "")

    @property
    def resolved_base_url(self) -> str:
        return self.base_url or PROVIDER_BASE_URLS.get(self.provider, "")

    def public(self) -> dict:
        return {
            "provider": self.provider,
            "model": self.resolved_model,
            "base_url": self.resolved_base_url,
            "effort": self.effort,
            "has_key": bool(self.api_key),
            "key_hint": (f"…{self.api_key[-4:]}" if len(self.api_key) > 8 else ("set" if self.api_key else "")),
            "key_source": _key_source(self.provider),
        }


def _key_source(provider: str) -> str:
    env = PROVIDER_KEY_ENV.get(provider) or ""
    if env and os.environ.get(env):
        return f"env:{env}"
    if os.environ.get("DEBUNK_LLM_API_KEY"):
        return "env:DEBUNK_LLM_API_KEY"
    if _read_json(home() / "credentials.json").get(provider):
        return "saved"
    return ""


def load_settings() -> dict:
    return _read_json(home() / "settings.json")


def save_settings(patch: dict) -> dict:
    current = load_settings()
    current.update({k: v for k, v in patch.items() if v is not None})
    _write_json(home() / "settings.json", current)
    return current


def save_api_key(provider: str, key: str) -> None:
    creds = _read_json(home() / "credentials.json")
    if key:
        creds[provider] = key
    else:
        creds.pop(provider, None)
    _write_json(home() / "credentials.json", creds, secret=True)


def llm_settings() -> LLMSettings:
    saved = load_settings().get("llm", {})
    provider = os.environ.get("DEBUNK_LLM_PROVIDER") or saved.get("provider") or "anthropic"
    env_key_name = PROVIDER_KEY_ENV.get(provider) or ""
    key = (
        (os.environ.get(env_key_name) if env_key_name else "")
        or os.environ.get("DEBUNK_LLM_API_KEY", "")
        or _read_json(home() / "credentials.json").get(provider, "")
    )
    return LLMSettings(
        provider=provider,
        model=os.environ.get("DEBUNK_LLM_MODEL") or saved.get("model", ""),
        base_url=os.environ.get("DEBUNK_LLM_BASE_URL") or saved.get("base_url", ""),
        effort=os.environ.get("DEBUNK_LLM_EFFORT") or saved.get("effort", "high"),
        api_key=key or "",
    )


def sync_settings() -> dict:
    saved = load_settings().get("sync", {})
    eco_env = os.environ.get("DEBUNK_ECOSYSTEMS")
    return {
        "ecosystems": [e.strip() for e in eco_env.split(",")] if eco_env else saved.get("ecosystems", DEFAULT_ECOSYSTEMS),
        "nvd_enabled": _bool(os.environ.get("DEBUNK_NVD_ENABLED"), saved.get("nvd_enabled", False)),
        "nvd_api_key": os.environ.get("NVD_API_KEY", ""),
        "interval_hours": float(os.environ.get("DEBUNK_SYNC_INTERVAL_HOURS") or saved.get("interval_hours", 6)),
        "auto_sync": _bool(os.environ.get("DEBUNK_AUTO_SYNC"), saved.get("auto_sync", True)),
    }


def _bool(env_val: str | None, default: bool) -> bool:
    if env_val is None or env_val == "":
        return bool(default)
    return env_val.strip().lower() in {"1", "true", "yes", "on"}
