"""OpenAI-compatible LLM client with an offline deterministic fallback."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from .config import LLMConfig, api_key_for


class LLMError(RuntimeError):
    """Raised when the LLM endpoint cannot be reached or returns invalid data."""


class BaseLLM:
    mode: str = "base"

    @property
    def available(self) -> bool:
        return False

    def complete(self, system: str, messages: list[dict[str, str]]) -> str:
        raise NotImplementedError


class OfflineLLM(BaseLLM):
    """No external model: deterministic skill execution only."""

    mode = "offline"

    @property
    def available(self) -> bool:
        return True

    def complete(self, system: str, messages: list[dict[str, str]]) -> str:
        return json.dumps({
            "thought": "Offline mode: run the deterministic assessment pipeline.",
            "action": None,
            "final_summary": "Offline assessment complete.",
        })


class OpenAICompatibleLLM(BaseLLM):
    """Works with Ollama, OpenAI, Groq, OpenRouter, LM Studio, vLLM, etc."""

    mode = "llm"

    def __init__(self, config: LLMConfig) -> None:
        self.config = config
        self.api_key = api_key_for(config.api_key_env)

    @property
    def available(self) -> bool:
        url = self.config.base_url
        is_local = any(host in url for host in ("localhost", "127.0.0.1", "::1"))
        return is_local or bool(self.api_key)

    def complete(self, system: str, messages: list[dict[str, str]]) -> str:
        if not self.available:
            raise LLMError(
                f"No API key found in environment variable {self.config.api_key_env!r}. "
                "Set it, point base_url at a local Ollama server, or use --offline."
            )
        endpoint = self.config.base_url.rstrip("/") + "/chat/completions"
        payload: dict[str, Any] = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "stream": False,
            "messages": [{"role": "system", "content": system}] + messages,
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.config.timeout) as response:
                body = json.loads(response.read().decode("utf-8", errors="replace"))
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
            raise LLMError(f"LLM request failed: {exc}") from exc
        try:
            content = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"Unexpected LLM response shape: {str(body)[:300]}") from exc
        if isinstance(content, list):
            content = "".join(str(part.get("text", "")) for part in content if isinstance(part, dict))
        return str(content)


def extract_json(text: str) -> dict[str, Any]:
    """Extract the first JSON object from an LLM response (tolerates fences)."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        cleaned = "\n".join(lines[1:-1] if lines[-1].startswith("```") else lines[1:]).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    while start != -1:
        depth = 0
        in_string = False
        escaped = False
        for idx in range(start, len(cleaned)):
            char = cleaned[idx]
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    try:
                        parsed = json.loads(cleaned[start:idx + 1])
                        if isinstance(parsed, dict):
                            return parsed
                    except json.JSONDecodeError:
                        break
        start = cleaned.find("{", start + 1)
    raise LLMError("Could not parse a JSON object from the LLM response")


def build_llm(config: LLMConfig, *, offline: bool = False) -> BaseLLM:
    if offline:
        return OfflineLLM()
    return OpenAICompatibleLLM(config)
