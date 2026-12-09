"""The LLM client behind the optional ``llm`` triage mode (Phase 8, ADR 0011).

A thin wrapper over LiteLLM so the model is configurable (``ollama/llama3`` for dev, a hosted id
for quality). ``litellm`` is imported lazily, so the package and the default template path load
without it. ``FakeClient`` is the scripted stand-in the tests use: no network, no model.
"""

from __future__ import annotations

import json
from typing import Any, Protocol


class Client(Protocol):
    """Returns the model's reply as a dict with the note's free-text keys."""

    def complete(self, messages: list[dict[str, str]]) -> dict[str, Any]: ...


class LiteLLMClient:
    def __init__(self, model: str, timeout_s: int) -> None:
        self.model = model
        self.timeout_s = timeout_s

    def complete(self, messages: list[dict[str, str]]) -> dict[str, Any]:
        import litellm  # noqa: PLC0415 - lazy so the default path needs no model library

        resp = litellm.completion(
            model=self.model,
            messages=messages,
            timeout=self.timeout_s,
            response_format={"type": "json_object"},
        )
        content = resp.choices[0].message.content or "{}"
        try:
            data = json.loads(content)
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}


class FakeClient:
    """A scripted client for tests and offline use: returns a fixed reply, ignoring the prompt."""

    def __init__(self, reply: dict[str, Any]) -> None:
        self._reply = reply

    def complete(self, messages: list[dict[str, str]]) -> dict[str, Any]:
        return dict(self._reply)
