
"""Synchronous client for a locally hosted Ollama chat model."""

from __future__ import annotations

import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


class OllamaError(RuntimeError):
    """Base error for Ollama connectivity and response failures."""


class OllamaUnavailable(OllamaError):
    """Raised when the Ollama service cannot be reached."""


class OllamaResponseError(OllamaError):
    """Raised when Ollama returns an invalid or unusable response."""


class OllamaClient:

    MAX_MESSAGES = 20
    MAX_MESSAGE_LENGTH = 20_000
    MAX_TOTAL_LENGTH = 50_000

    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
    ) -> None:

        self.base_url = (
            base_url
            or os.getenv(
                "OLLAMA_BASE_URL",
                "http://127.0.0.1:11434",
            )
        ).rstrip("/")

        parsed = urlparse(self.base_url)

        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Invalid Ollama base URL")

        self.model = model or os.getenv(
            "OLLAMA_MODEL",
            "qwen2.5:3b",
        )

        if (
            not isinstance(self.model, str)
            or not self.model.strip()
            or len(self.model) > 128
        ):
            raise ValueError("Invalid Ollama model name")

        self.timeout_seconds = (
            timeout_seconds
            if timeout_seconds is not None
            else float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "90"))
        )

        if self.timeout_seconds <= 0 or self.timeout_seconds > 600:
            raise ValueError(
                "Ollama timeout must be between 0 and 600 seconds"
            )

    def _request(
        self,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:

        data = (
            None
            if payload is None
            else json.dumps(payload).encode("utf-8")
        )

        request = Request(
            f"{self.base_url}{path}",
            data=data,
            headers=(
                {"Content-Type": "application/json"}
                if data is not None
                else {}
            ),
            method="GET" if data is None else "POST",
        )

        try:
            with urlopen(
                request,
                timeout=self.timeout_seconds,
            ) as response:
                raw = response.read()

        except (URLError, TimeoutError, OSError) as exc:
            raise OllamaUnavailable(
                "Could not connect to the Ollama service"
            ) from exc

        except HTTPError as exc:
            raise OllamaUnavailable(
                f"Ollama returned HTTP {exc.code}"
            ) from exc

        try:
            decoded = json.loads(raw.decode("utf-8"))

        except (UnicodeError, json.JSONDecodeError) as exc:
            raise OllamaResponseError(
                "Ollama returned invalid JSON"
            ) from exc

        if not isinstance(decoded, dict):
            raise OllamaResponseError(
                "Ollama returned an unexpected response"
            )

        return decoded

    def health_check(self) -> dict[str, Any]:

        result = self._request("/api/tags")
        models = result.get("models", [])

        if not isinstance(models, list):
            raise OllamaResponseError(
                "Ollama model list is invalid"
            )

        names = [
            item.get("name")
            for item in models
            if (
                isinstance(item, dict)
                and isinstance(item.get("name"), str)
            )
        ]

        return {
            "available": True,
            "configured_model": self.model,
            "configured_model_present": self.model in names,
            "models": names,
        }

    def chat(
        self,
        messages: list[dict[str, str]],
    ) -> dict[str, str]:

        if (
            not isinstance(messages, list)
            or not messages
            or len(messages) > self.MAX_MESSAGES
        ):
            raise ValueError(
                "Messages must contain between 1 and 20 entries"
            )

        total_length = 0
        validated: list[dict[str, str]] = []
        has_user_message = False

        for item in messages:

            if not isinstance(item, dict):
                raise ValueError(
                    "Each message must be an object"
                )

            role = item.get("role")
            content = item.get("content")

            if role not in {"system", "user", "assistant"}:
                raise ValueError("Invalid chat message role")

            if (
                not isinstance(content, str)
                or not content.strip()
            ):
                raise ValueError(
                    "Chat message content cannot be empty"
                )

            if len(content) > self.MAX_MESSAGE_LENGTH:
                raise ValueError(
                    "Chat message exceeds maximum length"
                )

            total_length += len(content)

            if role == "user":
                has_user_message = True

            validated.append({
                "role": role,
                "content": content,
            })

        if total_length > self.MAX_TOTAL_LENGTH:
            raise ValueError(
                "Chat conversation context is too large"
            )

        if not has_user_message:
            raise ValueError(
                "At least one user message is required"
            )

        result = self._request(
            "/api/chat",
            {
                "model": self.model,
                "messages": validated,
                "stream": False,
                "options": {
                    "temperature": 0.2,
                },
            },
        )

        message = result.get("message")

        if not isinstance(message, dict):
            raise OllamaResponseError(
                "Ollama response has no message"
            )

        content = message.get("content")

        if not isinstance(content, str) or not content.strip():
            raise OllamaResponseError(
                "Ollama returned an empty response"
            )

        returned_model = result.get("model", self.model)

        if not isinstance(returned_model, str):
            returned_model = self.model

        return {
            "content": content,
            "model": returned_model,
        }
