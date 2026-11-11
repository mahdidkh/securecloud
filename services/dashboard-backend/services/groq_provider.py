"""Dedicated Groq AI Provider Module for SecureCloud AI.

Manages connection, authentication, model selection, timeouts, and error handling
for the official Groq Python SDK. Strictly isolates LLM access and never hardcodes
or leaks API credentials.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional

logger = logging.getLogger("securecloud.groq_provider")

# Default production model: high-reasoning, fast inference, robust JSON instruction following
DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile"
DEFAULT_TIMEOUT_SECONDS = 30.0


class GroqProviderError(Exception):
    """Base exception for Groq AI provider operations."""


class GroqConfigurationError(GroqProviderError):
    """Raised when Groq API key or required environment variables are missing."""


class GroqAuthenticationError(GroqProviderError):
    """Raised when Groq rejects the provided API credentials."""


class GroqRateLimitError(GroqProviderError):
    """Raised when Groq API rate limits or quota thresholds are exceeded."""


class GroqConnectionError(GroqProviderError):
    """Raised when connection to Groq API times out or network is unreachable."""


def _load_env_file() -> None:
    """Load environment variables from .env file if not already set."""
    candidates = [
        os.path.join(os.getcwd(), ".env"),
        os.path.join(os.path.dirname(__file__), ".env"),
        os.path.join(os.path.dirname(__file__), "..", ".env"),
        os.path.join(os.path.dirname(__file__), "..", "..", ".env"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            k, v = line.split("=", 1)
                            k = k.strip()
                            v = v.strip().strip('"').strip("'")
                            if k not in os.environ:
                                os.environ[k] = v
            except Exception:
                pass


class GroqProvider:
    """Isolated Groq AI integration client."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
    ) -> None:
        _load_env_file()
        self._api_key = api_key or os.getenv("GROQ_API_KEY", "").strip()
        self.model = model or os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip()

        env_timeout = os.getenv("GROQ_TIMEOUT_SECONDS")
        if timeout_seconds is not None:
            self.timeout = float(timeout_seconds)
        elif env_timeout:
            try:
                self.timeout = float(env_timeout)
            except ValueError:
                self.timeout = DEFAULT_TIMEOUT_SECONDS
        else:
            self.timeout = DEFAULT_TIMEOUT_SECONDS

        self._client: Any = None

    def __repr__(self) -> str:
        masked_key = f"{self._api_key[:4]}...{self._api_key[-4:]}" if len(self._api_key) > 8 else "***"
        return f"<GroqProvider model='{self.model}' timeout={self.timeout}s api_key='{masked_key}'>"

    def is_configured(self) -> bool:
        """Check whether the Groq API key is present."""
        return bool(self._api_key and len(self._api_key) > 5)

    def get_client(self):
        """Lazily initialize and return the Groq SDK client."""
        if not self.is_configured():
            raise GroqConfigurationError(
                "GROQ_API_KEY environment variable is not configured. "
                "Set GROQ_API_KEY to enable AI-powered attack story generation."
            )

        if self._client is None:
            try:
                from groq import Groq
                self._client = Groq(api_key=self._api_key, timeout=self.timeout)
            except ImportError as err:
                raise GroqConfigurationError(f"Failed to import 'groq' package: {err}")
            except Exception as err:
                raise GroqProviderError(f"Failed to initialize Groq client: {err}")

        return self._client

    def generate_chat_completion(
        self,
        messages: List[Dict[str, str]],
        response_format: Optional[Dict[str, str]] = None,
        temperature: float = 0.2,
        max_tokens: int = 4096,
    ) -> Dict[str, Any]:
        """Send chat completion request to Groq with comprehensive error handling.

        Args:
            messages: Formatted chat message history [{'role': '...', 'content': '...'}]
            response_format: e.g. {"type": "json_object"} for structured JSON output
            temperature: Sampling temperature (0.1 - 0.3 recommended for factual analysis)
            max_tokens: Maximum tokens in completion

        Returns:
            Dictionary with content, model name, finish reason, and token usage metrics.
        """
        client = self.get_client()

        try:
            from groq import (
                APIConnectionError,
                APIStatusError,
                AuthenticationError,
                GroqError,
                RateLimitError,
            )
        except ImportError:
            # Fallback if types unavailable
            APIConnectionError = APIStatusError = AuthenticationError = RateLimitError = GroqError = Exception

        try:
            kwargs: Dict[str, Any] = {
                "model": self.model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
            }
            if response_format:
                kwargs["response_format"] = response_format

            completion = client.chat.completions.create(**kwargs)

            if not completion.choices or len(completion.choices) == 0:
                raise GroqProviderError("Groq returned an empty completion response with no choices.")

            choice = completion.choices[0]
            content = choice.message.content or ""

            usage_info = {
                "prompt_tokens": getattr(completion.usage, "prompt_tokens", 0) if completion.usage else 0,
                "completion_tokens": getattr(completion.usage, "completion_tokens", 0) if completion.usage else 0,
                "total_tokens": getattr(completion.usage, "total_tokens", 0) if completion.usage else 0,
            }

            return {
                "content": content,
                "model": completion.model,
                "finish_reason": getattr(choice, "finish_reason", "stop"),
                "usage": usage_info,
            }

        except AuthenticationError as exc:
            logger.error("Groq authentication failed: invalid API key")
            raise GroqAuthenticationError("Groq authentication failed. Please verify your GROQ_API_KEY.") from exc

        except RateLimitError as exc:
            logger.warning("Groq rate limit exceeded: %s", exc)
            raise GroqRateLimitError("Groq API rate limit or quota exceeded. Please retry shortly.") from exc

        except APIConnectionError as exc:
            logger.error("Groq connection failure / timeout: %s", exc)
            raise GroqConnectionError("Failed to connect to Groq API or request timed out.") from exc

        except APIStatusError as exc:
            status_code = getattr(exc, "status_code", 500)
            logger.error("Groq API error status %s: %s", status_code, exc)
            raise GroqProviderError(f"Groq API returned an error response (HTTP {status_code}).") from exc

        except GroqError as exc:
            logger.error("Groq SDK generic error: %s", exc)
            raise GroqProviderError(f"Groq provider error: {exc}") from exc

        except Exception as exc:
            logger.error("Unexpected error during Groq API call: %s", exc)
            raise GroqProviderError(f"Unexpected error communicating with AI provider: {exc}") from exc
