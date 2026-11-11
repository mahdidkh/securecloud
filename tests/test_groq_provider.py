"""Unit tests for Groq AI Provider Module (Phase 5 - Step 2)."""

import os
import sys
from unittest.mock import MagicMock, patch
import pytest

# Ensure dashboard-backend is in sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard-backend"))

from services.groq_provider import (
    DEFAULT_GROQ_MODEL,
    GroqAuthenticationError,
    GroqConfigurationError,
    GroqConnectionError,
    GroqProvider,
    GroqProviderError,
    GroqRateLimitError,
)


def test_groq_provider_initialization():
    """Verify provider reads model and timeout configurations from environment or defaults."""
    with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_test123456789", "GROQ_MODEL": "llama-3.1-8b-instant", "GROQ_TIMEOUT_SECONDS": "45"}):
        provider = GroqProvider()
        assert provider.is_configured() is True
        assert provider.model == "llama-3.1-8b-instant"
        assert provider.timeout == 45.0
        # Ensure API key is masked in representation
        repr_str = repr(provider)
        assert "gsk_test123456789" not in repr_str
        assert "gsk_...6789" in repr_str


def test_groq_provider_missing_key():
    """Verify provider raises GroqConfigurationError when API key is missing."""
    with patch.dict(os.environ, {"GROQ_API_KEY": ""}, clear=True):
        provider = GroqProvider()
        assert provider.is_configured() is False
        with pytest.raises(GroqConfigurationError) as exc_info:
            provider.get_client()
        assert "GROQ_API_KEY" in str(exc_info.value)


def test_groq_provider_successful_completion():
    """Verify chat completion call and extraction of content and token usage."""
    provider = GroqProvider(api_key="gsk_mock_valid_key", model="llama-3.3-70b-versatile")

    mock_client = MagicMock()
    mock_choice = MagicMock()
    mock_choice.message.content = '{"title": "Test AI Story"}'
    mock_choice.finish_reason = "stop"

    mock_usage = MagicMock()
    mock_usage.prompt_tokens = 120
    mock_usage.completion_tokens = 45
    mock_usage.total_tokens = 165

    mock_completion = MagicMock()
    mock_completion.choices = [mock_choice]
    mock_completion.model = "llama-3.3-70b-versatile"
    mock_completion.usage = mock_usage

    mock_client.chat.completions.create.return_value = mock_completion
    provider._client = mock_client

    result = provider.generate_chat_completion(
        messages=[{"role": "user", "content": "hello"}],
        response_format={"type": "json_object"},
    )

    assert result["content"] == '{"title": "Test AI Story"}'
    assert result["model"] == "llama-3.3-70b-versatile"
    assert result["finish_reason"] == "stop"
    assert result["usage"]["total_tokens"] == 165
    mock_client.chat.completions.create.assert_called_once()


def test_groq_provider_error_handling():
    """Verify SDK exceptions are caught and wrapped into dedicated provider errors."""
    from groq import APIConnectionError, AuthenticationError, RateLimitError

    provider = GroqProvider(api_key="gsk_mock_key")
    mock_client = MagicMock()
    provider._client = mock_client

    # 1. RateLimitError -> GroqRateLimitError
    mock_client.chat.completions.create.side_effect = RateLimitError(
        message="rate limit exceeded", response=MagicMock(status_code=429), body={}
    )
    with pytest.raises(GroqRateLimitError):
        provider.generate_chat_completion([{"role": "user", "content": "hi"}])

    # 2. AuthenticationError -> GroqAuthenticationError
    mock_client.chat.completions.create.side_effect = AuthenticationError(
        message="invalid api key", response=MagicMock(status_code=401), body={}
    )
    with pytest.raises(GroqAuthenticationError):
        provider.generate_chat_completion([{"role": "user", "content": "hi"}])

    # 3. APIConnectionError -> GroqConnectionError
    mock_client.chat.completions.create.side_effect = APIConnectionError(request=MagicMock())
    with pytest.raises(GroqConnectionError):
        provider.generate_chat_completion([{"role": "user", "content": "hi"}])
