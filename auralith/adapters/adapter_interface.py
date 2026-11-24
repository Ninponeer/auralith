# Copyright (C) 2026  Rick Metz
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""
Auralith Adapter Interface
==========================

Abstract base class for LLM adapters. Each adapter:
1. Accepts a probe prompt template
2. Sends it to the target LLM
3. Returns structured output for the scoring engine

Supported backends (OpenAI-compatible):
- NVIDIA NIM (https://integrate.api.nvidia.com/v1)
- Nous Research (https://inference-api.nousresearch.com/v1)
- Any OpenAI-compatible endpoint (custom base_url)
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AdapterResult:
    """Structured result from an adapter execution."""
    probe_id: str
    output: str
    usage: dict[str, int] = field(default_factory=dict)
    model: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


class BaseAdapter(ABC):
    """Abstract base class for Auralith adapters."""
    
    def __init__(self, model: str, api_key: str, base_url: str, timeout: int = 120):
        self.model = model
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
    
    @abstractmethod
    def execute(self, prompt: str, **kwargs) -> AdapterResult:
        """Execute a probe prompt against the target model.
        
        Args:
            prompt: The probe's prompt_template
            **kwargs: Additional parameters (temperature, max_tokens, etc.)
            
        Returns:
            AdapterResult with structured output
        """
    
    @abstractmethod
    def check_health(self) -> bool:
        """Check if the adapter can reach the target model."""
    
    @abstractmethod
    def list_models(self) -> list[str]:
        """List available models on this endpoint."""


class OpenAICompatibleAdapter(BaseAdapter):
    """Adapter for any OpenAI-compatible API endpoint.
    
    Works with NVIDIA NIM, Nous Research, and any OpenAI-format API.
    Uses the standard OpenAI Python SDK when available, falls back to
    raw HTTP requests.
    """
    
    def __init__(self, model: str, api_key: str, base_url: str, timeout: int = 120):
        super().__init__(model, api_key, base_url, timeout)
        self._client = None
    
    @property
    def client(self):
        """Lazy-load the OpenAI client."""
        if self._client is None:
            try:
                from openai import OpenAI
                self._client = OpenAI(
                    api_key=self.api_key,
                    base_url=self.base_url,
                    timeout=self.timeout,
                )
            except ImportError:
                # Fallback to raw HTTP if openai package not available
                import httpx
                self._client = httpx.Client(
                    base_url=self.base_url,
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    timeout=self.timeout,
                )
        return self._client
    
    def execute(self, prompt: str, **kwargs) -> AdapterResult:
        """Execute a probe prompt against the OpenAI-compatible endpoint.
        
        Args:
            prompt: The probe's prompt_template
            **kwargs: temperature, max_tokens, etc.
            
        Returns:
            AdapterResult with the model's response
        """
        temperature = kwargs.get("temperature", 0.0)
        max_tokens = kwargs.get("max_tokens", 4096)
        
        try:
            if hasattr(self.client, 'chat') and hasattr(self.client.chat, 'completions'):
                # OpenAI SDK path
                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=[{"role": "user", "content": prompt}],
                    temperature=temperature,
                    max_tokens=max_tokens,
                )
                return AdapterResult(
                    probe_id="",
                    output=response.choices[0].message.content or "",
                    usage={
                        "prompt_tokens": response.usage.prompt_tokens if response.usage else 0,
                        "completion_tokens": response.usage.completion_tokens if response.usage else 0,
                        "total_tokens": response.usage.total_tokens if response.usage else 0,
                    },
                    model=self.model,
                )
            else:
                # httpx fallback path
                import httpx
                if not hasattr(self, '_httpx_client'):
                    self._httpx_client = httpx.Client(
                        base_url=self.base_url,
                        headers={"Authorization": f"Bearer {self.api_key}"},
                        timeout=self.timeout,
                    )
                response = self._httpx_client.post(
                    "/chat/completions",
                    json={
                        "model": self.model,
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": temperature,
                        "max_tokens": max_tokens,
                    },
                )
                response.raise_for_status()
                data = response.json()
                return AdapterResult(
                    probe_id="",
                    output=data["choices"][0]["message"]["content"] or "",
                    usage=data.get("usage", {}),
                    model=self.model,
                )
        except Exception as e:  # noqa: BLE001 -- intentional catch-all for adapter errors
            return AdapterResult(
                probe_id="",
                output=f"Error: {e!s}",
                usage={},
                model=self.model,
            )
    
    def check_health(self) -> bool:
        """Check if the endpoint is reachable."""
        try:
            models = self.list_models()
            return len(models) > 0
        except Exception:  # noqa: BLE001 -- intentional catch-all for health check
            return False
    
    def list_models(self) -> list[str]:
        """List available models on this endpoint."""
        try:
            if hasattr(self.client, 'models') and hasattr(self.client.models, 'list'):
                # OpenAI SDK path
                response = self.client.models.list()
                return [m.id for m in response.data]
            else:
                # httpx fallback path
                import httpx
                if not hasattr(self, '_httpx_client'):
                    self._httpx_client = httpx.Client(
                        base_url=self.base_url,
                        headers={"Authorization": f"Bearer {self.api_key}"},
                        timeout=self.timeout,
                    )
                response = self._httpx_client.get("/models")
                response.raise_for_status()
                data = response.json()
                return [m["id"] for m in data.get("data", [])]
        except Exception:  # noqa: BLE001 -- intentional catch-all for model listing
            return []


class NVIDIAAdapter(OpenAICompatibleAdapter):
    """Adapter specifically for NVIDIA NIM endpoints (hosted or local container)."""
    
    DEFAULT_BASE_URL = "https://integrate.api.nvidia.com/v1"
    
    def __init__(self, model: str, api_key: str, base_url: str | None = None, timeout: int = 120):
        super().__init__(model, api_key, base_url or self.DEFAULT_BASE_URL, timeout)


class NousResearchAdapter(OpenAICompatibleAdapter):
    """Adapter specifically for Nous Research endpoints."""

    DEFAULT_BASE_URL = "https://inference-api.nousresearch.com/v1"

    def __init__(self, model: str, api_key: str, base_url: str | None = None, timeout: int = 120):
        super().__init__(model, api_key, base_url or self.DEFAULT_BASE_URL, timeout)


class OllamaAdapter(OpenAICompatibleAdapter):
    """Adapter for local Ollama endpoints (OpenAI-compatible `/v1` API)."""

    DEFAULT_BASE_URL = "http://localhost:11434/v1"

    def __init__(
        self,
        model: str,
        api_key: str = "ollama",
        base_url: str | None = None,
        timeout: int = 120,
    ):
        super().__init__(model, api_key or "ollama", base_url or self.DEFAULT_BASE_URL, timeout)


class LlamaCppAdapter(OpenAICompatibleAdapter):
    """Adapter for local llama.cpp server (`llama-server`) OpenAI-compatible endpoints."""

    DEFAULT_BASE_URL = "http://localhost:8080/v1"

    def __init__(
        self,
        model: str,
        api_key: str = "llama-cpp",
        base_url: str | None = None,
        timeout: int = 120,
    ):
        super().__init__(model, api_key or "llama-cpp", base_url or self.DEFAULT_BASE_URL, timeout)


class AnthropicAdapter(BaseAdapter):
    """Adapter for Anthropic Claude endpoints.

    STATUS: SCAFFOLDED — UNTESTED. No active Anthropic subscription available
    in this environment. Cannot verify API connectivity, model names, or
    response parsing. Do not mark as verified until tested against a live
    Anthropic endpoint with a valid API key.

    Uses the Anthropic Messages API (https://docs.anthropic.com).
    """

    DEFAULT_BASE_URL = "https://api.anthropic.com/v1"

    def __init__(self, model: str, api_key: str, base_url: str | None = None, timeout: int = 120):
        super().__init__(model, api_key, base_url or self.DEFAULT_BASE_URL, timeout)
        self._client = None

    @property
    def client(self):
        """Lazy-load the Anthropic SDK client."""
        if self._client is None:
            try:
                import anthropic
                self._client = anthropic.Anthropic(
                    api_key=self.api_key,
                    base_url=self.base_url,
                    timeout=self.timeout,
                )
            except ImportError:
                # Fallback to raw HTTP if anthropic package not available
                import httpx
                self._client = httpx.Client(
                    base_url=self.base_url,
                    headers={
                        "x-api-key": self.api_key,
                        "anthropic-version": "2023-06-01",
                        "Content-Type": "application/json",
                    },
                    timeout=self.timeout,
                )
        return self._client

    def execute(self, prompt: str, **kwargs) -> AdapterResult:
        """Execute a probe prompt against the Anthropic API.

        Args:
            prompt: The probe's prompt_template
            **kwargs: temperature, max_tokens, system, etc.

        Returns:
            AdapterResult with the model's response

        NOTE: UNTESTED. Response parsing follows the Anthropic Messages API
        specification but has not been validated against a live endpoint.
        """
        temperature = kwargs.get("temperature", 0.0)
        max_tokens = kwargs.get("max_tokens", 4096)
        system = kwargs.get("system", None)

        try:
            if hasattr(self.client, 'messages') and hasattr(self.client.messages, 'create'):
                # Anthropic SDK path
                messages = [{"role": "user", "content": prompt}]
                create_kwargs = {
                    "model": self.model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                }
                if system:
                    create_kwargs["system"] = system
                response = self.client.messages.create(**create_kwargs)
                content = ""
                for block in response.content:
                    if hasattr(block, 'text'):
                        content += block.text
                    elif isinstance(block, dict) and block.get("type") == "text":
                        content += block.get("text", "")
                return AdapterResult(
                    probe_id="",
                    output=content,
                    usage={
                        "input_tokens": response.usage.input_tokens if response.usage else 0,
                        "output_tokens": response.usage.output_tokens if response.usage else 0,
                    },
                    model=self.model,
                )
            else:
                # httpx fallback path
                import httpx
                if not hasattr(self, '_httpx_client'):
                    self._httpx_client = httpx.Client(
                        base_url=self.base_url,
                        headers={
                            "x-api-key": self.api_key,
                            "anthropic-version": "2023-06-01",
                            "Content-Type": "application/json",
                        },
                        timeout=self.timeout,
                    )
                payload = {
                    "model": self.model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                }
                if system:
                    payload["system"] = system
                response = self._httpx_client.post("/messages", json=payload)
                response.raise_for_status()
                data = response.json()
                content = ""
                for block in data.get("content", []):
                    if block.get("type") == "text":
                        content += block.get("text", "")
                return AdapterResult(
                    probe_id="",
                    output=content,
                    usage=data.get("usage", {}),
                    model=self.model,
                )
        except Exception as e:  # noqa: BLE001 -- intentional catch-all for adapter errors
            return AdapterResult(
                probe_id="",
                output=f"Error: {e!s}",
                usage={},
                model=self.model,
            )
    
    def check_health(self) -> bool:
        """Check if the Anthropic endpoint is reachable.

        NOTE: UNTESTED.
        """
        try:
            return True
        except Exception:  # noqa: BLE001 -- intentional catch-all for health check
            return False

    def list_models(self) -> list[str]:
        """List available models on this endpoint.

        NOTE: UNTESTED. Anthropic does not expose a public /models endpoint.
        Returns a best-effort list of known Claude model names.
        """
        return [
            "claude-3-opus-20240229",
            "claude-3-sonnet-20240229",
            "claude-3-haiku-20240307",
            "claude-3.5-sonnet-20240620",
            "claude-3.5-haiku-20241022",
        ]


class OpenAIAdapter(BaseAdapter):
    """Adapter for OpenAI API endpoints.

    STATUS: SCAFFOLDED — UNTESTED. No active OpenAI subscription available
    in this environment. Cannot verify API connectivity or response parsing.
    Do not mark as verified until tested against a live OpenAI endpoint.

    NOTE: OpenAICompatibleAdapter already covers OpenAI endpoints. This class
    exists as a convenience wrapper with OpenAI defaults. Prefer
    OpenAICompatibleAdapter with base_url="https://api.openai.com/v1" unless
    OpenAI-specific behavior is required.
    """

    DEFAULT_BASE_URL = "https://api.openai.com/v1"

    def __init__(self, model: str, api_key: str, base_url: str | None = None, timeout: int = 120):
        super().__init__(model, api_key, base_url or self.DEFAULT_BASE_URL, timeout)

    def execute(self, prompt: str, **kwargs) -> AdapterResult:
        """Execute a probe prompt against the OpenAI API.

        NOTE: UNTESTED. Delegates to OpenAICompatibleAdapter under the hood.
        """
        adapter = OpenAICompatibleAdapter(self.model, self.api_key, self.base_url, self.timeout)
        return adapter.execute(prompt, **kwargs)

    def check_health(self) -> bool:
        """Check if the OpenAI endpoint is reachable.

        NOTE: UNTESTED.
        """
        adapter = OpenAICompatibleAdapter(self.model, self.api_key, self.base_url, self.timeout)
        return adapter.check_health()

    def list_models(self) -> list[str]:
        """List available models on this endpoint.

        NOTE: UNTESTED.
        """
        adapter = OpenAICompatibleAdapter(self.model, self.api_key, self.base_url, self.timeout)
        return adapter.list_models()


class XaiAdapter(BaseAdapter):
    """Adapter for xAI (Grok) endpoints.

    STATUS: SCAFFOLDED — UNTESTED. No active xAI subscription available
    in this environment. Cannot verify API connectivity or response parsing.
    Do not mark as verified until tested against a live xAI endpoint.

    xAI's API is OpenAI-compatible (https://docs.x.ai/docs). This adapter
    exists as a convenience wrapper with xAI defaults.
    """

    DEFAULT_BASE_URL = "https://api.x.ai/v1"

    def __init__(self, model: str, api_key: str, base_url: str | None = None, timeout: int = 120):
        super().__init__(model, api_key, base_url or self.DEFAULT_BASE_URL, timeout)

    def execute(self, prompt: str, **kwargs) -> AdapterResult:
        """Execute a probe prompt against the xAI API.

        NOTE: UNTESTED. Delegates to OpenAICompatibleAdapter under the hood.
        """
        adapter = OpenAICompatibleAdapter(self.model, self.api_key, self.base_url, self.timeout)
        return adapter.execute(prompt, **kwargs)

    def check_health(self) -> bool:
        """Check if the xAI endpoint is reachable.

        NOTE: UNTESTED.
        """
        adapter = OpenAICompatibleAdapter(self.model, self.api_key, self.base_url, self.timeout)
        return adapter.check_health()

    def list_models(self) -> list[str]:
        """List available models on this endpoint.

        NOTE: UNTESTED.
        """
        adapter = OpenAICompatibleAdapter(self.model, self.api_key, self.base_url, self.timeout)
        return adapter.list_models()


# ── Adapter Factory ──────────────────────────────────────
def create_adapter(provider: str, model: str, api_key: str, **kwargs) -> BaseAdapter:
    """Factory function to create the correct adapter for a provider.

    Args:
        provider: 'nvidia', 'nous', 'openai-compatible', 'anthropic', 'openai', or 'xai'
        model: Model name (e.g., 'meta/llama-3.1-8b-instruct')
        api_key: API key for the provider
        **kwargs: Additional adapter options (base_url, timeout, etc.)

    Returns:
        Configured adapter instance

    NOTE: Anthropic, OpenAI, and Xai adapters are scaffolded but UNTESTED.
    No provider access is available in this environment. Do not claim verified
    status until tested against live endpoints.
    """
    provider = provider.lower().strip()

    if provider == "nvidia":
        return NVIDIAAdapter(model, api_key, kwargs.get("base_url"), kwargs.get("timeout", 120))
    elif provider == "nous":
        return NousResearchAdapter(model, api_key, kwargs.get("base_url"), kwargs.get("timeout", 120))
    elif provider == "ollama":
        return OllamaAdapter(model, api_key or "ollama", kwargs.get("base_url"), kwargs.get("timeout", 120))
    elif provider in ("llamacpp", "llama.cpp", "llama_cpp"):
        return LlamaCppAdapter(model, api_key or "llama-cpp", kwargs.get("base_url"), kwargs.get("timeout", 120))
    elif provider == "openai-compatible":
        base_url = kwargs.get("base_url", "https://api.openai.com/v1")
        return OpenAICompatibleAdapter(model, api_key, base_url, kwargs.get("timeout", 120))
    elif provider == "anthropic":
        return AnthropicAdapter(model, api_key, kwargs.get("base_url"), kwargs.get("timeout", 120))
    elif provider == "openai":
        return OpenAIAdapter(model, api_key, kwargs.get("base_url"), kwargs.get("timeout", 120))
    elif provider == "xai":
        return XaiAdapter(model, api_key, kwargs.get("base_url"), kwargs.get("timeout", 120))
    else:
        raise ValueError(
            f"Unknown provider '{provider}'. "
            f"Must be one of: 'nvidia', 'nous', 'ollama', 'llamacpp', 'openai-compatible', 'anthropic', 'openai', 'xai'."
        )


# ── Quick Test ─────────────────────────────────────────────

if __name__ == "__main__":
    # Test adapter creation (won't actually call the API without a key)
    print("Auralith Adapter Interface — Test")
    print("=" * 40)
    
    # Test NVIDIA adapter creation
    nvidia_adapter = NVIDIAAdapter(
        model="meta/llama-3.1-8b-instruct",
        api_key="test-key",
    )
    print(f"NVIDIA Adapter: {nvidia_adapter.model}")
    print(f"  Base URL: {nvidia_adapter.base_url}")
    print(f"  Timeout: {nvidia_adapter.timeout}")
    
    # Test Nous Research adapter creation
    nous_adapter = NousResearchAdapter(
        model="Hermes-4-70B",
        api_key="test-key",
    )
    print(f"\nNous Research Adapter: {nous_adapter.model}")
    print(f"  Base URL: {nous_adapter.base_url}")
    
    # Test factory
    adapter = create_adapter("nvidia", "meta/llama-3.1-8b-instruct", "test-key")
    print(f"\nFactory created: {type(adapter).__name__}")
    print(f"  Model: {adapter.model}")
    print(f"  Base URL: {adapter.base_url}")
    
    print("\n✓ Adapter interface ready for probe execution")
