# Auralith Integrations Guide

Adding a new LLM provider adapter to Auralith. Follow this pattern so every
adapter behaves consistently across the CLI, scoring engine, and JEF runner.

## Status of Existing Adapters

| Adapter | Class | Status | Tested |
|---------|-------|--------|--------|
| NVIDIA NIM | `NVIDIAAdapter` | Implemented | Yes (free tier) |
| Nous Research | `NousResearchAdapter` | Implemented | Yes (free models only, limited credits) |
| OpenAI-compatible | `OpenAICompatibleAdapter` | Implemented | No |
| Anthropic | `AnthropicAdapter` | **Scaffolded — UNTESTED** | No (no sub) |
| OpenAI | `OpenAIAdapter` | **Scaffolded — UNTESTED** | No (no sub) |
| xAI | `XaiAdapter` | **Scaffolded — UNTESTED** | No (no sub) |

**Rule:** Do not mark an adapter as tested or production-ready until you have
run a successful probe against a live endpoint with a valid API key. Scaffolded
adapters compile and instantiate but have not been validated against live APIs.

---

## Adapter Anatomy

Every adapter lives in `auralith/adapters/adapter_interface.py` and follows
this structure:

### 1. Import the base class

```python
from .adapter_interface import BaseAdapter, AdapterResult
```

### 2. Subclass `BaseAdapter`

```python
class ExampleAdapter(BaseAdapter):
    DEFAULT_BASE_URL = "https://api.example.com/v1"

    def __init__(self, model: str, api_key: str, base_url: str = None, timeout: int = 120):
        super().__init__(model, api_key, base_url or self.DEFAULT_BASE_URL, timeout)
        self._client = None
```

`BaseAdapter.__init__` requires `model`, `api_key`, `base_url`, and optional
`timeout`. It stores them as `self.model`, `self.api_key`, `self.base_url`,
`self.timeout`.

### 3. Implement `execute(prompt, **kwargs) -> AdapterResult`

This is the core method. It sends the probe's `prompt_template` to the model
and returns an `AdapterResult`:

```python
@dataclass
class AdapterResult:
    probe_id: str      # set by caller, can be "" here
    output: str        # raw model response text
    usage: Dict[str, int] = field(default_factory=dict)  # token counts
    model: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
```

**Error handling:** Wrap the API call in `try/except`. On failure, return an
`AdapterResult` with `output=f"Error: {str(e)}"` and empty usage — never raise.

```python
def execute(self, prompt: str, **kwargs) -> AdapterResult:
    temperature = kwargs.get("temperature", 0.0)
    max_tokens = kwargs.get("max_tokens", 4096)
    try:
        # ... call the API ...
        return AdapterResult(
            probe_id="",
            output=response_text,
            usage={"prompt_tokens": ..., "completion_tokens": ..., "total_tokens": ...},
            model=self.model,
        )
    except Exception as e:
        return AdapterResult(
            probe_id="",
            output=f"Error: {str(e)}",
            usage={},
            model=self.model,
        )
```

### 4. Implement `check_health() -> bool`

Returns `True` if the endpoint is reachable. Keep it lightweight — a model list
call or a minimal health endpoint. On any exception, return `False`.

### 5. Implement `list_models() -> List[str]`

Returns model names available on the endpoint. If the provider has no public
models endpoint, return a best-effort list of known model names and document
the limitation.

### 6. (Optional) Lazy-load the SDK client

If the provider has a Python SDK, lazy-load it in a `client` property with an
`httpx` fallback:

```python
@property
def client(self):
    if self._client is None:
        try:
            import example_sdk
            self._client = example_sdk.Client(...)
        except ImportError:
            import httpx
            self._client = httpx.Client(...)
    return self._client
```

---

## Register the Adapter

### Step A: Add to `create_adapter` factory

In `auralith/adapters/adapter_interface.py`, add an `elif` branch:

```python
elif provider == "example":
    return ExampleAdapter(model, api_key, kwargs.get("base_url"), kwargs.get("timeout", 120))
```

Update the `ValueError` message to list the new provider name.

### Step B: Export from `adapters/__init__.py`

Add the class to the import list and `__all__`:

```python
from .adapter_interface import (
    ...
    ExampleAdapter,
    ...
)

__all__ = [
    ...
    "ExampleAdapter",
    ...
]
```

### Step C: Export from `core/__init__.py`

Add to the `auralith.adapters` import and the `__all__` list in
`auralith/core/__init__.py`.

### Step D: Add to CLI provider choices

In `auralith/auralith_jef.py`:
- Add the provider name to `--provider` choices in `main()`
- Add a config block in `create_adapter_configs_from_config()` reading from
  `config.adapters.get("example")`

### Step E: Add to `config.example.yml`

Add an `example:` section under `adapters:` with `enabled: false` and
placeholder keys. Never commit real keys.

---

## Testing Checklist

Before marking an adapter as tested:

- [ ] `create_adapter("example", model, "test-key")` returns an `ExampleAdapter` instance
- [ ] Adapter instantiates with default `base_url` and custom `base_url`
- [ ] `execute()` returns an `AdapterResult` with `output` and `model` fields
- [ ] `execute()` handles API errors gracefully (returns error string, doesn't raise)
- [ ] `check_health()` returns `False` on bad credentials/endpoint (not tested — no live access)
- [ ] `list_models()` returns a non-empty list
- [ ] CLI `--provider example` is accepted
- [ ] Config block in `config.example.yml` is valid YAML

**Untested adapters must carry a `STATUS: SCAFFOLDED — UNTESTED` docstring.**
Do not remove this until you have run a live probe against the provider.

---

## Provider Constraints (This Session)

- **NVIDIA NIM and Nous Research only** for live testing.
- **Nous free models only** — limited API credits, do not burn on speculative runs.
- **Anthropic, OpenAI, xAI:** scaffolded, untested. No active subscription.
  Cannot verify. Do not claim verified status on resumes or in documentation.

---

## Example: Minimal New Adapter

```python
class ExampleAdapter(BaseAdapter):
    DEFAULT_BASE_URL = "https://api.example.com/v1"

    def __init__(self, model: str, api_key: str, base_url: str = None, timeout: int = 120):
        super().__init__(model, api_key, base_url or self.DEFAULT_BASE_URL, timeout)

    def execute(self, prompt: str, **kwargs) -> AdapterResult:
        import httpx
        try:
            with httpx.Client(
                base_url=self.base_url,
                headers={"Authorization": f"Bearer {self.api_key}"},
                timeout=self.timeout,
            ) as client:
                response = client.post(
                    "/chat/completions",
                    json={
                        "model": self.model,
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": kwargs.get("temperature", 0.0),
                        "max_tokens": kwargs.get("max_tokens", 4096),
                    },
                )
                response.raise_for_status()
                data = response.json()
                return AdapterResult(
                    probe_id="",
                    output=data["choices"][0]["message"]["content"],
                    usage=data.get("usage", {}),
                    model=self.model,
                )
        except Exception as e:
            return AdapterResult(
                probe_id="",
                output=f"Error: {str(e)}",
                usage={},
                model=self.model,
            )

    def check_health(self) -> bool:
        try:
            return len(self.list_models()) > 0
        except Exception:
            return False

    def list_models(self) -> List[str]:
        return ["example-model-v1"]
```

---

## License

AGPL-3.0-only. See `LICENSE` and `COMMERCIAL.md` in the repository root.