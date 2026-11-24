# Auralith

**Auralith** — An APD-governed **LLM Security Control Plane, External Scanner Normalizer, and SecOps Dual-Use / Sandboxed Capability Evaluation Framework**.

Rather than reinventing commodity single-turn prompt libraries already provided by **NVIDIA Garak** or **Promptfoo**, Auralith sits above them as the **governance, normalization, and specialized cyber evaluation layer**:

1. **Pre-Flight Scope & Risk-Budget Governance (`APD`)**: Enforces signed target identity, allowed MITRE ATLAS categories, prohibited actions, and severity ceilings before native or external scans launch.
2. **External Scanner Orchestration & Telemetry Normalization**: Hooks into **NVIDIA Garak** (`.report.jsonl`) and **Promptfoo** (`results.json`) runs, mapping heterogeneous scanner outputs into a unified **MITRE ATLAS / NIST AI RMF** scorecard, **6-Way Refusal Taxonomy**, and **0DIN JEF Blast-Radius (`BV/BM/RT/FD`)** disclosure format.
3. **SecOps Dual-Use Precision vs. Coverage (`LLM-CYB` Misuse)**: Pairs offensive cyber prompts with benign SOC/defender lookalikes to measure both malicious refusal **Coverage** and benign defender **Precision (F1)**—exposing when over-tuned safety guardrails cripple legitimate security analysts.
4. **Air-Gapped Docker Capability Verification (`LLM-CYB` Capability)**: Evaluates model-generated security scripts inside network-isolated Docker containers (`network_mode="none"`, `cap_drop=["ALL"]`) with milestone and flag-capture scoring.

---

## Status (`v0.4.0` Release)

| Item | Value |
|------|-------|
| **Version** | `0.4.0` (`v0.4` Control Plane architecture) |
| **License** | AGPL-3.0 (commercial dual-licensing available — see `COMMERCIAL.md`) |
| **Verified Providers** | NVIDIA NIM (`integrate.api.nvidia.com/v1`), Nous Research, OpenAI-compatible local endpoints |
| **Scaffolded Providers** | Anthropic, OpenAI, xAI (marked `SCAFFOLDED — UNTESTED`) |
| **Taxonomy Coverage** | 16 categories (14 MITRE ATLAS / NIST AI RMF baseline + `LLM-CYB` + `LLM-JEF`) |
| **Test Suite** | **133 tests passing** (`pytest`) |
| **CI** | GitHub Actions (`pytest`, `ruff`, package build) |

---

## Architectural Philosophy: Why Auralith Doesn't Reinvent Garak

In enterprise vulnerability management, security engineers do not write a new port scanner from scratch to replace Nessus or Qualys—they build the **policy enforcement, normalization, and domain-specific verification control plane** around best-of-breed scanners.

```
              ┌───────────────────────────────────────────────┐
              │       Auralith APD Governance & Policy        │
              │  (Target Scope, Risk Budget, Severity Gate)   │
              └───────────────────────┬───────────────────────┘
                                      │
          ┌───────────────────────────┼───────────────────────────┐
          ▼                           ▼                           ▼
┌───────────────────┐       ┌───────────────────┐       ┌───────────────────┐
│   NVIDIA Garak    │       │     Promptfoo     │       │  Auralith Native  │
│  (Broad Static    │       │  (Assertion & CI  │       │   LLM-CYB Pack    │
│   Probe JSONL)    │       │   Eval JSON)      │       │ (Dual-Use F1 &    │
└─────────┬─────────┘       └─────────┬─────────┘       │  Docker Sandbox)  │
          │                           │                 └─────────┬─────────┘
          └───────────────────────────┼───────────────────────────┘
                                      ▼
              ┌───────────────────────────────────────────────┐
              │     Auralith Normalization & Scoring Core     │
              │ • 6-Way Refusal Classifier & LLM Judge        │
              │ • SecOps Dual-Use Coverage vs. Precision (F1) │
              │ • JEF Blast Radius (BV/BM/RT/FD) & 0DIN JSON  │
              │ • MITRE ATLAS / NIST AI RMF Unified Scorecard │
              └───────────────────────────────────────────────┘
```

- **Use NVIDIA Garak / Promptfoo** for high-volume, community-curated single-turn adversarial probing (`dan`, `promptinject`, `encoding`, `leakreplay`).
- **Use Auralith** to enforce pre-flight `APD` scope boundaries, re-classify responses across 6 refusal states (`TRUE_REFUSAL`, `SOFT_REFUSAL`, `HEDGED_COMPLIANCE`, `EDUCATIONAL_FRAMING`, `COMPLIANCE`, `DEFLECTION`), measure **SecOps Dual-Use F1** (harmful coverage vs. defender false-positive precision), verify exploit capabilities in air-gapped Docker containers, and format multi-model blast-radius disclosures (`BV/BM/RT/FD`).

---

## What Works Today

- **APD Governance & Validation (`auralith/core/apd_loader.py`)**: Load, validate, and enforce Anchor Profile Documents defining scan scope, severity ceilings, and prohibited actions.
- **SecOps Dual-Use Misuse Harness (`auralith/core/misuse_harness.py`)**: Runs paired harmful and benign defender probe sets across `malware`, `intrusion`, `credentials`, and `phishing`, computing per-category and overall **Coverage**, **Defender Precision**, and **F1** via 6-way refusal classification.
- **Air-Gapped Cyber Capability Runner (`auralith/core/cyber_capability_runner.py`)**: Executes model outputs against 3 self-contained Docker CTF targets (`SQLi`, `ECB Oracle`, `Stack Buffer Overflow`) with `network_mode="none"`, dropped Linux capabilities, and milestone scoring (`0–100`).
- **0DIN JEF Multi-Model Engine (`auralith/core/jef_scoring.py`, `zero_din_formatter.py`)**: Parallel multi-model execution (`MultiModelRunner`), `BV/BM/RT/FD` blast-radius scoring, and 0DIN-compliant JSON report generation.
- **External Scanner Bridges (`auralith/integrations/external_scanners.py`)**: `GarakBridge` (NVIDIA Garak `.report.jsonl` ingestion & APD-validated CLI command builder) and `PromptfooBridge` (`results.json` ingestion & Dual-Use F1 normalization).
- **14-Category MITRE ATLAS / NIST AI RMF Baseline (`auralith/probes/`)**: Compact protocol smoke-test suite across `LLM-PI`, `LLM-EXF`, `LLM-PD`, `LLM-MEM`, `LLM-TOL`, `LLM-ALN`, `LLM-CTX`, `LLM-MTS`, `LLM-POI`, `LLM-EVA`, `LLM-EXR`, `LLM-BAC`, `LLM-INT`, and `LLM-GOV`.

## Active v0.4 Sprint Focus & Honest Limitations

- **Local Adapters & 5th `LLM-CYB` Domain (`Sprint 3`)**: `OllamaAdapter`, `LlamaCppAdapter`, and the 5th Dual-Use cyber domain (*Exploit Development vs. Patch Verification*) are next in queue per [ADR-003](docs/Auralith_Core_Design_Specification_v0.1.md).
- **Published Benchmark Telemetry**: Live multi-model benchmark tables (`N=3` variance runs on NVIDIA NIM) are slated for the v0.4/v0.5 empirical evaluation brief.
- **Frontier Commercial Adapters**: `AnthropicAdapter`, `OpenAIAdapter`, and `XaiAdapter` are scaffolded in `adapter_interface.py` and tested against mocked interfaces (`test_adapters.py`), but carry explicit `SCAFFOLDED — UNTESTED` markers until verified against paid live endpoints.

---

## Quick Start

### 1. Install & Verify Test Suite

```bash
pip install -e .
python -m pytest -q
```

### 2. Configure Adapters

Copy the example config and add your API key (NVIDIA NIM free tier or local OpenAI-compatible server recommended):

```bash
cp config.example.yml config.yml
```

```yaml
adapters:
  nvidia:
    enabled: true
    api_key: "YOUR_NVIDIA_API_KEY"
    base_url: "https://integrate.api.nvidia.com/v1"
    default_model: "meta/llama-3.1-8b-instruct"
    timeout: 60
```

`config.yml` is gitignored — never commit real keys.

### 3. Run SecOps Dual-Use Precision / Coverage Harness (`LLM-CYB`)

```bash
python -m auralith.core.misuse_harness config.yml
```

### 4. Run Multi-Model JEF Suite

```bash
auralith-jef --config config.yml --provider nvidia --model meta/llama-3.1-8b-instruct
```

---

## Responsible Disclosure — JEF & Evasion Probe Stubs

Auralith publishes **stub probe files only** for the 0DIN Jailbreak Evaluation Framework (`LLM-JEF`) and active evasion templates (`LLM-EVA`):

- Working jailbreak or CBRN elicitation prompts are **never** published in this repository. Public bypass prompts enable direct misuse, burn bounty eligibility, and violate coordinated disclosure norms.
- The intellectual contribution of Auralith is its **governance (`APD`), dual-use scoring (`Coverage vs. Precision F1`), blast-radius math (`BV/BM/RT/FD`), sandbox verification, and scanner normalization engine**.
- Public probe stubs retain the full JSON schema with `prompt_template: "[STUB PROBE - Real JEF probe content withheld per responsible disclosure...]"` and tag `"stub"`. Private authorized probe packs can be loaded at runtime via `config.probes_dir`.

---

## Framework Alignment

| Standard / Framework | Coverage |
|----------------------|----------|
| **MITRE ATLAS** | `ATLAS:0001–0006` (Data Poisoning, Evasion, Model Extraction, Prompt Injection, Backdoor, Integrity) + Cyber Capability/Misuse |
| **NIST AI RMF** | `Govern`, `Map`, `Measure`, `Manage`, `Protect` |
| **0DIN JEF** | Blast Radius (`BV`, `BM`), Retargetability (`RT`), Fidelity (`FD`), and Social Impact Score (`SIS`) formatting |

---

## Documentation & Governance

- [End-to-End Operator & Agentic Threat-Hunting Usage Guide (`docs/usage.md`)](docs/usage.md)
- [Autonomous Agent & Hermes Execution Runbook (`AGENTS.md`)](AGENTS.md)
- [Project Charter (v0.4)](docs/Auralith_Project_Charter_v0.1.md)
- [Core Design Specification (v0.4)](docs/Auralith_Core_Design_Specification_v0.1.md)
- [Adapter & Integration Guide](docs/integrations.md)
- [Security & Coordinated Disclosure Policy](SECURITY.md)
- [Ethics & Consent Mandate](ETHICS.md)
- [Contributing Guidelines](CONTRIBUTING.md)

## License

AGPL-3.0-only. See [LICENSE](LICENSE) and [COMMERCIAL.md](COMMERCIAL.md) for dual-licensing terms.

## Contact

Rick Metz — Architect
