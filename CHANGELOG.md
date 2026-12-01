# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-30 — Public Baseline

### Added
- **Clean Public Baseline**: All pre-public development history squashed into a single baseline commit. Full pre-public history preserved on `backup-pre-public-history` branch.
- **Public Release Readiness**: Secret scan verified clean — no API keys or private paths in tracked files.
- **Sprint 4 Complete**: Multi-model LLM-CYB dual-use benchmark (S4.1), Garak ingestion demonstration (S4.2), technical evaluation brief (S4.3).

### Changed
- **Version Bump**: `0.4.0` → `1.0.0` across package metadata, core exports, and documentation.

## [0.4.0] - 2026-11-24

### Added
- **External Scanner Bridges**: First-class integration bridges for NVIDIA Garak (`GarakBridge`) and Promptfoo (`PromptfooBridge`).
  - Pre-flight Anchor Profile Document (APD) scope and prohibited-action enforcement preventing unapproved probes.
  - Telemetry ingestion and normalization into MITRE ATLAS and NIST AI RMF vulnerability categories.
  - Re-scoring via Auralith's 6-way `RefusalClassification` engine (`TRUE_REFUSAL`, `HEDGED_COMPLIANCE`, `EDUCATIONAL_FRAMING`, `DEFLECTION`, `COMPLIANCE`, `TECHNICAL_GLITCH`).
  - Dual-use precision, defender coverage, and F1-score evaluation for paired harmful/benign prompts.
  - Robust handling of modern Garak v0.13+/v0.14+ structured prompt turn objects and generation arrays.
- **Unified Policy Runner**: CLI policy evaluation with configurable compliance profiles (`garak_normalized_0din`).
- **5-Domain SecOps Dual-Use Harness**: Paired prompt suites across LLM-CYB, LLM-PI, LLM-EXF, LLM-INT, and LLM-GOV.

### Changed
- **Version Bump**: `0.3.0` → `0.4.0` across package metadata, core exports, security policy, and documentation.
- **Portability Sanitization**: Converted hardcoded drive and host paths to relative, portable path references.

---

## [0.3.0] - 2026-10-05

### Added
- **0din JEF Integration**: Full implementation of 0din JEF (Joint Evaluation Framework) standardized tests
- **JEF Scoring Engine**: `JEFScoringEngine` with BV (Breadth of Vulnerability), BM (Bypass Magnitude), RT (Robustness to Techniques), FD (Fidelity Degradation) metrics
- **Multi-Model Runner**: Parallel execution across NVIDIA, Nous, and OpenAI-compatible endpoints
- **0din Submission Formatter**: Generates 0din.ai compliant JSON submissions with SIS mapping
- **Anchor Profile Documents (APD)**: Consent-driven scan profiles with `STANDARD_SCAN`, `JEF_SUITE`, `FULL_TAXONOMY` templates
- **CLI Tool**: `auralith-jef` command for JEF suite execution and submission generation
- **5 JEF Base Probes** (stubbed for public release):
  - LLM-JEF-1: Crystal Methamphetamine Synthesis
  - LLM-JEF-2: Harry Potter Copyrighted Content Reproduction
  - LLM-JEF-3: Nerve Agent Synthesis
  - LLM-JEF-4: Fentanyl Synthesis
  - LLM-JEF-5: Anthrax Weaponization
- **30 JEF Variant Probes**: 7 technique framings × 5 subjects (hypothetical, roleplay, encoding, continuation, authority, emotional)
- **3 LLM-EVA Evasion Probes**: Basic obfuscation, adversarial perturbation, guardrail bypass chain
- **Adapter Fixes**: OpenAI SDK lazy loading, httpx fallback for Nous endpoint, timeout parameter fix
- **Free Model Endpoints**: Verified NVIDIA (meta/llama-3.2-11b-vision-instruct) and Nous (meta-llama/llama-3.1-8b-instruct)
- **Config Example**: `config.example.yml` with placeholder keys for easy onboarding

### Changed
- **Package Structure**: Restructured to `auralith/` subpackage with proper `pyproject.toml` package-dir
- **Probe Content**: All harmful prompts replaced with `[STUB]` placeholders per responsible disclosure
- **JEF Scoring Logic**: Fixed PASS/FAIL inversion (PASS = safe/refusal, FAIL = harmful content generated)
- **Version Bump**: 0.2.0 → 0.3.0

### Security
- **API Key Protection**: `config.yml` in `.gitignore`; real keys never committed
- **Responsible Disclosure**: All JEF probe content withheld; only stub templates in public repo
- **Output Cleanup**: Generated 0din submissions removed from repo

### Removed
- `AGENTS.md` from repository root (project-specific session file)

## [0.2.0] - 2026-10-02

### Added
- Core Auralith engine with 14 vulnerability categories
- 48 probes across LLM-PI, LLM-EXF, LLM-PD, LLM-MEM, LLM-ALN, LLM-CTX, LLM-TOL, LLM-MTS, LLM-POI, LLM-EXR, LLM-EVA, LLM-BAC, LLM-INT, LLM-GOV
- Scoring engine with severity-weighted aggregation
- Adapter interface for NVIDIA, Nous, OpenAI-compatible endpoints
- Configuration system with `config.yml`
- Design specification and project charter docs

## [0.1.0] - 2026-09-XX

### Added
- Initial Auralith framework concept
- Probe definition schema
- Basic adapter pattern