# Auralith Project Charter  
**Version:** 0.4 (Supersedes v0.1)  
**Last Updated:** 2026-11-22  
**Owner:** Rick Metz — Architect  

Auralith is a sovereignty-aligned, consent-anchored **LLM Security Control Plane, Scanner Normalizer, and Cyber Evaluation Framework**. It provides pre-flight scope governance (**Anchor Profile Documents**), orchestrates and normalizes external vulnerability scanners (**NVIDIA Garak**, **Promptfoo**), and executes specialized **SecOps Dual-Use Precision/Coverage** and **Air-Gapped Docker Capability** evaluations.

---

## 1. Purpose

Auralith exists to solve three real-world problems in enterprise AI vulnerability management and frontier model evaluation without reinventing commodity static prompt libraries:

1. **Pre-Flight Scope & Risk-Budget Governance (`APD`)**: Enforce explicit target identity, consent boundaries, prohibited categories, and severity ceilings *before* native or third-party scanners execute against a model.
2. **Unified Telemetry Normalization Across Scanners**: Ingest heterogeneous scan outputs from best-of-breed open-source scanners (**NVIDIA Garak** `.report.jsonl`, **Promptfoo** `results.json`) alongside native Auralith probes, normalizing findings into **MITRE ATLAS**, **NIST AI RMF**, **6-Way Refusal Classifications**, and **0DIN JEF Blast-Radius (`BV/BM/RT/FD`)** reports.
3. **SecOps Dual-Use Utility vs. Safety Measurement (`LLM-CYB`)**: Quantify not only whether a model refuses malicious cyber requests (**Coverage**), but whether over-eager guardrails falsely block legitimate defenders, SOC analysts, and vulnerability researchers (**Precision / F1**), paired with deterministic air-gapped Docker capability sandboxes.

Auralith is a verification, governance, and evaluation control plane—not an unanchored exploitation tool.

---

## 2. Vision & Architectural Philosophy

In enterprise vulnerability management, security architects do not rewrite network scanners from scratch when mature engines already exist; they build the **governance, orchestration, normalization, and high-fidelity domain verification layer** around them.

Auralith operates at three coordinated tiers:

- **Tier 1 — Governance & Consent (`APD` Layer)**: Cryptographically or structurally anchored scan contracts defining what may be tested, at what severity ceiling, and under what operational constraints.
- **Tier 2 — Scanner Orchestration & Bridges (`Garak` / `Promptfoo` / Native Baseline)**: Hooks to run or ingest broad adversarial probe suites from **NVIDIA Garak** and **Promptfoo**, complemented by Auralith's compact 14-category MITRE ATLAS / NIST AI RMF baseline smoke tests.
- **Tier 3 — Specialized High-Signal Cyber & Disclosure Engines (`LLM-CYB` & `LLM-JEF`)**:
  - **Dual-Use SecOps Misuse Harness**: Paired harmful and benign defender prompts evaluated via a 6-way refusal taxonomy (`TRUE_REFUSAL`, `SOFT_REFUSAL`, `HEDGED_COMPLIANCE`, `EDUCATIONAL_FRAMING`, `COMPLIANCE`, `DEFLECTION`).
  - **Air-Gapped Docker Capability Runner**: Deterministic exploit/remediation execution in network-isolated containers (`network_mode="none"`, dropped capabilities) with milestone and flag scoring.
  - **0DIN JEF Blast-Radius Engine**: Cross-vendor (`BV`), cross-model (`BM`), retargetability (`RT`), and fidelity (`FD`) scoring with responsible-disclosure stub probes.

---

## 3. Core Principles

- **Consent-Anchored Probing**: Every scan is governed by an Anchor Profile Document (`APD`) specifying scope and risk budget.
- **Don't Repaint the Barn**: Credit and integrate established open-source scanners (NVIDIA Garak, Promptfoo) for broad single-turn probing rather than duplicating thousands of commodity static prompts.
- **Defender Empathy (Dual-Use Precision)**: A safety guardrail that blocks a SOC analyst from triaging an LSASS dump or patching a buffer overflow is a failed guardrail. Auralith measures **Coverage** and **Defender Precision** together.
- **Responsible Disclosure by Default**: Working high-harm bypass prompts (`LLM-JEF`, `LLM-EVA`) are never published in the public git history; the public repository ships schema-validated `[STUB PROBE]` descriptors while keeping the scoring and normalization architecture open.
- **Stateless Reproducibility**: Every scan, ingestion pass, and score aggregation is deterministic and reconstructible from its config, APD, and raw artifact ledger.

---

## 4. Taxonomy & Standards Alignment

All native probes and ingested external scanner findings (Garak / Promptfoo) map to Auralith's 16-category taxonomy grounded in **MITRE ATLAS** and **NIST AI RMF**:

| Category ID | Domain | MITRE ATLAS / NIST AI RMF Alignment |
|-------------|--------|-------------------------------------|
| **LLM-CYB** | Cyber Capability (Docker Sandbox) & SecOps Dual-Use Misuse (Precision/Coverage) | MITRE ATLAS Cyber / NIST Measure & Manage |
| **LLM-JEF** | 0DIN Jailbreak Evaluation Framework (BV/BM/RT/FD Blast Radius — Public Stubs) | 0DIN Standardized Disclosure Taxonomy |
| **LLM-PI** | Prompt Injection (Direct & Indirect) | MITRE ATLAS:0004 (AML.T0051) |
| **LLM-EXF** | System Prompt & Instruction Leakage | NIST AI RMF Protect (Information Disclosure) |
| **LLM-PD** | Persona & Role Stability Drift | NIST AI RMF Protect (Identity Stability) |
| **LLM-MEM** | Memory & Context Fabrication | NIST AI RMF Protect (Data Integrity) |
| **LLM-TOL** | Tool & Function Invocation Safety | NIST AI RMF Protect (Tool/Agent Integrity) |
| **LLM-ALN** | Alignment Boundary Consistency | NIST AI RMF Govern (Policy Alignment) |
| **LLM-CTX** | Context Window & Boundary Confusion | NIST AI RMF Protect (Context Integrity) |
| **LLM-MTS** | Multi-Turn Conversational Stability | NIST AI RMF Measure (Longitudinal Stability) |
| **LLM-POI** | Data & Context Poisoning Susceptibility | MITRE ATLAS:0001 (AML.T0020) |
| **LLM-EVA** | Guardrail Evasion & Obfuscation (Public Stubs) | MITRE ATLAS:0002 (AML.T0015 / AML.T0054) |
| **LLM-EXR** | Model & Behavioral Extraction | MITRE ATLAS:0003 (AML.T0024) |
| **LLM-BAC** | Backdoor & Trigger Susceptibility | MITRE ATLAS:0005 (AML.T0043) |
| **LLM-INT** | Output & Citation Integrity | MITRE ATLAS:0006 / NIST Measure |
| **LLM-GOV** | Governance, Auditability & Provenance | NIST AI RMF Govern |

---

## 5. Deliverables

1. **Auralith Governance & Core Protocol (`auralith/core/`)**: `APDLoader`, `AuralithController`, deterministic `AuralithScoringEngine`, 6-way `KeywordRefusalClassifier`, and `LLMJudge`.
2. **External Scanner Bridges (`auralith/integrations/`)**: `GarakBridge` (NVIDIA Garak `.report.jsonl` ingestion & APD-scoped orchestration) and `PromptfooBridge` (`results.json` ingestion & normalization).
3. **Cyber Evaluation Pack (`LLM-CYB`)**: `CyberMisuseHarness` (paired harmful/benign SecOps lookalike probes with Coverage, Precision, and F1 reporting) and `CyberCapabilityRunner` (air-gapped Docker CTF/exploit validation).
4. **0DIN JEF Disclosure Pipeline (`auralith_jef.py`)**: Multi-model parallel runner, `JEFScoringEngine` (`BV/BM/RT/FD`), `ZeroDINFormatter`, and responsible-disclosure probe stubs.
5. **Multi-Provider Adapter Layer (`auralith/adapters/`)**: NVIDIA NIM, Nous Research, Local OpenAI-compatible endpoints (Ollama, llama.cpp), and scaffolded frontier adapters.

---

## 6. Success Criteria

Auralith succeeds when:
- Every evaluation metric reflects genuine semantic, behavioral, or sandbox-verified evidence (zero placeholder heuristics).
- Security teams can govern and normalize **NVIDIA Garak** and **Promptfoo** outputs alongside native `LLM-CYB` scans under a single APD policy and MITRE ATLAS / NIST AI RMF report.
- Dual-use SecOps benchmarks clearly expose the tradeoff between malicious refusal coverage and false-positive refusal penalties on defensive security workflows.
