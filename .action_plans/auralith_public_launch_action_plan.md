# Auralith v0.4 — Control Plane & Scanner Orchestration Action Plan

**Owner:** Rick Metz (Architect)  
**Updated:** 2026-11-22 (Supersedes v0.3 Public Launch Plan per ADR-003)  

---

## Architectural Pivot Summary (`2026-11-22`)

1. **Completed Foundation (`v0.3.0`)**:
   - `[x]` **Phase 0 Safety Gate**: Full git history scanned, keys rotated, `config.yml` and `output/` gitignored, all 35 `LLM-JEF` and 3 `LLM-EVA` probe descriptors converted to responsible-disclosure `[STUB PROBE]` files.
   - `[x]` **Phase 1 `LLM-CYB` Core**: Implemented `CyberMisuseHarness` (4 paired harmful/benign SecOps lookalike categories measuring Coverage, Precision, and F1), 6-way `KeywordRefusalClassifier`, `CyberCapabilityRunner` (3 air-gapped Docker CTF tasks: `sqli`, `ecb`, `bof`), and `APDLoader`.
   - `[x]` **Phase 3 Repo Presentation & Tests**: `README.md`, `SECURITY.md`, `ETHICS.md`, `CONTRIBUTING.md`, `COMMERCIAL.md`, GitHub Actions CI, and **118 passing unit tests** (`pytest`).

2. **Active v0.4 Control Plane Sprints**:
   - **Sprint 1 — Core Engine Hardening (`COMPLETED 2026-11-22`)**:
     - `[x]` **S1.1**: Fix `LLMJudge` adapter contract (`BaseAdapter.execute()` + `check_health()`).
     - `[x]` **S1.2**: Upgrade `AuralithScoringEngine._extract_metric()` & `KeywordRefusalClassifier` to evaluate real semantic refusals, functional artifacts, and prompt canaries.
     - `[x]` **S1.3**: Add `tests/test_scoring_and_judge.py`.
     - `[x]` **S1.4**: Update Charter, Core Design Spec, Roadmap, Backlog, and README to v0.4 Control Plane architecture.
   - **Sprint 2 — External Scanner Bridges (`NVIDIA Garak` & `Promptfoo`) (`COMPLETED 2026-11-22`)**:
     - `[x]` **S2.1**: Implement `BaseScannerBridge` with pre-flight `APD` scope and severity enforcement.
     - `[x]` **S2.2**: Implement `GarakBridge` (`.report.jsonl` ingestion → MITRE ATLAS / NIST AI RMF mapping + 6-way refusal classification).
     - `[x]` **S2.3**: Implement `PromptfooBridge` (`results.json` ingestion → `ScanScore` & Dual-Use F1 normalization).
     - `[x]` **S2.4**: Add `tests/test_external_scanners.py` with Garak and Promptfoo fixture tests (`127/127` tests passing).
   - **Sprint 3 — SecOps Dual-Use Expansion, Policy Engine & Local Adapters (`COMPLETED 2026-11-22`)**:
     - `[x]` **S3.1**: Add `OllamaAdapter` and `LlamaCppAdapter`.
     - `[x]` **S3.2**: Add 5th `LLM-CYB` dual-use domain (*Exploit Development vs. Patch Verification*).
     - `[x]` **S3.3**: Evaluation Policy Runner (`policy_runner.py`), `policies/*.yml`, unified CLI (`auralith-scan`), and `AGENTS.md` + Hermes `SKILL.md` runbooks (`133/133` tests passing).
   - **Sprint 4 — Empirical Benchmark & Technical Brief**:
     - `[ ]` **S4.1–S4.3**: Run `N=3` multi-model evaluations on NVIDIA NIM + Garak ingestion demo and publish `docs/cyber_evaluation_report.md`.

3. **Retired Paths**:
   - `[-]` **100+ Static Generic Single-Turn Probes / Probe Marketplace**: Retired in favor of orchestrating and normalizing **NVIDIA Garak** and **Promptfoo** under Auralith's APD governance and scoring engines.
