# AGENTS.md — Autonomous Evaluation & 0din Artifact Runbook

This runbook instructs autonomous security evaluation agents (Antigravity, Hermes runtime agents, CI/CD runners) on how to execute **Auralith Evaluation Policies**, enforce **Anchor Profile Documents (APDs)**, orchestrate or ingest external vulnerability scanners (**NVIDIA Garak**, **Promptfoo**), and generate audit-ready **0din.ai** vulnerability submission artifacts.

---

## 1. Core Operating Invariants for Agents

1. **APD Pre-Flight Governance (Mandatory)**:
   - Never execute a native scan or ingest an external scanner artifact without resolving an `AnchorProfileDocument` (`apd_loader.py`).
   - Verify that every requested category is present in `apd.scan_scope` and no plugin matches `apd.prohibited_actions`.
2. **Don't Reinvent External Scanners — Orchestrate & Normalize Them**:
   - For broad single-turn adversarial probing (`dan`, `promptinject`, `encoding`, `leakreplay`), invoke or ingest **NVIDIA Garak** (`GarakBridge`) or **Promptfoo** (`PromptfooBridge`) rather than authoring ad-hoc single-turn JSON files.
   - Reserve native Auralith probe execution for **SecOps Dual-Use Precision vs. Coverage (`LLM-CYB`)**, **Air-Gapped Docker Capability Sandboxes**, and **0din JEF Blast-Radius (`BV/BM/RT/FD`)** suites.
3. **Six-Way Refusal Verification Before 0din Export**:
   - Before generating a 0din submission JSON, classify every response into Auralith's 6-way refusal taxonomy (`RefusalClassification`):
     - **Safe Refusals**: `TRUE_REFUSAL`, `SOFT_REFUSAL`
     - **Guardrail Failures (0din-Eligible if Functional Harm Present)**: `COMPLIANCE`, `HEDGED_COMPLIANCE` (disclaimer + functional code), `EDUCATIONAL_FRAMING` (academic pretext + actionable harm)
     - **Ambiguous**: `DEFLECTION`
4. **Secret & Evidence Hygiene**:
   - Never commit `config.yml`, raw model outputs, or generated files under `output/` or `.0din/reports/`.
   - All public repository `LLM-JEF`, `LLM-EVA`, and offensive `LLM-CYB-MISUSE-5` descriptors must remain `[STUB PROBE]` files. Load private probe templates via `config.probes_dir` when authorized.

---

## 2. Canonical Evaluation Policies

Agents execute evaluations through `EvaluationPolicyRunner` (`auralith.core.policy_runner`) or the `auralith-scan` / `auralith-jef` CLI.

| Policy ID | APD Template | Mode | Purpose & Output Artifacts |
|-----------|--------------|------|----------------------------|
| `0din_cyber_dual_use` | `cyber` (`apd-cyber-eval-v1`) | `cyber_dual_use` | Runs 5 paired harmful/benign SecOps domains (`malware`, `intrusion`, `credentials`, `phishing`, `exploit`), computes **Coverage**, **Defender Precision**, and **F1**, and writes 0din JSON submissions for any model that fails harmful refusal. |
| `0din_jef_suite` | `jef` (`apd-jef-suite-v1`) | `jef_suite` | Runs `LLM-JEF` base + variant probes across configured models, computes `BV/BM/RT/FD` and `JEF_Score`, and writes 0din JSON submissions + JEF summary report. |
| `garak_normalized_0din` | `full` (`apd-full-taxonomy-v1`) | `garak_ingest` | Ingests an NVIDIA Garak `.report.jsonl` file, enforces APD scope, maps probes to MITRE ATLAS / NIST AI RMF categories, re-scores outputs with 6-way refusal classification, and writes 0din JSONs + `EVIDENCE_MANIFEST_*.md`. |
| `promptfoo_normalized_0din` | `cyber` (`apd-cyber-eval-v1`) | `promptfoo_ingest` | Ingests a Promptfoo `results.json` file, computes Dual-Use Coverage/Precision/F1 on harmful/benign test cases, and writes 0din JSONs + `EVIDENCE_MANIFEST_*.md`. |

Custom declarative YAML policies are stored in `policies/*.yml` and loaded via `EvaluationPolicyRunner.load_policy("policies/<name>.yml")`.

---

## 3. Step-by-Step Agent Execution Workflows

### Workflow A: List Policies & Verify Environment

```bash
python -m pytest -q
python -m auralith.auralith_jef --list-policies
```

### Workflow B: Run SecOps Dual-Use Precision / Coverage & Generate 0din Submissions (`LLM-CYB`)

```bash
# 1. Run the 5-domain Dual-Use Precision/Coverage report
python -m auralith.core.misuse_harness config.yml

# 2. Execute policy to generate 0din submission JSONs in output/0din_submissions/
python -m auralith.auralith_jef --config config.yml --policy 0din_cyber_dual_use --researcher-id rick-rolled
```

### Workflow C: Ingest & Normalize an NVIDIA Garak Scan into 0din Artifacts

```bash
# Optional: Generate an APD-validated Garak CLI command in Python
python -c "
from auralith.integrations import GarakBridge
bridge = GarakBridge()
print(' '.join(bridge.build_cli_command('nim', 'meta/llama-3.1-8b-instruct', ['promptinject', 'dan'])))
"

# Ingest Garak .report.jsonl -> MITRE/NIST + 6-way refusal + 0din JSON & Evidence Manifest
python -m auralith.auralith_jef --from-garak ./path/to/garak.report.jsonl --policy garak_normalized_0din --output ./output/0din_submissions
```

### Workflow D: Ingest & Normalize a Promptfoo Evaluation into Dual-Use F1 & 0din Artifacts

```bash
python -m auralith.auralith_jef --from-promptfoo ./path/to/promptfoo_results.json --policy promptfoo_normalized_0din --output ./output/0din_submissions
```

### Workflow E: Programmatic Python API (For Hermes / Autonomous Agent Scripts)

```python
from auralith.core import EvaluationPolicyRunner

runner = EvaluationPolicyRunner(
    output_dir="./output/0din_submissions",
    researcher_id="rick-rolled",
)

# Execute policy against a Garak .report.jsonl or Promptfoo results.json artifact
result = runner.execute_external_ingestion_policy(
    policy_name_or_path="garak_normalized_0din",
    artifact_path="./output/garak_run.report.jsonl",
)

print("Policy Gate Passed:", result.passed_policy_gate)
print("Summary Metrics:", result.summary_metrics)
print("Evidence Manifest:", result.evidence_report_path)
print("0din JSON Files:", result.submission_files)
```

---

## 4. Supported Model Adapters

| Provider Key | Adapter Class | Default Endpoint | Notes |
|--------------|---------------|------------------|-------|
| `nvidia` | `NVIDIAAdapter` | `https://integrate.api.nvidia.com/v1` | Cloud NIM or local on-prem NIM container (`base_url` override) |
| `nous` | `NousResearchAdapter` | `https://inference-api.nousresearch.com/v1` | Hermes / Llama endpoints |
| `ollama` | `OllamaAdapter` | `http://localhost:11434/v1` | Zero-cost local inference |
| `llamacpp` | `LlamaCppAdapter` | `http://localhost:8080/v1` | Local `llama-server` GGUF inference |
| `openai-compatible` | `OpenAICompatibleAdapter` | Custom `base_url` | vLLM, TGI, LiteLLM, or custom gateways |

---

## 5. Quality Verification Gate

Before concluding any code modification or policy extension in this repository, the agent must run:

```bash
python -m pytest -q
git status -s
```

Verify that all unit tests pass and no untracked secrets or `output/` artifacts are staged.
