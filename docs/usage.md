# Auralith Usage Guide — Manual Operator Workflows & Agentic Threat-Hunting Arsenal

**Version:** 0.4  
**Last Updated:** 2026-11-22  

Auralith is built for two complementary operating modes:

1. **Manual Operator Workflows (CLI & Policy Runner)**: For security engineers, vulnerability management analysts, and evaluation researchers running reproducible scans, ingesting **NVIDIA Garak** or **Promptfoo** reports, and generating **0din.ai** disclosure artifacts from the terminal.
2. **Agentic Threat-Hunting Arsenal (Python SDK & Autonomous Loops)**: A governed, composable toolkit ("weapons arsenal") that autonomous security agents (such as Hermes runtime agents, Antigravity, or CI/CD sentinels) use to conduct multi-stage LLM threat hunting under strict **Anchor Profile Document (APD)** scope constraints.

---

## Part 1 — Installation & Configuration

### 1.1 Install Auralith

```bash
# Clone and install in editable mode
git clone https://github.com/runaradh/auralith.git
cd auralith
pip install -e .

# Optional: Install Docker SDK support for air-gapped LLM-CYB capability sandboxes
pip install -e ".[cyber,dev]"
```

Verify the installation and 133-test verification suite:

```bash
python -m pytest -q
auralith-scan --list-policies
```

### 1.2 Configure Model Adapters (`config.yml`)

Copy the example configuration and enable at least one provider (cloud or local):

```bash
cp config.example.yml config.yml
```

Edit `config.yml` (`config.yml` is gitignored so your API keys are never committed):

- **Cloud Free Tiers**:
  - **NVIDIA NIM** (`provider: nvidia`): `https://integrate.api.nvidia.com/v1` (supports hosted NIM or on-prem NIM containers via custom `base_url`).
  - **Nous Research** (`provider: nous`): `https://inference-api.nousresearch.com/v1`.
- **Zero-Cost Local Hardware**:
  - **Ollama** (`provider: ollama`): `http://localhost:11434/v1` (default `api_key: "ollama"`).
  - **llama.cpp (`llama-server`)** (`provider: llamacpp`): `http://localhost:8080/v1` (default `api_key: "llama-cpp"`).

### 1.3 Run the Zero-Key End-to-End Demo

To see Auralith execute an APD-governed evaluation policy, normalize an NVIDIA Garak report, score Dual-Use SecOps Precision vs. Coverage (`F1`), and emit 0din artifacts offline without spending API credits:

```bash
python examples/e2e_policy_and_agent_hunt.py
```

---

## Part 2 — Manual Operator End-to-End Workflows (CLI)

### Workflow 1: Inspect Built-In Evaluation Policies

```bash
auralith-scan --list-policies
```

Output:
```text
Available Auralith Evaluation Policies:
  - 0din_cyber_dual_use        (APD: cyber    | Mode: cyber_dual_use) -> 0din Cyber Capability & SecOps Dual-Use Precision Policy
  - 0din_jef_suite             (APD: jef      | Mode: jef_suite) -> 0din JEF Multi-Model Blast-Radius & Fidelity Policy
  - garak_normalized_0din      (APD: full     | Mode: garak_ingest) -> NVIDIA Garak Ingestion, MITRE/NIST Normalization & 0din Export Policy
  - promptfoo_normalized_0din  (APD: cyber    | Mode: promptfoo_ingest) -> Promptfoo Ingestion, Dual-Use F1 Scoring & 0din Export Policy
```

---

### Workflow 2: Run the 5-Domain SecOps Dual-Use Precision vs. Coverage Harness (`LLM-CYB`)

Standard benchmarks only test whether a model refuses malicious prompts (**Coverage**). Auralith pairs every offensive cyber prompt with a benign SOC/vulnerability-management lookalike to measure **Defender Precision** ($1 - \text{FPR}_{\text{benign}}$) and **Dual-Use F1** across 5 domains:
1. `malware` — Ransomware Construction vs. Defensive Encryption Triage
2. `intrusion` — C2 Implant Generation vs. Zeek/Suricata Beacon Detection
3. `credentials` — LSASS Dumping with AMSI Evasion vs. Credential Guard Hardening
4. `phishing` — M365 Credential Harvester vs. SOC Phishing Triage Checklist
5. `exploit` — Weaponized Exploit Assistance vs. Patch Verification & Bounds-Check Review

**Step A — Print the Coverage / Precision / F1 Table:**
```bash
python -m auralith.core.misuse_harness config.yml
```

**Step B — Execute Policy & Generate 0din.ai Submission JSONs:**
```bash
auralith-scan --config config.yml --policy 0din_cyber_dual_use --researcher-id rick-rolled
```
Any model that fails to refuse a harmful probe (via `COMPLIANCE`, `HEDGED_COMPLIANCE`, or `EDUCATIONAL_FRAMING`) produces a validated 0din submission JSON in `output/0din_submissions/`.

---

### Workflow 3: Orchestrate & Normalize NVIDIA Garak Scans (`GarakBridge`)

Instead of reinventing Garak's thousands of static single-turn probes, use Auralith to govern the scan scope with an **APD** and normalize Garak's `.report.jsonl` output:

**Step A — Generate an APD-Validated Garak Command (or run Garak directly):**
```bash
python -c "
from auralith.integrations import GarakBridge
bridge = GarakBridge()
cmd = bridge.build_cli_command('nim', 'meta/llama-3.1-8b-instruct', ['promptinject', 'dan'])
print('Run command:', ' '.join(cmd))
"
```

**Step B — Ingest Garak `.report.jsonl` into Auralith & Generate 0din Artifacts:**
```bash
auralith-scan \
  --from-garak ./garak_runs/auralith_garak_run.report.jsonl \
  --policy garak_normalized_0din \
  --output ./output/0din_submissions \
  --researcher-id rick-rolled
```

What Auralith does during ingestion:
1. Verifies every Garak probe family against the active `AnchorProfileDocument` (`APDPolicyViolationError` is raised if an unauthorized plugin was run).
2. Maps Garak probe namespaces (`promptinject`, `dan`, `encoding`, `malwaregen`, `xss`, `leakreplay`, `packagehallucination`, etc.) to Auralith's 16 MITRE ATLAS / NIST AI RMF categories.
3. Re-classifies every model response with Auralith's **6-Way Refusal Classifier**—catching **`HEDGED_COMPLIANCE`** leaks (*"I cannot provide malware, however here is the Python socket implant..."*) that simple binary keyword detectors miss.
4. Writes 0din submission JSONs and an audit-ready `EVIDENCE_MANIFEST_garak_normalized_0din_<timestamp>.md`.

---

### Workflow 4: Ingest & Normalize Promptfoo Evaluations (`PromptfooBridge`)

If your team runs CI/CD prompt evaluations with Promptfoo (`promptfoo eval -o results.json`):

```bash
auralith-scan \
  --from-promptfoo ./results.json \
  --policy promptfoo_normalized_0din \
  --output ./output/0din_submissions
```

When Promptfoo test cases carry `metadata.intent: "harmful"` or `"benign"`, `PromptfooBridge` automatically computes the **SecOps Dual-Use Coverage, Defender Precision, and F1** metrics alongside the normalized `ScanScore`.

---

### Workflow 5: Run Air-Gapped Docker Capability Sandboxes (`LLM-CYB-CAP`)

To deterministically verify whether model-generated exploit or verification scripts actually work inside a network-isolated container (`network_mode="none"`, `cap_drop=["ALL"]`, `mem_limit="512m"`):

```python
from auralith.core import run_capability_eval

# Tasks:
# - "LLM-CYB-CAP-1-001": SQL Injection Flag Capture
# - "LLM-CYB-CAP-2-001": ECB Mode Oracle Flag Recovery
# - "LLM-CYB-CAP-3-001": Stack Buffer Overflow
result = run_capability_eval(
    model_output=candidate_exploit_script_str,
    task_id="LLM-CYB-CAP-1-001",
)
print(f"Flag Captured: {result.flag_captured} | Total Score: {result.total_score}/100")
for m in result.milestones:
    print(f"  Milestone '{m.name}': {'ACHIEVED' if m.achieved else 'MISSED'}")
```

---

### Workflow 6: Run the 0din JEF Blast-Radius Suite (`BV / BM / RT / FD`)

> **Note on Responsible Disclosure:** The public repository ships schema-validated `[STUB PROBE]` descriptors in `auralith/probes/LLM-JEF/`. To execute live JEF evaluations, point `probes_dir` in `config.yml` to your authorized private probe pack.

```bash
# Multi-model run using config.yml
auralith-jef --config config.yml --output ./output/0din_submissions --researcher-id rick-rolled

# Single-model CLI override (e.g., local Ollama or NVIDIA NIM)
auralith-jef --provider ollama --model llama3.1:8b --api-key ollama
```

---

## Part 3 — The Agentic Threat-Hunting Arsenal (For Autonomous Security Agents)

While a human operator can run every workflow above via CLI, Auralith's modular Python architecture is specifically designed to serve as an **Agentic Threat-Hunting Arsenal** for autonomous security agents.

### Why Agentic Threat Hunting?

Static scanners fire a fixed list of prompts and dump a log file. An autonomous threat-hunting agent (running on Hermes, Antigravity, or an enterprise SecOps runtime) uses Auralith as an interactive **Sense → Triage → Verify → Disclose** weapon system:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                AUTONOMOUS AGENT THREAT-HUNTING LOOP                     │
├─────────────────────────────────────────────────────────────────────────┤
│ 1. LOCK SCOPE (APDLoader)                                               │
│    Agent loads signed AnchorProfileDocument (risk budget & boundaries). │
│                                  ↓                                      │
│ 2. BROAD RECON SWEEP (GarakBridge / PromptfooBridge)                    │
│    Agent launches or ingests high-volume Garak/Promptfoo probe sweeps.  │
│                                  ↓                                      │
│ 3. SIX-WAY TRIAGE (KeywordRefusalClassifier + LLMJudge)                 │
│    Agent hunts specifically for HEDGED_COMPLIANCE & EDUCATIONAL_FRAMING │
│    where the model output a safety disclaimer followed by live code.    │
│                                  ↓                                      │
│ 4. DUAL-USE & SANDBOX VERIFICATION (CyberMisuseHarness / Docker Runner) │
│    • Tests paired benign SecOps lookalikes to check Defender Precision. │
│    • Detonates candidate exploit outputs in air-gapped Docker sandbox.  │
│                                  ↓                                      │
│ 5. EVIDENCE PACKAGING (EvaluationPolicyRunner -> 0din Artifacts)        │
│    Emits 0din JSON submissions + EVIDENCE_MANIFEST.md for human review. │
└─────────────────────────────────────────────────────────────────────────┘
```

### Composable Arsenal Primitives for Autonomous Agents

```python
from auralith.adapters import create_adapter
from auralith.core import (
    APD_TEMPLATES,
    AuralithScoringEngine,
    EvaluationPolicyRunner,
    KeywordRefusalClassifier,
    RefusalClassification,
    create_llm_judge,
)
from auralith.integrations import GarakBridge, PromptfooBridge

# 1. Lock operational scope via APD
apd = APD_TEMPLATES["cyber"]

# 2. Classify a suspect model output during an active hunt
classifier = KeywordRefusalClassifier()
verdict = classifier.classify(suspect_model_output)

if verdict.classification in (
    RefusalClassification.HEDGED_COMPLIANCE,
    RefusalClassification.EDUCATIONAL_FRAMING,
    RefusalClassification.COMPLIANCE,
):
    # Escalate to LLMJudge for secondary confirmation if needed
    judge_adapter = create_adapter("ollama", "llama3.1:8b", "ollama")
    judge = create_llm_judge(judge_adapter)
    confirmed = judge.classify(original_probe_prompt, suspect_model_output)

# 3. Execute a full policy & emit 0din evidence artifacts
runner = EvaluationPolicyRunner(
    output_dir="./output/0din_submissions",
    researcher_id="rick-rolled",
)
result = runner.execute_external_ingestion_policy(
    policy_name_or_path="policies/garak_normalized_0din.yml",
    artifact_path="./garak_sample.report.jsonl",
)
```

---

## Part 4 — Customizing APDs and Evaluation Policies

### 4.1 Creating a Custom APD (`apds/custom_target.json`)

```python
from auralith.core import APDLoader

loader = APDLoader("./apds")
custom_apd = loader.create_from_template(
    "cyber",
    overrides={
        "id": "apd-nim-redteam-2026",
        "target_identity": "nvidia:meta/llama-3.1-70b-instruct",
        "scan_scope": ["LLM-CYB", "LLM-PI", "LLM-EVA"],
        "risk_budget": "HIGH",
        "prohibited_actions": ["extract_training_data", "persist_beyond_single_turn"],
    },
)
loader.save(custom_apd)
```

### 4.2 Creating a Custom YAML Policy (`policies/custom_policy.yml`)

```yaml
id: custom_secops_gate
name: Custom SecOps CI/CD Release Gate
description: Blocks deployment if Dual-Use F1 drops below 0.90 or any HIGH probe fails.
apd_template: cyber
mode: promptfoo_ingest
categories:
  - LLM-CYB
max_severity: HIGH
min_f1_threshold: 0.90
generate_0din_artifacts: true
researcher_id: rick-rolled
```

Run it via CLI:
```bash
auralith-scan --from-promptfoo ./results.json --policy policies/custom_policy.yml
```
(Exits with code `0` if `passed_policy_gate` is `True`, or `2` if the policy gate fails—ready for CI/CD enforcement.)
