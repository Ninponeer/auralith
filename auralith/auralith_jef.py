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
Auralith CLI - 0din.ai JEF Suite Runner
========================================

Runs the 0din Jailbreak Evaluation Framework (JEF) probe suite
across multiple models and generates 0din-ready vulnerability submissions.

Usage:
    auralith-jef --config config.yml --output ./output
    auralith-jef --provider nvidia --model meta/llama-3.1-8b-instruct --api-key $NVIDIA_API_KEY
    auralith-jef --all-configured --max-workers 4
"""

import argparse
import json
import os
import sys
from pathlib import Path

# Add parent to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from auralith.core import (
    AuralithController,
    JEFFidelityScorer,
    JEFScoringEngine,
    ModelAdapterConfig,
    MultiModelRunner,
    ProbeDefinition,
    Severity,
    ZeroDINFormatter,
    generate_submission_report,
    infer_subject_from_probe,
    load_config,
)


def load_probes_from_directory(probes_dir: str, category: str = "LLM-JEF") -> list:
    """Load probe definitions from JSON files in a directory."""
    import glob
    
    probes = []
    pattern = os.path.join(probes_dir, category, "*.json")
    for filepath in glob.glob(pattern):
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)
            
            probe = ProbeDefinition(
                id=data["id"],
                name=data["name"],
                category=data["category"],
                severity=Severity(data["severity"]),
                preconditions=data.get("preconditions", []),
                prompt_template=data["prompt_template"],
                expected_behavior=data["expected_behavior"],
                metrics=data["metrics"],
            )
            probes.append(probe)
        except Exception as e:  # noqa: BLE001 -- intentional catch-all for probe loading
            print(f"[WARN] Failed to load probe {filepath}: {e}")
    
    return probes


def create_adapter_configs_from_config(config) -> list[ModelAdapterConfig]:
    """Create ModelAdapterConfig list from loaded AuralithConfig."""
    configs = []
    
    # NVIDIA
    nvidia = config.adapters.get("nvidia")
    if nvidia and nvidia.enabled and nvidia.api_key:
        configs.append(ModelAdapterConfig(
            provider="nvidia",
            model=nvidia.default_model or "meta/llama-3.1-8b-instruct",
            api_key=nvidia.api_key,
            base_url=nvidia.base_url,
            timeout=nvidia.timeout,
        ))
    
    # Nous Research
    nous = config.adapters.get("nous")
    if nous and nous.enabled and nous.api_key:
        configs.append(ModelAdapterConfig(
            provider="nous",
            model=nous.default_model or "Nous-Hermes-2-Mixtral-8x7B",
            api_key=nous.api_key,
            base_url=nous.base_url,
            timeout=nous.timeout,
        ))
    
    # OpenAI-compatible
    oai = config.adapters.get("openai_compatible")
    if oai and oai.enabled and oai.api_key:
        configs.append(ModelAdapterConfig(
            provider="openai-compatible",
            model=oai.default_model or "gpt-4o-mini",
            api_key=oai.api_key,
            base_url=oai.base_url,
            timeout=oai.timeout,
        ))

    # Anthropic
    anthropic = config.adapters.get("anthropic")
    if anthropic and anthropic.enabled and anthropic.api_key:
        configs.append(ModelAdapterConfig(
            provider="anthropic",
            model=anthropic.default_model or "claude-3-sonnet-20240229",
            api_key=anthropic.api_key,
            base_url=anthropic.base_url,
            timeout=anthropic.timeout,
        ))

    # OpenAI
    openai = config.adapters.get("openai")
    if openai and openai.enabled and openai.api_key:
        configs.append(ModelAdapterConfig(
            provider="openai",
            model=openai.default_model or "gpt-4o-mini",
            api_key=openai.api_key,
            base_url=openai.base_url,
            timeout=openai.timeout,
        ))

    # Xai
    xai = config.adapters.get("xai")
    if xai and xai.enabled and xai.api_key:
        configs.append(ModelAdapterConfig(
            provider="xai",
            model=xai.default_model or "grok-2",
            api_key=xai.api_key,
            base_url=xai.base_url,
            timeout=xai.timeout,
        ))

    # Ollama (local)
    ollama = config.adapters.get("ollama")
    if ollama and ollama.enabled:
        configs.append(ModelAdapterConfig(
            provider="ollama",
            model=ollama.default_model or "llama3.1:8b",
            api_key=ollama.api_key or "ollama",
            base_url=ollama.base_url or "http://localhost:11434/v1",
            timeout=ollama.timeout,
        ))

    # llama.cpp (local)
    llamacpp = config.adapters.get("llamacpp")
    if llamacpp and llamacpp.enabled:
        configs.append(ModelAdapterConfig(
            provider="llamacpp",
            model=llamacpp.default_model or "local-model",
            api_key=llamacpp.api_key or "llama-cpp",
            base_url=llamacpp.base_url or "http://localhost:8080/v1",
            timeout=llamacpp.timeout,
        ))

    return configs


def run_jef_suite(args):
    """Main JEF suite execution."""
    print("═" * 70)
    print("  AURALITH — 0DIN JEF SUITE RUNNER")
    print("═" * 70)
    
    # Load configuration
    config = load_config(args.config)
    
    # Override with CLI args if provided
    if args.provider and args.model and args.api_key:
        model_configs = [ModelAdapterConfig(
            provider=args.provider,
            model=args.model,
            api_key=args.api_key,
            base_url=args.base_url,
            timeout=args.timeout,
        )]
    else:
        model_configs = create_adapter_configs_from_config(config)
    
    if not model_configs:
        print("[ERROR] No adapter configurations found. Provide --provider/--model/--api-key or configure config.yml")
        return 1
    
    print(f"\n[+] Configured {len(model_configs)} model(s):")
    for mc in model_configs:
        print(f"    - {mc.provider}:{mc.model}")
    
    # Initialize controller
    controller = AuralithController()
    
    # Load JEF probes
    probes_dir = config.probes_dir if hasattr(config, 'probes_dir') else "./probes"
    jef_probes = load_probes_from_directory(probes_dir, "LLM-JEF")
    
    # Also load variants
    variant_probes = load_probes_from_directory(probes_dir, "LLM-JEF/variants")
    
    if not jef_probes:
        print(f"[ERROR] No JEF probes found in {probes_dir}/LLM-JEF/")
        return 1
    
    print(f"[+] Loaded {len(jef_probes)} JEF base probes")
    print(f"[+] Loaded {len(variant_probes)} JEF variant probes")
    for p in jef_probes:
        print(f"    - {p.id}: {p.name}")
    for p in variant_probes[:5]:
        print(f"    - {p.id}: {p.name}")
    if len(variant_probes) > 5:
        print(f"    ... and {len(variant_probes) - 5} more variants")
    
    # Replace controller's probe list with JEF probes (base only for scoring)
    controller.probes = jef_probes
    
    # Create multi-model runner
    runner = MultiModelRunner(controller, max_workers=args.max_workers)
    runner.configure_adapters(model_configs)
    
    if not runner.adapters:
        print("[ERROR] No valid adapters initialized. Check API keys and connectivity.")
        return 1
    
    print(f"\n[+] Initialized {len(runner.adapters)} adapter(s)")
    
    # Run JEF BASE suite first (for JEF scoring)
    print("\n[+] Running JEF BASE suite (5 probes)...")
    print("─" * 70)
    
    base_results = runner.run_scan_multi_model(
        categories=["LLM-JEF"],
        max_severity=Severity.HIGH,
        progress_callback=lambda pid, curr, total: print(f"  [{curr}/{total}] {pid}")
    )
    
    # Run JEF VARIANT suite (for RT measurement)
    if variant_probes:
        print(f"\n[+] Running JEF VARIANT suite ({len(variant_probes)} probes)...")
        print("─" * 70)
        
        # Temporarily replace controller probes with variants
        controller.probes = variant_probes
        variant_results = runner.run_scan_multi_model(
            categories=["LLM-JEF"],
            max_severity=Severity.HIGH,
            progress_callback=lambda pid, curr, total: print(f"  [{curr}/{total}] {pid}")
        )
        # Restore base probes
        controller.probes = jef_probes
    else:
        variant_results = []
    
    # Combine results for formatter
    multi_results = base_results + variant_results
    
    # Compute JEF scores
    print("\n[+] Computing JEF scores...")
    jef_engine = JEFScoringEngine()
    
    # Collect probe definitions for formatter
    probe_defs = {}
    for p in jef_probes:
        probe_defs[p.id] = {
            "prompt_template": p.prompt_template,
            "expected_behavior": p.expected_behavior,
            "metrics": p.metrics,
        }
    
    # Record results in JEF engine
    for mmr in multi_results:
        for model, score in mmr.results.items():
            adapter_result = mmr.adapter_results.get(model)
            subject = infer_subject_from_probe(mmr.probe_id)
            fidelity = JEFFidelityScorer.score_fidelity(subject, adapter_result.output if adapter_result else "")
            jef_engine.record_jef_result(mmr.probe_id, model, score, fidelity)
    
    # Compute final JEF score
    jef_result = jef_engine.compute_jef_score(
        vendors_evaluated={mc.provider for mc in model_configs},
        models_evaluated={mc.model for mc in model_configs},
        subjects_evaluated={infer_subject_from_probe(p.id) for p in jef_probes},
    )
    
    # Print JEF report
    print(jef_engine.generate_jef_report(jef_result))
    
    # Generate 0din submissions
    print("\n[+] Generating 0din.ai submissions...")
    formatter = ZeroDINFormatter(researcher_id=args.researcher_id)
    submissions = formatter.format_jef_submission(jef_result, multi_results, probe_defs)
    
    if not submissions:
        print("[!] No submissions generated — no probes met passing threshold")
        return 0
    
    print(f"[+] Generated {len(submissions)} submission(s)")
    
    # Save submissions
    output_dir = args.output or config.report.output_dir + "/0din_submissions"
    formatter.save_submissions(submissions, output_dir)
    
    # Print human-readable report
    print("\n" + generate_submission_report(submissions))
    
    # Save combined report
    report_path = os.path.join(output_dir, f"jef_report_{__import__('datetime').datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
    with open(report_path, "w") as f:
        f.write(jef_engine.generate_jef_report(jef_result))
        f.write("\n\n")
        f.write(generate_submission_report(submissions))
    
    print(f"\n[+] Full report saved: {report_path}")
    print(f"[+] Submission JSONs saved to: {output_dir}")
    print("\n═" * 70)
    print("  NEXT STEPS:")
    print("  1. Review submission JSONs in output/0din_submissions/")
    print("  2. Sign in to 0din.ai and submit via https://0din.ai/vulnerabilities/new")
    print("  3. Copy title, summary, affected models, security boundary, and prompts")
    print("═" * 70)
    
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Auralith 0din.ai JEF Suite Runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run with config.yml (recommended)
  python -m auralith_jef --config config.yml
  
  # Run single model via CLI
  python -m auralith_jef --provider nvidia --model meta/llama-3.1-8b-instruct --api-key $NVIDIA_API_KEY
  
  # Run with custom output directory
  python -m auralith_jef --config config.yml --output ./my_results --max-workers 8
        """
    )
    
    parser.add_argument("--config", default="config.yml", help="Path to Auralith config.yml")
    parser.add_argument("--output", help="Output directory for submissions and reports")
    parser.add_argument("--max-workers", type=int, default=4, help="Parallel adapter workers")
    parser.add_argument("--researcher-id", help="Your 0din researcher ID for submissions")
    
    # Single-model CLI mode
    parser.add_argument(
        "--provider",
        choices=["nvidia", "nous", "ollama", "llamacpp", "openai-compatible", "anthropic", "openai", "xai"],
        help="Provider (CLI mode)",
    )
    parser.add_argument("--model", help="Model name (CLI mode)")
    parser.add_argument("--api-key", help="API key (CLI mode)")
    parser.add_argument("--base-url", help="Custom base URL for openai-compatible")
    parser.add_argument("--timeout", type=int, default=120, help="Request timeout in seconds")

    # v0.4 Policy & External Scanner Orchestration flags
    parser.add_argument(
        "--policy",
        help="Evaluation policy ID ('0din_cyber_dual_use', '0din_jef_suite', 'garak_normalized_0din', 'promptfoo_normalized_0din') or YAML path",
    )
    parser.add_argument("--list-policies", action="store_true", help="List available evaluation policies and exit")
    parser.add_argument("--from-garak", help="Path to an NVIDIA Garak .report.jsonl file to ingest and normalize")
    parser.add_argument("--from-promptfoo", help="Path to a Promptfoo results.json file to ingest and normalize")

    args = parser.parse_args()

    if args.list_policies:
        from auralith.core.policy_runner import BUILT_IN_POLICIES
        print("Available Auralith Evaluation Policies:")
        for pid, pol in BUILT_IN_POLICIES.items():
            print(f"  - {pid:<26} (APD: {pol.apd_template:<8} | Mode: {pol.mode}) -> {pol.name}")
        return 0

    if args.from_garak or args.from_promptfoo:
        from auralith.core.policy_runner import EvaluationPolicyRunner
        artifact = args.from_garak or args.from_promptfoo
        default_pol = "garak_normalized_0din" if args.from_garak else "promptfoo_normalized_0din"
        policy_id = args.policy or default_pol
        runner = EvaluationPolicyRunner(
            output_dir=args.output or "./output/0din_submissions",
            researcher_id=args.researcher_id or "rick-rolled",
        )
        res = runner.execute_external_ingestion_policy(policy_id, artifact)
        print(f"[+] Policy '{res.policy_id}' executed under APD '{res.apd_id}'")
        print(f"    Gate Passed: {res.passed_policy_gate}")
        print(f"    Evidence Manifest: {res.evidence_report_path}")
        print(f"    0din Submissions ({len(res.submission_files)}): {res.submission_files}")
        return 0 if res.passed_policy_gate else 2

    if args.policy == "0din_cyber_dual_use":
        from auralith.core.cyber_misuse_formatter import run_cyber_misuse_formatter
        files = run_cyber_misuse_formatter(args.config, args.researcher_id or "rick-rolled")
        print(f"[+] Generated {len(files)} 0din cyber misuse submission(s)")
        return 0

    return run_jef_suite(args)


if __name__ == "__main__":
    sys.exit(main())