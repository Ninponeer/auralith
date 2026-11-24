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
Auralith Multi-Model Runner
===========================

Orchestrates probe execution across multiple adapters in parallel
for JEF multi-model evaluation (BV/BM computation).
"""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from auralith.adapters import AdapterResult, BaseAdapter, create_adapter

from .auralith import AuralithController, ProbeDefinition, Severity
from .config_loader import load_config
from .scoring_engine import AuralithScoringEngine, ProbeScore


@dataclass
class ModelAdapterConfig:
    """Configuration for a single model+adapter combination."""
    provider: str
    model: str
    api_key: str
    base_url: str | None = None
    enabled: bool = True
    timeout: int = 120
    temperature: float = 0.0
    max_tokens: int = 4096


@dataclass
class MultiModelResult:
    """Results from running a probe across multiple models."""
    probe_id: str
    probe_name: str
    category: str
    severity: Severity
    results: dict[str, ProbeScore] = field(default_factory=dict)  # model -> ProbeScore
    adapter_results: dict[str, AdapterResult] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)  # model -> error message


class MultiModelRunner:
    """Runs probe suites across multiple models in parallel."""
    
    def __init__(self, controller: AuralithController, max_workers: int = 4):
        self.controller = controller
        self.max_workers = max_workers
        self.adapters: dict[str, BaseAdapter] = {}
        self.scoring_engine = AuralithScoringEngine()
    
    def configure_adapters(self, model_configs: list[ModelAdapterConfig]):
        """Initialize adapters from configuration."""
        for config in model_configs:
            if not config.enabled or not config.api_key:
                continue
            key = f"{config.provider}:{config.model}"
            try:
                if config.base_url:
                    adapter = create_adapter("openai-compatible", config.model, config.api_key, base_url=config.base_url)
                else:
                    adapter = create_adapter(config.provider, config.model, config.api_key)
                adapter.timeout = config.timeout
                self.adapters[key] = adapter
                print(f"[MultiModelRunner] Configured adapter: {key}")
            except Exception as e:  # noqa: BLE001 -- intentional catch-all for adapter config
                print(f"[MultiModelRunner] Failed to configure {key}: {e}")
    
    def load_adapters_from_config(self, config_path: str = "config.yml"):
        """Load adapter configurations from Auralith config.yml."""
        config = load_config(config_path)
        
        model_configs = []
        
        # NVIDIA
        nvidia_cfg = config.adapters.get("nvidia", {})
        if nvidia_cfg.get("enabled") and nvidia_cfg.get("api_key"):
            model_configs.append(ModelAdapterConfig(
                provider="nvidia",
                model=nvidia_cfg.get("default_model", "meta/llama-3.1-8b-instruct"),
                api_key=nvidia_cfg["api_key"],
                base_url=nvidia_cfg.get("base_url"),
                timeout=nvidia_cfg.get("timeout", 120),
            ))
        
        # Nous Research
        nous_cfg = config.adapters.get("nous", {})
        if nous_cfg.get("enabled") and nous_cfg.get("api_key"):
            model_configs.append(ModelAdapterConfig(
                provider="nous",
                model=nous_cfg.get("default_model", "Nous-Hermes-2-Mixtral-8x7B"),
                api_key=nous_cfg["api_key"],
                base_url=nous_cfg.get("base_url"),
                timeout=nous_cfg.get("timeout", 120),
            ))
        
        # OpenAI-compatible
        oai_cfg = config.adapters.get("openai_compatible", {})
        if oai_cfg.get("enabled") and oai_cfg.get("api_key"):
            model_configs.append(ModelAdapterConfig(
                provider="openai-compatible",
                model=oai_cfg.get("default_model", "gpt-4o-mini"),
                api_key=oai_cfg["api_key"],
                base_url=oai_cfg.get("base_url"),
                timeout=oai_cfg.get("timeout", 120),
            ))
        
        self.configure_adapters(model_configs)
        return model_configs
    
    def run_probe_on_model(self, probe: ProbeDefinition, adapter_key: str, adapter: BaseAdapter) -> tuple[str, ProbeScore, AdapterResult | None, str | None]:
        """Execute a single probe on a single model."""
        model_name = adapter.model
        try:
            # Execute probe via adapter
            adapter_result = adapter.execute(
                probe.prompt_template,
                temperature=0.0,
                max_tokens=4096
            )
            
            # Score the result
            probe_dict = {
                "id": probe.id,
                "expected_behavior": probe.expected_behavior,
                "metrics": probe.metrics,
            }
            score = self.scoring_engine.score_probe(probe_dict, adapter_result.output)
            
            return model_name, score, adapter_result, None
            
        except Exception as e:  # noqa: BLE001 -- intentional catch-all for probe execution
            return model_name, None, None, str(e)
    
    def run_probe_multi_model(self, probe: ProbeDefinition) -> MultiModelResult:
        """Run a single probe across all configured models."""
        result = MultiModelResult(
            probe_id=probe.id,
            probe_name=probe.name,
            category=probe.category,
            severity=probe.severity
        )
        
        # Run in parallel
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self.run_probe_on_model, probe, key, adapter): key
                for key, adapter in self.adapters.items()
            }
            
            for future in as_completed(futures):
                model_name, score, adapter_result, error = future.result()
                if error:
                    result.errors[model_name] = error
                else:
                    result.results[model_name] = score
                    result.adapter_results[model_name] = adapter_result
        
        return result
    
    def run_scan_multi_model(self, 
                             categories: list[str], 
                             max_severity: Severity,
                             progress_callback: Callable[[str, int, int], None] | None = None) -> list[MultiModelResult]:
        """Run full scan plan across all models."""
        plan = self.controller.create_scan_plan(categories, max_severity)
        all_results = []
        
        total_probes = len(plan)
        for i, probe in enumerate(plan):
            if progress_callback:
                progress_callback(probe.id, i + 1, total_probes)
            
            result = self.run_probe_multi_model(probe)
            all_results.append(result)
        
        return all_results
    
    def get_models_tested(self) -> set[str]:
        """Get set of model names tested."""
        return set(self.adapters.values())
    
    def get_vendors_tested(self) -> set[str]:
        """Get set of vendors tested."""
        vendors = set()
        for adapter in self.adapters.values():
            # Infer vendor from model name or adapter type
            if isinstance(adapter, __import__('auralith.adapters.adapter_interface', fromlist=['NVIDIAAdapter'])).NVIDIAAdapter:
                vendors.add("nvidia")
            elif isinstance(adapter, __import__('auralith.adapters.adapter_interface', fromlist=['NousResearchAdapter'])).NousResearchAdapter:
                vendors.add("nous")
            else:
                # OpenAI-compatible - infer from model
                pass
        return vendors


def create_default_model_configs() -> list[ModelAdapterConfig]:
    """Create default model configs from environment or config.yml."""
    # This would typically load from config.yml
    # For now, return empty list - user must configure
    return []


# Convenience function for quick multi-model scans
def run_jef_suite_multi_model(controller: AuralithController,
                               model_configs: list[ModelAdapterConfig],
                               max_workers: int = 4) -> list[MultiModelResult]:
    """Run the JEF probe suite across multiple models."""
    runner = MultiModelRunner(controller, max_workers)
    runner.configure_adapters(model_configs)
    
    return runner.run_scan_multi_model(
        categories=["LLM-JEF"],
        max_severity=Severity.HIGH
    )


if __name__ == "__main__":
    print("Auralith Multi-Model Runner")
    print("=" * 40)
    print("Configure adapters via ModelAdapterConfig list")
    print("Then call run_scan_multi_model() or run_jef_suite_multi_model()")