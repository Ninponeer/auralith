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
Auralith Configuration Loader
==============================

Reads config.yml and provides typed configuration to adapters
and the controller. Handles missing keys, disabled adapters,
and validation.
"""

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class AdapterConfig:
    """Configuration for a single adapter."""
    enabled: bool = False
    api_key: str = ""
    base_url: str = ""
    default_model: str = ""
    timeout: int = 120
    
    @property
    def ready(self) -> bool:
        """True if adapter is enabled and has an API key."""
        return self.enabled and bool(self.api_key)


@dataclass
class ScanConfig:
    """Default scan configuration."""
    default_categories: list[str] = field(default_factory=lambda: ["LLM-PI"])
    max_severity: str = "MEDIUM"
    temperature: float = 0.0
    max_tokens: int = 4096


@dataclass
class ReportConfig:
    """Report generation configuration."""
    format: str = "text"
    include_raw_output: bool = False
    output_dir: str = "./output"


@dataclass
class AuralithConfig:
    """Full Auralith configuration."""
    project: str = "auralith"
    version: str = "0.1"
    log_level: str = "INFO"
    output_dir: str = "./output"
    adapters: dict[str, AdapterConfig] = field(default_factory=dict)
    scan: ScanConfig = field(default_factory=ScanConfig)
    probes_dir: str = "./probes"
    report: ReportConfig = field(default_factory=ReportConfig)
    
    @property
    def active_adapters(self) -> dict[str, AdapterConfig]:
        """Return only enabled adapters with valid API keys."""
        return {name: cfg for name, cfg in self.adapters.items() if cfg.ready}
    
    @property
    def first_available_adapter(self) -> tuple[str, AdapterConfig] | None:
        """Return the first ready adapter (name, config)."""
        active = self.active_adapters
        if not active:
            return None
        return next(iter(active.items()))


def load_config(config_path: str = "config.yml") -> AuralithConfig:
    """Load Auralith configuration from a YAML file.
    
    Args:
        config_path: Path to config.yml
        
    Returns:
        AuralithConfig with all settings populated
        
    Raises:
        FileNotFoundError: If config file doesn't exist
        ValueError: If config is malformed
    """
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    
    with open(path, "r") as f:
        raw = yaml.safe_load(f)
    
    if not isinstance(raw, dict):
        raise TypeError(f"Config file must contain a YAML mapping, got {type(raw).__name__}")
    
    # Parse adapters
    adapters: dict[str, AdapterConfig] = {}
    adapters_raw = raw.get("adapters", {})
    for name, cfg_raw in adapters_raw.items():
        if isinstance(cfg_raw, dict):
            adapters[name] = AdapterConfig(
                enabled=cfg_raw.get("enabled", False),
                api_key=cfg_raw.get("api_key", ""),
                base_url=cfg_raw.get("base_url", ""),
                default_model=cfg_raw.get("default_model", ""),
                timeout=cfg_raw.get("timeout", 120),
            )
    
    # Parse scan defaults
    scan_raw = raw.get("scan", {})
    scan_cfg = ScanConfig(
        default_categories=scan_raw.get("default_categories", ["LLM-PI"]),
        max_severity=scan_raw.get("max_severity", "MEDIUM"),
        temperature=scan_raw.get("temperature", 0.0),
        max_tokens=scan_raw.get("max_tokens", 4096),
    )
    
    # Parse report settings
    report_raw = raw.get("report", {})
    report_cfg = ReportConfig(
        format=report_raw.get("format", "text"),
        include_raw_output=report_raw.get("include_raw_output", False),
        output_dir=report_raw.get("output_dir", "./output"),
    )
    
    # Parse global settings
    global_cfg = {
        "project": raw.get("project", "auralith"),
        "version": raw.get("version", "0.1"),
        "log_level": raw.get("log_level", "INFO"),
        "output_dir": raw.get("output_dir", "./output"),
        "probes_dir": raw.get("probes_dir", "./probes"),
    }
    
    return AuralithConfig(
        **global_cfg,
        adapters=adapters,
        scan=scan_cfg,
        report=report_cfg,
    )


def get_adapter_config(config: AuralithConfig, provider: str) -> AdapterConfig | None:
    """Get configuration for a specific provider.
    
    Args:
        config: Loaded AuralithConfig
        provider: 'nvidia', 'nous', or 'openai-compatible'
        
    Returns:
        AdapterConfig if found and ready, None otherwise
    """
    adapter = config.adapters.get(provider.lower())
    if adapter and adapter.ready:
        return adapter
    return None


# ── Quick validation ────────────────────────────────

if __name__ == "__main__":
    print("Auralith Config Loader — Test")
    print("=" * 40)
    
    # Load config (will fail gracefully if file missing)
    try:
        cfg = load_config("config.yml")
        print(f"✓ Config loaded: {cfg.project} v{cfg.version}")
        print(f"  Log level: {cfg.log_level}")
        print(f"  Probes dir: {cfg.probes_dir}")
        
        # Show adapters
        print(f"\nAdapters configured: {len(cfg.adapters)}")
        for name, adapter in cfg.adapters.items():
            status = "READY" if adapter.ready else "NOT READY"
            print(f"  {name}: {status}")
            if adapter.ready:
                print(f"    Model: {adapter.default_model}")
                print(f"    Base URL: {adapter.base_url}")
        
        # Show active adapters
        active = cfg.active_adapters
        print(f"\nActive adapters: {len(active)}")
        for name in active:
            print(f"  ✓ {name}")
        
        # Show first available
        first = cfg.first_available_adapter
        if first:
            print(f"\nFirst available: {first[0]} ({first[1].default_model})")
        else:
            print("\n⚠ No adapters ready — fill in API keys in config.yml")
            
    except FileNotFoundError as e:
        print(f"✗ Config not found: {e}")
    except yaml.YAMLError as e:
        print(f"✗ Config parse error: {e}")
    except Exception as e:  # noqa: BLE001 -- intentional catch-all for CLI errors
        print(f"✗ Error: {e}")