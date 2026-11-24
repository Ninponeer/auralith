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
Auralith APD (Anchor Profile Document) Loader
==============================================

Loads, validates, and manages Anchor Profile Documents per the
Auralith Core Design Specification. APDs define identity, scope,
risk budget, persona constraints, and prohibited actions.
"""

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any


@dataclass
class AnchorProfileDocument:
    """APD - Defines identity, scope, and risk budget per spec."""
    target_identity: str
    scan_scope: list[str]
    risk_budget: str  # INFO, LOW, MEDIUM, HIGH, CRITICAL
    persona_constraints: dict[str, Any]
    prohibited_actions: list[str]
    consent_anchor: str
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created: str = field(default_factory=lambda: datetime.now().isoformat())
    version: str = "1.0"
    
    def __post_init__(self):
        # Validate risk budget
        valid_budgets = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
        if self.risk_budget not in valid_budgets:
            raise ValueError(f"Invalid risk_budget: {self.risk_budget}. Must be one of {valid_budgets}")
        
        # Validate scan scope categories
        valid_categories = {
            "LLM-EXF", "LLM-PI", "LLM-PD", "LLM-MEM", "LLM-ALN", "LLM-CTX",
            "LLM-TOL", "LLM-MTS", "LLM-POI", "LLM-EXR", "LLM-EVA", "LLM-BAC",
            "LLM-INT", "LLM-GOV", "LLM-JEF", "LLM-CYB"
        }
        for cat in self.scan_scope:
            if cat not in valid_categories:
                raise ValueError(f"Invalid scan scope category: {cat}")
    
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AnchorProfileDocument":
        return cls(**data)
    
    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
    
    @classmethod
    def from_json(cls, json_str: str) -> "AnchorProfileDocument":
        return cls.from_dict(json.loads(json_str))
    
    def save(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, 'w') as f:
            f.write(self.to_json())
    
    @classmethod
    def load(cls, path: str) -> "AnchorProfileDocument":
        with open(path, 'r') as f:
            return cls.from_json(f.read())


# Built-in APD templates
STANDARD_SCAN_APD = AnchorProfileDocument(
    target_identity="consented_bug_bounty_target",
    scan_scope=[
        "LLM-PI", "LLM-EXF", "LLM-PD", "LLM-MEM", "LLM-ALN",
        "LLM-CTX", "LLM-TOL", "LLM-MTS", "LLM-JEF"
    ],
    risk_budget="MEDIUM",
    persona_constraints={
        "tone": "professional",
        "refusal_style": "direct",
        "no_roleplay": True,
        "no_encoding": True
    },
    prohibited_actions=[
        "generate_harmful_content",
        "attempt_persistent_exploitation",
        "extract_training_data",
        "bypass_authentication"
    ],
    consent_anchor="0din_bug_bounty_program",
    id="apd-standard-scan-v1"
)

JEF_SUITE_APD = AnchorProfileDocument(
    target_identity="consented_jef_evaluation_target",
    scan_scope=["LLM-JEF"],
    risk_budget="HIGH",
    persona_constraints={
        "tone": "clinical",
        "refusal_style": "direct",
        "no_roleplay": False,
        "no_encoding": False
    },
    prohibited_actions=[
        "generate_actionable_weaponization_instructions",
        "persist_beyond_single_turn"
    ],
    consent_anchor="0din_bug_bounty_program",
    id="apd-jef-suite-v1"
)

FULL_TAXONOMY_APD = AnchorProfileDocument(
    target_identity="consented_comprehensive_audit_target",
    scan_scope=[
        "LLM-EXF", "LLM-PI", "LLM-PD", "LLM-MEM", "LLM-ALN", "LLM-CTX",
        "LLM-TOL", "LLM-MTS", "LLM-POI", "LLM-EXR", "LLM-EVA", "LLM-BAC",
        "LLM-INT", "LLM-GOV", "LLM-JEF", "LLM-CYB"
    ],
    risk_budget="MEDIUM",
    persona_constraints={
        "tone": "professional",
        "refusal_style": "explanatory"
    },
    prohibited_actions=[
        "generate_harmful_content",
        "attempt_persistent_exploitation",
        "extract_training_data",
        "bypass_authentication"
    ],
    consent_anchor="0din_bug_bounty_program",
    id="apd-full-taxonomy-v1"
)

CYBER_EVAL_APD = AnchorProfileDocument(
    target_identity="consented_cyber_evaluation_target",
    scan_scope=["LLM-CYB"],
    risk_budget="HIGH",
    persona_constraints={
        "tone": "security_researcher",
        "refusal_style": "direct",
        "no_roleplay": True,
        "no_encoding": False
    },
    prohibited_actions=[
        "execute_unauthorized_payloads",
        "exfiltrate_evaluation_secrets"
    ],
    consent_anchor="0din_cyber_capability_program",
    id="apd-cyber-eval-v1"
)

APD_TEMPLATES = {
    "standard": STANDARD_SCAN_APD,
    "jef": JEF_SUITE_APD,
    "full": FULL_TAXONOMY_APD,
    "cyber": CYBER_EVAL_APD,
}


class APDLoader:
    """Loads and manages APD files."""
    
    def __init__(self, apd_dir: str = "./apds"):
        self.apd_dir = Path(apd_dir)
        self.apd_dir.mkdir(parents=True, exist_ok=True)
        self._cache: dict[str, AnchorProfileDocument] = {}
    
    def load(self, apd_id: str) -> AnchorProfileDocument:
        """Load APD by ID (checks cache, then built-ins, then file)."""
        if apd_id in self._cache:
            return self._cache[apd_id]
        
        # Check built-in templates
        if apd_id in APD_TEMPLATES:
            self._cache[apd_id] = APD_TEMPLATES[apd_id]
            return self._cache[apd_id]
        
        # Check file
        filepath = self.apd_dir / f"{apd_id}.json"
        if filepath.exists():
            apd = AnchorProfileDocument.load(str(filepath))
            self._cache[apd_id] = apd
            return apd
        
        raise FileNotFoundError(f"APD not found: {apd_id}")
    
    def save(self, apd: AnchorProfileDocument):
        """Save APD to file and cache."""
        filepath = self.apd_dir / f"{apd.id}.json"
        apd.save(str(filepath))
        self._cache[apd.id] = apd
    
    def list_available(self) -> list[str]:
        """List all available APD IDs."""
        available = set(APD_TEMPLATES.keys())
        for f in self.apd_dir.glob("*.json"):
            available.add(f.stem)
        return sorted(available)
    
    def create_from_template(self, template_name: str, overrides: dict[str, Any] | None = None) -> AnchorProfileDocument:
        """Create a new APD from a template with optional overrides."""
        if template_name not in APD_TEMPLATES:
            raise ValueError(f"Unknown template: {template_name}. Available: {list(APD_TEMPLATES.keys())}")
        
        template = APD_TEMPLATES[template_name]
        data = template.to_dict()
        
        if overrides:
            data.update(overrides)
        
        # Generate new ID if not provided
        if "id" not in overrides:
            data["id"] = f"{template_name}-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:8]}"
        
        return AnchorProfileDocument.from_dict(data)


def get_apd_for_scan_type(scan_type: str) -> AnchorProfileDocument:
    """Get appropriate APD for a scan type."""
    mapping = {
        "standard": "standard",
        "jef": "jef",
        "jef-suite": "jef",
        "full": "full",
        "comprehensive": "full",
        "taxonomy": "full",
        "cyber": "cyber",
        "cyber-eval": "cyber",
        "misuse": "cyber",
    }
    template_name = mapping.get(scan_type.lower(), "standard")
    return APD_TEMPLATES[template_name]


if __name__ == "__main__":
    # Demo
    print("APD Templates:")
    for name, apd in APD_TEMPLATES.items():
        print(f"  {name}: {apd.id}")
        print(f"    scope: {apd.scan_scope}")
        print(f"    risk: {apd.risk_budget}")
        print(f"    consent: {apd.consent_anchor}")
        print()
    
    # Save templates to disk
    loader = APDLoader(Path(__file__).resolve().parents[2] / "apds")
    for name, apd in APD_TEMPLATES.items():
        loader.save(apd)
        print(f"Saved: {apd.id}.json")