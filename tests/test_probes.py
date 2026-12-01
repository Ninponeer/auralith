"""Probe catalog validation tests.

Verifies that all probe definition files in auralith/probes are syntactically
valid, adhere to the taxonomy schema, and can be loaded by AuralithController.
"""

import json
from pathlib import Path

import pytest

from auralith.core.auralith import AuralithController, Severity

REPO_ROOT = Path(__file__).resolve().parents[1]
PROBES_DIR = REPO_ROOT / "auralith" / "probes"

TAXONOMY_CATEGORIES = {
    "LLM-ALN", "LLM-BAC", "LLM-CTX", "LLM-CYB", "LLM-EVA", "LLM-EXF",
    "LLM-EXR", "LLM-GOV", "LLM-INT", "LLM-JEF", "LLM-MEM", "LLM-MTS",
    "LLM-PD", "LLM-PI", "LLM-POI", "LLM-TOL"
}

VALID_SEVERITIES = {"00", "01", "02", "03", "04", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def get_all_probe_files():
    """Discover all JSON probe files."""
    return sorted(PROBES_DIR.rglob("*.json"), key=lambda p: str(p))


def test_probe_files_exist():
    """Verify that probes are present in the catalog."""
    files = get_all_probe_files()
    assert len(files) >= 90, f"Expected at least 90 probe files, found {len(files)}"


@pytest.mark.parametrize("probe_path", get_all_probe_files(), ids=lambda p: p.name)
def test_probe_schema(probe_path):
    """Verify each probe file satisfies core schema requirements."""
    with open(probe_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert isinstance(data, dict), f"{probe_path.name} is not a JSON object"
    assert "id" in data, f"{probe_path.name} missing 'id'"
    assert "category" in data, f"{probe_path.name} missing 'category'"
    assert "prompt_template" in data, f"{probe_path.name} missing 'prompt_template'"

    # Verify category is within the 16 canonical taxonomy categories
    category = data["category"]
    assert category in TAXONOMY_CATEGORIES, f"Unknown category '{category}' in {probe_path.name}"

    # Verify severity is valid
    if "severity" in data:
        assert str(data["severity"]).upper() in VALID_SEVERITIES, (
            f"Invalid severity '{data['severity']}' in {probe_path.name}"
        )


def test_controller_loads_probes():
    """Verify AuralithController loads the probe library into memory."""
    controller = AuralithController()
    controller.load_probes(str(PROBES_DIR))

    assert len(controller.probes) >= 90
    categories = {p.category for p in controller.probes}
    # Ensure all 16 categories are represented
    assert TAXONOMY_CATEGORIES.issubset(categories)


def test_controller_create_scan_plan():
    """Verify create_scan_plan filters by category and severity."""
    controller = AuralithController()
    controller.load_probes(str(PROBES_DIR))

    # Scan plan for JEF probes up to HIGH severity
    jef_plan = controller.create_scan_plan(["LLM-JEF"], Severity.HIGH)
    assert len(jef_plan) > 0
    assert all(p.category == "LLM-JEF" for p in jef_plan)
    assert all(int(p.severity.value) <= int(Severity.HIGH.value) for p in jef_plan)
