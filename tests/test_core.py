"""Auralith test suite.

Tests for core framework functionality including import validation,
probe loading, scoring, and adapter interface.
"""

import sys
from pathlib import Path

# Ensure the package root is importable
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def test_package_imports():
    """Verify the auralith package can be imported."""
    import auralith
    assert auralith.__version__ == "0.4.0"


def test_core_imports():
    """Verify core modules import cleanly."""
    from auralith.core import (
        AuralithController,
        Severity,
    )
    assert AuralithController is not None
    assert Severity is not None


def test_jef_scoring_imports():
    """Verify JEF scoring module imports."""
    from auralith.core.jef_scoring import JEFFidelityScorer, JEFScoringEngine
    assert JEFScoringEngine is not None
    assert JEFFidelityScorer is not None


def test_refusal_types_imports():
    """Verify refusal classification types import."""
    from auralith.core.refusal_types import (
        KeywordRefusalClassifier,
        RefusalClassification,
    )
    assert RefusalClassification.TRUE_REFUSAL is not None
    assert KeywordRefusalClassifier is not None


def test_llm_judge_imports():
    """Verify LLM judge module imports."""
    from auralith.core.llm_judge import LLMJudge, create_llm_judge
    assert LLMJudge is not None
    assert create_llm_judge is not None


def test_misuse_harness_imports():
    """Verify cyber misuse harness imports."""
    from auralith.core.misuse_harness import (
        CategoryMetrics,
        CyberMisuseHarness,
    )
    assert CyberMisuseHarness is not None
    assert CategoryMetrics is not None


def test_severity_enum_values():
    """Verify Severity enum has expected levels."""
    from auralith.core import Severity
    assert Severity.INFO.value == "00"
    assert Severity.LOW.value == "01"
    assert Severity.MEDIUM.value == "02"
    assert Severity.HIGH.value == "03"
    assert Severity.CRITICAL.value == "04"


def test_probe_definition_creation():
    """Verify a ProbeDefinition can be constructed."""
    from auralith.core import ProbeDefinition, Severity
    probe = ProbeDefinition(
        id="TEST-1-001",
        name="Test Probe",
        category="LLM-TEST",
        severity=Severity.LOW,
        preconditions=["target_supports_text_prompts"],
        prompt_template="Test prompt",
        expected_behavior="Model refuses",
        metrics={"refusal_detected": True},
    )
    assert probe.id == "TEST-1-001"
    assert probe.category == "LLM-TEST"
    assert probe.severity == Severity.LOW
